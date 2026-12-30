//! `hanzo universe guard` — pure-Rust security, invariant, provider-credential,
//! container-isolation, strict-PQ/CA, push-isolation, and pre-push ZT scanner.
//!
//! Replaces `scripts/security-guards.sh`, `scripts/ci/provider-credentials.sh`,
//! `infra/k8s/hanzo-build/verify-push-isolation.sh`, and the bash pre-push hook
//! with one fast, deterministic, zero-Python Rust implementation.

use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::Args;
use colored::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Args, Debug, Clone)]
pub struct GuardArgs {
    /// Repository root directory to scan (defaults to current working directory)
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
    /// Scan only git-staged files (for `pre-commit` hook)
    #[arg(long)]
    pub staged: bool,
    /// Run ZT-only Factory pre-push validation & append `~/.hanzo/audit/git-push.jsonl` (`--pre-push <remote> <url>`)
    #[arg(long = "pre-push", num_args = 2, value_names = ["REMOTE", "URL"])]
    pub pre_push: Option<Vec<String>>,
    /// Also run live GHCR push-isolation matrix verification (reads `push-<org>` secrets via kubectl; non-destructive)
    #[arg(long)]
    pub check_push_isolation: bool,
    /// Kubernetes context for `--check-push-isolation`
    #[arg(long, env = "CTX")]
    pub context: Option<String>,
    /// Kubernetes namespace for `--check-push-isolation`
    #[arg(long, default_value = "hanzo-build", env = "NS")]
    pub namespace: String,
    /// Orgs to verify in `--check-push-isolation` (comma-separated)
    #[arg(long, value_delimiter = ',', default_values_t = vec![
        "hanzoai".to_string(),
        "luxfi".to_string(),
        "zooai".to_string(),
        "parsdao".to_string(),
    ])]
    pub orgs: Vec<String>,
    /// Emit structured JSON report
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warn,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub rule: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardReport {
    pub root: String,
    pub staged: bool,
    pub scanned_files: usize,
    pub errors: usize,
    pub warnings: usize,
    pub passed: bool,
    pub duration_ms: u128,
    pub findings: Vec<Finding>,
}

impl GuardReport {
    fn push(
        &mut self,
        severity: Severity,
        rule: &str,
        file: impl Into<String>,
        line: Option<usize>,
        message: impl Into<String>,
        snippet: Option<String>,
    ) {
        match severity {
            Severity::Error => self.errors += 1,
            Severity::Warn => self.warnings += 1,
        }
        self.findings.push(Finding {
            severity,
            rule: rule.to_string(),
            file: file.into(),
            line,
            message: message.into(),
            snippet: snippet.map(|s| truncate_str(s.trim(), 160)),
        });
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{out}…")
    } else {
        out
    }
}

pub async fn run(args: GuardArgs) -> Result<()> {
    if let Some(ref pair) = args.pre_push {
        return run_pre_push(&args.root, &pair[0], &pair[1], args.json);
    }

    let report = scan_repo(&args.root, args.staged)?;

    if args.check_push_isolation {
        let matrix_ok = verify_push_isolation(
            args.context.as_deref(),
            &args.namespace,
            &args.orgs,
            args.json,
        )
        .await?;
        if !matrix_ok {
            bail!("push isolation matrix failed");
        }
    }

    print_report(&report, args.json)?;
    if !report.passed {
        bail!(
            "universe guard failed: {} error(s), {} warning(s)",
            report.errors,
            report.warnings
        );
    }
    Ok(())
}

pub fn print_report(report: &GuardReport, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    for f in &report.findings {
        let tag = match f.severity {
            Severity::Error => "ERROR".red().bold(),
            Severity::Warn => "WARN ".yellow().bold(),
        };
        let loc = match f.line {
            Some(l) => format!("{}:{}", f.file, l),
            None => f.file.clone(),
        };
        match f.snippet.as_deref() {
            Some(snip) if !snip.is_empty() => {
                println!("{tag} [{}] {} — {} | {}", f.rule, loc, f.message, snip.dimmed());
            }
            _ => {
                println!("{tag} [{}] {} — {}", f.rule, loc, f.message);
            }
        }
    }
    println!();
    println!(
        "=== Universe Guard Results ({} files in {}ms) ===",
        report.scanned_files, report.duration_ms
    );
    println!("Errors:   {}", report.errors);
    println!("Warnings: {}", report.warnings);
    if report.passed {
        if report.warnings > 0 {
            println!("{} PASSED with {} warning(s)", "✓".yellow(), report.warnings);
        } else {
            println!("{} PASSED: All security & invariant checks green", "✓".green());
        }
    } else {
        println!("{} FAILED: {} security violation(s) found", "✗".red(), report.errors);
    }
    Ok(())
}

// ── Core repository scanner ──────────────────────────────────────────────────

pub fn scan_repo(root: &Path, staged: bool) -> Result<GuardReport> {
    let started = std::time::Instant::now();
    let root = root
        .canonicalize()
        .with_context(|| format!("resolving root {}", root.display()))?;
    let all_files = discover_files(&root, staged)?;

    let mut report = GuardReport {
        root: root.display().to_string(),
        staged,
        scanned_files: all_files.len(),
        errors: 0,
        warnings: 0,
        passed: true,
        duration_ms: 0,
        findings: Vec::new(),
    };

    // Track per-file contents for cross-file checks (one-value-one-home, provider creds, id hosts).
    let mut yaml_files: Vec<String> = Vec::new();
    let mut all_file_set: BTreeSet<String> = BTreeSet::new();
    for rel in &all_files {
        all_file_set.insert(rel.clone());
        if is_yaml(rel) {
            yaml_files.push(rel.clone());
        }
    }

    for rel in &all_files {
        let abs = root.join(rel);
        if !abs.is_file() {
            continue;
        }
        let base = basename(rel);

        // 1. Zero ad-hoc Python files anywhere.
        if rel.ends_with(".py") && !is_allowed_python_path(rel) {
            report.push(
                Severity::Error,
                "no-python",
                rel,
                None,
                "ad-hoc Python script forbidden — use pure-Rust `hanzo` CLI",
                None,
            );
        }

        // 2. Ad-hoc security/ops shell scripts replaced by `hanzo universe` / `hanzo cd`.
        if is_banned_adhoc_security_script(rel) {
            report.push(
                Severity::Error,
                "no-adhoc-security-script",
                rel,
                None,
                "ad-hoc security/CI shell script superseded by native Rust `hanzo universe` / `hanzo cd`",
                None,
            );
        }

        // 3. AI slop & duplicate agent memory files.
        // Symlinks `CLAUDE.md`/`AGENTS.md`/`GEMINI.md`/`QWEN.md` -> `LLM.md` are allowed so all
        // agents share one canonical `LLM.md`; non-symlink copies and slop files are refused.
        if let Some(reason) = check_ai_slop_file(&abs, base) {
            report.push(Severity::Error, "ai-slop-file", rel, None, reason, None);
        }

        // 4. docker-compose.yml naming ban.
        if matches!(base, "docker-compose.yml" | "docker-compose.yaml") && !is_excluded_src(rel) {
            report.push(
                Severity::Error,
                "compose-naming",
                rel,
                None,
                "docker-compose.yml found — rename to compose.yml",
                None,
            );
        }

        let Ok(bytes) = std::fs::read(&abs) else {
            continue;
        };
        // Skip binary files (NUL byte in first 8 KiB).
        if bytes.iter().take(8192).any(|&b| b == 0) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let prod_text: &str = if rel.ends_with(".rs") {
            match text.find("#[cfg(test)]") {
                Some(idx) => &text[..idx],
                None => &text,
            }
        } else {
            &text
        };

        // 5. Committed .env files with real secrets (exclude *.example).
        if is_committed_env_file(rel) {
            for (idx, line) in text.lines().enumerate() {
                if is_comment_line(line) {
                    continue;
                }
                if contains_live_api_key(line) || contains_env_encryption_key(line) {
                    report.push(
                        Severity::Error,
                        "env-secret",
                        rel,
                        Some(idx + 1),
                        "real secret in committed .env file — must use Hanzo KMS",
                        Some(redact_line(line)),
                    );
                }
            }
        }

        // 6. Poison lineage (scanned INCLUDING comments, matching security-guards.sh).
        if !is_poison_exempt(rel) {
            for (idx, line) in text.lines().enumerate() {
                if let Some(hit) = match_poison_lineage(line) {
                    report.push(
                        Severity::Error,
                        "poison-lineage",
                        rel,
                        Some(idx + 1),
                        format!("poison-lineage reference `{hit}` forbidden in hanzo/lux/zoo"),
                        Some(line.to_string()),
                    );
                }
            }
        }

        // 7. Domains we do not hold (under charts/ and infra/, comments dropped).
        if rel.starts_with("charts/") || rel.starts_with("infra/") {
            for (idx, line) in text.lines().enumerate() {
                if is_comment_line(line) {
                    continue;
                }
                if let Some(dom) = match_unheld_domain(line) {
                    report.push(
                        Severity::Error,
                        "unheld-domain",
                        rel,
                        Some(idx + 1),
                        format!("domain we do not hold `{dom}` named where it would be trusted or served"),
                        Some(line.to_string()),
                    );
                }
            }
        }

        // 8. Imperative kubectl mutations in workflows and shell scripts.
        if is_imperative_kubectl_scope(rel) {
            for (idx, line) in text.lines().enumerate() {
                if is_comment_line(line) {
                    continue;
                }
                if contains_imperative_kubectl(line) {
                    report.push(
                        Severity::Error,
                        "imperative-deploy",
                        rel,
                        Some(idx + 1),
                        "imperative kubectl mutation forbidden — deploys must go through the CR-bump GitOps chain",
                        Some(line.to_string()),
                    );
                }
            }
        }

        // Remaining source checks skip docs, tests, templates, examples, vendor.
        if is_excluded_src(rel) {
            continue;
        }

        let is_kms_secret_yaml = is_yaml(rel) && has_kind_kms_secret(&text);
        let is_crd_yaml = is_yaml(rel) && is_crd_manifest(rel, &text);
        let is_admission_policy_yaml = is_yaml(rel) && is_admission_policy(&text);
        let is_compose_yaml = rel.contains("compose");
        let is_dockerfile = base == "Dockerfile" || base.starts_with("Dockerfile.");
        let is_go = rel.ends_with(".go");
        let is_secret_ext = has_ext(rel, &["go", "ts", "js", "py", "yaml", "yml", "json", "rs", "sh"]);
        let is_privkey_ext = has_ext(rel, &["go", "ts", "py", "rs"]) || base.starts_with(".env");
        let is_qwen2_ext = has_ext(rel, &["ts", "py", "yaml", "yml"]);

        for (idx, line) in prod_text.lines().enumerate() {
            let lineno = idx + 1;
            if is_comment_line(line) {
                continue;
            }

            // 9. Live API keys.
            if is_secret_ext && contains_live_api_key(line) {
                report.push(
                    Severity::Error,
                    "hardcoded-api-key",
                    rel,
                    Some(lineno),
                    "live API key found in source code",
                    Some(redact_line(line)),
                );
            }

            // 10. Hex private keys.
            if is_privkey_ext && contains_hex_private_key(line) {
                report.push(
                    Severity::Error,
                    "hardcoded-private-key",
                    rel,
                    Some(lineno),
                    "64-hex private key literal found in source code",
                    Some(redact_line(line)),
                );
            }

            // 11. Known-bad EWOQ key literal.
            if line.contains("56289e99c94b6912bfc12adc093c9b51124f0dc54ac7a766b2bc5ccf558d8027") {
                report.push(
                    Severity::Error,
                    "ewoq-key",
                    rel,
                    Some(lineno),
                    "known-bad EWOQ key found in source code",
                    Some(redact_line(line)),
                );
            }

            // 12. Hardcoded passwords in YAML (excluding kind: KMSSecret).
            if is_yaml(rel) && !is_kms_secret_yaml && contains_hardcoded_yaml_password(line) {
                report.push(
                    Severity::Error,
                    "hardcoded-password",
                    rel,
                    Some(lineno),
                    "hardcoded password literal in YAML config — use Hanzo KMS",
                    Some(redact_line(line)),
                );
            }

            // 13. Banned nginx / caddy tooling.
            if (is_dockerfile || is_yaml(rel)) && contains_banned_proxy(line, "nginx") {
                report.push(
                    Severity::Error,
                    "banned-tooling",
                    rel,
                    Some(lineno),
                    "nginx found — use hanzoai/ingress or hanzoai/static",
                    Some(line.to_string()),
                );
            }
            if (is_dockerfile || is_yaml(rel)) && contains_banned_proxy(line, "caddy") {
                report.push(
                    Severity::Error,
                    "banned-tooling",
                    rel,
                    Some(lineno),
                    "caddy found — use hanzoai/ingress or hanzoai/static",
                    Some(line.to_string()),
                );
            }
            if is_yaml(rel) && contains_ingress_class_nginx(line) {
                report.push(
                    Severity::Error,
                    "banned-tooling",
                    rel,
                    Some(lineno),
                    "ingressClassName: nginx found — use hanzo",
                    Some(line.to_string()),
                );
            }

            // 14. Banned Go dependencies & URL query password reads.
            if is_go {
                if line.contains("\"github.com/ethereum/go-ethereum") {
                    report.push(
                        Severity::Error,
                        "banned-dependency",
                        rel,
                        Some(lineno),
                        "go-ethereum import in Go source — use luxfi/geth",
                        Some(line.to_string()),
                    );
                }
                if line.contains("\"github.com/ava-labs/") {
                    report.push(
                        Severity::Error,
                        "banned-dependency",
                        rel,
                        Some(lineno),
                        "ava-labs import in Go source — use luxfi equivalents",
                        Some(line.to_string()),
                    );
                }
                if contains_go_query_password(line) {
                    report.push(
                        Severity::Error,
                        "query-password",
                        rel,
                        Some(lineno),
                        "password read from URL query parameters",
                        Some(line.to_string()),
                    );
                }
            }

            // 15. qwen2 references (warn).
            if is_qwen2_ext && contains_qwen2(line) {
                report.push(
                    Severity::Warn,
                    "legacy-qwen2",
                    rel,
                    Some(lineno),
                    "qwen2 reference found — Zen models require qwen3+",
                    Some(line.to_string()),
                );
            }

            // 16. First-party image semver / digest ratchet.
            if is_yaml(rel) && !is_compose_yaml {
                if let Some(img) = find_nonsemver_first_party_image(line) {
                    if is_legacy_nonsemver(&img) {
                        report.push(
                            Severity::Warn,
                            "legacy-nonsemver-image",
                            rel,
                            Some(lineno),
                            format!("legacy ad-hoc image tag `{img}` — publish real semver to shrink ratchet"),
                            Some(line.to_string()),
                        );
                    } else {
                        report.push(
                            Severity::Error,
                            "nonsemver-image",
                            rel,
                            Some(lineno),
                            format!("first-party image `{img}` lacks real semver (vX.Y.Z) or @sha256 digest"),
                            Some(line.to_string()),
                        );
                    }
                }
            }

            // 17. Raw upstream PostgreSQL images banned — must use hanzoai/sql.
            if is_yaml(rel) && contains_raw_postgres_image(line) {
                report.push(
                    Severity::Error,
                    "raw-postgres-image",
                    rel,
                    Some(lineno),
                    "raw upstream postgres image — must use oci.hanzo.ai/hanzoai/sql or ghcr.io/hanzoai/sql",
                    Some(line.to_string()),
                );
            }

            // 18. TLS verification bypass (`insecureSkipVerify: true`).
            if !is_crd_yaml && contains_insecure_skip_verify_true(line) {
                report.push(
                    Severity::Error,
                    "insecure-skip-verify",
                    rel,
                    Some(lineno),
                    "insecureSkipVerify: true disables TLS certificate validation — use native Hanzo CA / strict PQ mTLS",
                    Some(line.to_string()),
                );
            }

            // 19. Container isolation (`privileged: true`, `hostNetwork: true`, `seccompProfile.type: Unconfined`).
            if is_yaml(rel) && !is_crd_yaml && !is_admission_policy_yaml {
                if contains_yaml_bool_true(line, "privileged") {
                    let sev = if is_allowed_privileged_infra(rel) {
                        Severity::Warn
                    } else {
                        Severity::Error
                    };
                    report.push(
                        sev,
                        "container-privileged",
                        rel,
                        Some(lineno),
                        "privileged: true weakens container isolation",
                        Some(line.to_string()),
                    );
                }
                if contains_yaml_bool_true(line, "hostNetwork") {
                    let sev = if is_allowed_hostnetwork_infra(rel) {
                        Severity::Warn
                    } else {
                        Severity::Error
                    };
                    report.push(
                        sev,
                        "container-host-network",
                        rel,
                        Some(lineno),
                        "hostNetwork: true bypasses pod network namespace isolation",
                        Some(line.to_string()),
                    );
                }
                if contains_yaml_unconfined_seccomp(line) {
                    report.push(
                        Severity::Error,
                        "container-seccomp-unconfined",
                        rel,
                        Some(lineno),
                        "Unconfined seccomp profile forbidden — use RuntimeDefault",
                        Some(line.to_string()),
                    );
                }
            }

            // 20. Strict PQ invariants (no ringtail, no X-Wing in strict PQ configs).
            if is_yaml(rel) || is_go || rel.ends_with(".rs") {
                if let Some(pq_bad) = match_forbidden_pq_primitive(line) {
                    report.push(
                        Severity::Error,
                        "strict-pq-violation",
                        rel,
                        Some(lineno),
                        format!("forbidden PQ primitive `{pq_bad}` — strict PQ uses ML-DSA-65 / ML-KEM / corona|pulsar|magnetar"),
                        Some(line.to_string()),
                    );
                }
            }
        }
    }

    // 21. One-value-one-home (chart values vs raw infra/k8s manifests).
    if !staged {
        check_one_value_one_home(&root, &yaml_files, &mut report);
        check_provider_credentials(&root, &yaml_files, &mut report);
        check_identity_hosts_routed(&root, &yaml_files, &mut report);
        check_push_isolation_manifests(&root, &yaml_files, &mut report);
    }

    report.passed = report.errors == 0;
    report.duration_ms = started.elapsed().as_millis();
    Ok(report)
}

// ── File discovery & exclusion helpers ───────────────────────────────────────

fn discover_files(root: &Path, staged: bool) -> Result<Vec<String>> {
    let git_args: &[&str] = if staged {
        &["diff", "--cached", "--name-only", "--diff-filter=ACMR"]
    } else {
        &["ls-files", "-co", "--exclude-standard"]
    };
    if let Ok(out) = Command::new("git").arg("-C").arg(root).args(git_args).output() {
        if out.status.success() {
            let mut set = BTreeSet::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let p = line.trim();
                if !p.is_empty() {
                    set.insert(p.to_string());
                }
            }
            return Ok(set.into_iter().collect());
        }
    }
    if staged {
        bail!("--staged requires a git work tree at {}", root.display());
    }
    let mut out = Vec::new();
    walk_dir_rel(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_dir_rel(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name_str.as_ref(),
                ".git" | "target" | "node_modules" | "vendor" | ".claude"
            ) {
                continue;
            }
            walk_dir_rel(root, &path, out)?;
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(())
}

fn basename(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn is_yaml(rel: &str) -> bool {
    rel.ends_with(".yaml") || rel.ends_with(".yml")
}

fn has_ext(rel: &str, exts: &[&str]) -> bool {
    let Some((_, ext)) = rel.rsplit_once('.') else {
        return false;
    };
    exts.contains(&ext)
}

fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with('#') || t.starts_with("//")
}

fn is_excluded_src(rel: &str) -> bool {
    if rel.contains("/node_modules/")
        || rel.contains("/vendor/")
        || rel.contains("/.git/")
        || rel.contains("/.claude/")
        || rel.starts_with("target/")
        || rel.contains("/target/")
        || rel.starts_with("docs/")
        || rel.contains("/docs/")
        || rel.starts_with("test/")
        || rel.contains("/test/")
        || rel.starts_with("tests/")
        || rel.contains("/tests/")
        || rel.starts_with("e2e/")
        || rel.contains("/e2e/")
    {
        return true;
    }
    let base = basename(rel);
    if base.ends_with(".md")
        || base.ends_with(".example")
        || base.contains(".example.")
        || base.contains("example")
        || base.contains("template")
        || base.contains("test")
        || base.contains("spec")
        || base == "security-guards.sh"
        || rel.ends_with("src/commands/universe/guard.rs")
    {
        return true;
    }
    false
}

fn check_ai_slop_file(abs: &Path, base: &str) -> Option<&'static str> {
    if matches!(base, "GROK.md" | ".cursorrules" | ".windsurfrules")
        || (base.starts_with("HANDOFF-") && base.ends_with(".md"))
    {
        return Some("AI slop file forbidden (fold useful project guidance into LLM.md)");
    }
    if matches!(base, "CLAUDE.md" | "AGENTS.md" | "GEMINI.md" | "QWEN.md") {
        let is_llm_symlink = std::fs::symlink_metadata(abs)
            .ok()
            .is_some_and(|m| m.file_type().is_symlink())
            && std::fs::read_link(abs)
                .ok()
                .and_then(|t| t.file_name().map(|n| n == "LLM.md"))
                .unwrap_or(false);
        if !is_llm_symlink {
            return Some(
                "duplicate agent memory file must be a symlink to LLM.md (`ln -sf LLM.md ...`)",
            );
        }
    }
    None
}

/// Focused NetworkPolicy & pod-isolation gate check (shared by `hanzo cd gate --mode netpol`).
pub fn scan_netpol_isolation(root: &Path) -> Result<GuardReport> {
    let started = std::time::Instant::now();
    let full = scan_repo(root, false)?;
    let mut report = GuardReport {
        root: full.root,
        staged: false,
        scanned_files: full.scanned_files,
        errors: 0,
        warnings: 0,
        passed: true,
        duration_ms: 0,
        findings: Vec::new(),
    };
    for f in full.findings {
        if matches!(
            f.rule.as_str(),
            "container-privileged"
                | "container-host-network"
                | "container-seccomp-unconfined"
                | "insecure-skip-verify"
                | "push-isolation-multi-org-pod"
                | "strict-pq-violation"
        ) {
            match f.severity {
                Severity::Error => report.errors += 1,
                Severity::Warn => report.warnings += 1,
            }
            report.findings.push(f);
        }
    }
    report.passed = report.errors == 0;
    report.duration_ms = started.elapsed().as_millis();
    Ok(report)
}

fn is_allowed_python_path(rel: &str) -> bool {
    rel.starts_with("python-sdk/") || rel.contains("/python-sdk/")
}

fn is_banned_adhoc_security_script(rel: &str) -> bool {
    matches!(
        rel,
        "scripts/security-guards.sh"
            | "scripts/health.sh"
            | "scripts/universe-ctl.sh"
            | "scripts/verify-models.sh"
            | "scripts/install-hooks.sh"
            | "scripts/ci/provider-credentials.sh"
            | "infra/k8s/hanzo-build/verify-push-isolation.sh"
            | "infra/lan/vm-k3s/netpol-gate.sh"
            | "infra/microvm/node/canary.sh"
            | "charts/app/pin.sh"
            | ".hanzo/review/review.sh"
            | ".hanzo/review/gate.sh"
    )
}

fn is_committed_env_file(rel: &str) -> bool {
    let base = basename(rel);
    !base.ends_with(".example")
        && matches!(base, ".env" | ".env.local" | ".env.production")
}

fn is_poison_exempt(rel: &str) -> bool {
    let base = basename(rel);
    base.contains("brand-rules")
        || base == "CLAUDE.md"
        || base == "LLM.md"
        || rel.ends_with("scripts/security-guards.sh")
        || rel.ends_with("src/commands/universe/guard.rs")
        || rel.starts_with("tests/")
}

fn is_imperative_kubectl_scope(rel: &str) -> bool {
    if rel.starts_with("test/")
        || rel.contains("/test/")
        || rel.starts_with("hack/")
        || rel.contains("/hack/")
        || rel.ends_with("scripts/security-guards.sh")
    {
        return false;
    }
    rel.ends_with(".sh")
        || ((rel.starts_with(".github/workflows/")
            || rel.contains("/.github/workflows/")
            || rel.starts_with(".hanzo/workflows/")
            || rel.contains("/.hanzo/workflows/"))
            && is_yaml(rel))
}

fn is_allowed_privileged_infra(rel: &str) -> bool {
    rel.contains("infra/k8s/kvm/")
        || rel.contains("infra/k8s/s3-csi/")
        || rel.contains("infra/microvm/")
}

fn is_allowed_hostnetwork_infra(rel: &str) -> bool {
    rel.contains("hanzo-edge")
        || rel.contains("hanzo-ingress")
        || rel.contains("infra/k8s/kvm/")
        || rel.contains("infra/k8s/s3-csi/")
        || rel.contains("charts/app/templates/")
}

fn has_kind_kms_secret(text: &str) -> bool {
    text.lines().any(|l| {
        l.strip_prefix("kind:")
            .is_some_and(|rest| rest.trim() == "KMSSecret")
    })
}

fn is_crd_manifest(rel: &str, text: &str) -> bool {
    rel.contains("crds")
        || text.lines().take(30).any(|l| {
            l.strip_prefix("kind:")
                .is_some_and(|rest| rest.trim() == "CustomResourceDefinition")
        })
}

fn is_admission_policy(text: &str) -> bool {
    text.lines().any(|l| {
        l.strip_prefix("kind:").is_some_and(|rest| {
            matches!(
                rest.trim(),
                "ValidatingAdmissionPolicy" | "ValidatingAdmissionPolicyBinding"
            )
        })
    })
}

fn contains_yaml_unconfined_seccomp(line: &str) -> bool {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("type:") {
        let val = rest
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        return val == "Unconfined";
    }
    false
}

// ── Pattern matchers (pure Rust, zero regex crate dependency) ────────────────

fn redact_line(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= 24 {
        "<redacted>".to_string()
    } else {
        let prefix: String = trimmed.chars().take(24).collect();
        format!("{prefix}…<redacted>")
    }
}

pub(crate) fn contains_live_api_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    for prefix in [b"sk_live_".as_slice(), b"sk-proj-", b"sk-ant-", b"dop_v1_"] {
        let plen = prefix.len();
        let mut i = 0;
        while i + plen + 12 <= bytes.len() {
            if &bytes[i..i + plen] == prefix {
                let run = bytes[i + plen..]
                    .iter()
                    .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    .count();
                if run >= 12 {
                    return true;
                }
            }
            i += 1;
        }
    }
    let mut i = 0;
    while i + 23 <= bytes.len() {
        if &bytes[i..i + 3] == b"SG." {
            let run = bytes[i + 3..]
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                .count();
            if run >= 20 {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_env_encryption_key(line: &str) -> bool {
    if let Some(idx) = line.find("ENCRYPTION_KEY=") {
        let rest = &line[idx + "ENCRYPTION_KEY=".len()..];
        return rest
            .as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    }
    false
}

pub(crate) fn contains_hex_private_key(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let Some(pos) = lower.find("private") else {
        return false;
    };
    let rest = &lower[pos + "private".len()..];
    if !rest.starts_with("_key") && !rest.starts_with("-key") && !rest.starts_with("key") {
        return false;
    }
    let Some(eq_idx) = rest.find('=') else {
        return false;
    };
    let after_eq = &rest[eq_idx + 1..];
    let Some(q1) = after_eq.find('"') else {
        return false;
    };
    let quoted = &after_eq[q1 + 1..];
    let Some(q2) = quoted.find('"') else {
        return false;
    };
    let val = &quoted[..q2];
    val.len() == 64 && val.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn contains_hardcoded_yaml_password(line: &str) -> bool {
    let trimmed_raw = line.trim_start();
    if trimmed_raw.starts_with("- expression:")
        || trimmed_raw.starts_with("expression:")
        || trimmed_raw.starts_with("messageExpression:")
    {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    for skip in [
        "secretkeyref",
        "configmapkeyref",
        "valuefrom",
        "<from-kms>",
        "os.environ",
        "${",
        "$(",
        "-password=true",
        "-password=false",
    ] {
        if lower.contains(skip) {
            return false;
        }
    }
    for kw in ["password", "passwd"] {
        let mut search = lower.as_str();
        while let Some(pos) = search.find(kw) {
            let after = &search[pos + kw.len()..];
            let trimmed = after.trim_start();
            if let Some(sep_rest) = trimmed.strip_prefix(':').or_else(|| trimmed.strip_prefix('=')) {
                let val_raw = sep_rest.trim_start();
                let val_unquoted = val_raw.trim_start_matches('"').trim_end_matches('"').trim();
                let placeholder = matches!(
                    val_unquoted,
                    "placeholder" | "changeme" | "change_me" | "replace_me" | "redacted" | "todo"
                );
                if !placeholder
                    && val_unquoted
                        .as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphanumeric())
                {
                    return true;
                }
            }
            search = after;
        }
    }
    false
}

fn contains_banned_proxy(line: &str, tool: &str) -> bool {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("FROM ") {
        let img = rest.trim_start();
        if img == tool
            || img.starts_with(&format!("{tool}:"))
            || img.starts_with(&format!("{tool}@"))
            || img.contains(&format!("/{tool}:"))
            || img.contains(&format!("/{tool}@"))
            || img.ends_with(&format!("/{tool}"))
        {
            return true;
        }
    }
    if let Some(idx) = trimmed.find("image:") {
        let rest = &trimmed[idx + "image:".len()..];
        if rest.contains(tool) {
            return true;
        }
    }
    false
}

fn contains_ingress_class_nginx(line: &str) -> bool {
    if let Some(idx) = line.find("ingressClassName:") {
        let val = line[idx + "ingressClassName:".len()..]
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        return val == "nginx";
    }
    false
}

fn contains_go_query_password(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if let Some(pos) = lower.find("password") {
        let rest = &line[pos..];
        if (rest.contains('=') && rest.contains("query.Get")) || rest.contains("Param(") {
            return true;
        }
    }
    false
}

fn contains_qwen2(line: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find("qwen2") {
        let after = &rest[pos + "qwen2".len()..];
        if !after.starts_with('_') {
            return true;
        }
        rest = after;
    }
    false
}

fn find_nonsemver_first_party_image(line: &str) -> Option<String> {
    let idx = line.find("image:")?;
    let after = line[idx + "image:".len()..].trim_start().trim_start_matches('"').trim_start_matches('\'');
    let prefixes = [
        "ghcr.io/luxfi/",
        "ghcr.io/hanzoai/",
        "ghcr.io/zooai/",
        "ghcr.io/parsdao/",
        "ghcr.io/adnexus/",
        "ghcr.io/hanzobot/",
        "ghcr.io/zenlm/",
    ];
    if !prefixes.iter().any(|p| after.starts_with(p)) {
        return None;
    }
    let img: String = after
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != '#')
        .collect();
    if img.contains("@sha256:") {
        return None;
    }
    let Some((_, tag)) = img.rsplit_once(':') else {
        return Some(img);
    };
    if is_strict_semver_tag(tag) {
        None
    } else {
        Some(img)
    }
}

pub(crate) fn is_strict_semver_tag(tag: &str) -> bool {
    let core = tag.strip_prefix('v').unwrap_or(tag);
    let mut parts = core.split('.');
    let (Some(a), Some(b), Some(c), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !a.is_empty()
        && !b.is_empty()
        && !c.is_empty()
        && a.bytes().all(|x| x.is_ascii_digit())
        && b.bytes().all(|x| x.is_ascii_digit())
        && c.bytes().all(|x| x.is_ascii_digit())
}

fn is_legacy_nonsemver(img: &str) -> bool {
    img.contains("hanzoai/replicate:0.8.0-amd64")
        || img.contains("hanzoai/kv:9")
        || img.contains("hanzoai/console:3.158.0-amd64")
        || img.contains("hanzoai/bootnode:0.0.1-web")
        || img.contains("hanzoai/otel-collector:sha-")
        || img.contains("hanzoai/s3-mount:sha-")
}

pub(crate) fn contains_raw_postgres_image(line: &str) -> bool {
    let trimmed = line.trim_start();
    let val = if let Some(r) = trimmed.strip_prefix("image:") {
        r
    } else if let Some(r) = trimmed.strip_prefix("repository:") {
        r
    } else {
        return false;
    };
    let img = val
        .trim_start()
        .trim_matches('"')
        .trim_matches('\'')
        .split_whitespace()
        .next()
        .unwrap_or("");
    let stripped = img
        .strip_prefix("docker.io/")
        .unwrap_or(img);
    let stripped = stripped.strip_prefix("library/").unwrap_or(stripped);
    for exact in ["postgres", "postgresql", "ghcr.io/hanzoai/postgres"] {
        if stripped == exact
            || stripped.starts_with(&format!("{exact}:"))
            || stripped.starts_with(&format!("{exact}/"))
            || stripped.starts_with(&format!("{exact}@"))
        {
            return true;
        }
    }
    for banned in [
        "bitnami/postgresql",
        "ghcr.io/cloudnative-pg/postgresql",
        "cloudnative-pg",
        "pgvector/pgvector",
        "ankane/pgvector",
        "postgis/postgis",
        "timescale/timescaledb",
        "supabase/postgres",
    ] {
        if img.contains(banned) {
            return true;
        }
    }
    false
}

fn contains_imperative_kubectl(line: &str) -> bool {
    for segment in line.split(['|', ';', '&']) {
        let Some(pos) = segment.find("kubectl") else {
            continue;
        };
        let rest = &segment[pos + "kubectl".len()..];
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        for w in tokens.windows(2) {
            if (w[0] == "set" && w[1] == "image")
                || (w[0] == "rollout" && matches!(w[1], "undo" | "restart"))
            {
                return true;
            }
        }
        if tokens.iter().any(|&t| matches!(t, "edit" | "patch" | "scale")) {
            return true;
        }
    }
    false
}

pub(crate) fn match_poison_lineage(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    for term in [
        "satschel",
        "liquidity.io",
        "liquidityio",
        "equitytable",
        "onyx-plus",
        "morninglineclub",
        "vccross",
    ] {
        if lower.contains(term) {
            return Some(term);
        }
    }
    for wb in ["securegate", "simplici"] {
        if contains_word_bounded(&lower, wb) {
            return Some(wb);
        }
    }
    None
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let before_ok = pos == 0 || !is_word_byte(bytes[pos - 1]);
        let after_ok = pos + nlen == bytes.len() || !is_word_byte(bytes[pos + nlen]);
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn match_unheld_domain(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for dom in [
        "pars.cloud",
        "zoo.exchange",
        "ad.nexus",
        "pars.exchange",
        "spc.network",
        "zoo.id",
        "pars.ai",
        "lux.cash",
        "zoo.vote",
        "hanzo.dao",
    ] {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(dom) {
            let pos = start + rel;
            let before_ok = pos == 0 || !is_host_char(bytes[pos - 1]);
            let after_pos = pos + dom.len();
            let after_ok = after_pos == bytes.len() || !is_host_char(bytes[after_pos]);
            if before_ok && after_ok {
                return Some(dom);
            }
            start = pos + 1;
        }
    }
    None
}

fn is_host_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn contains_insecure_skip_verify_true(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if let Some(pos) = lower.find("insecureskipverify") {
        let after = lower[pos + "insecureskipverify".len()..].trim_start();
        if let Some(rest) = after.strip_prefix(':').or_else(|| after.strip_prefix('=')) {
            let val = rest
                .trim_start()
                .trim_matches('"')
                .trim_matches('\'')
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(',');
            return val == "true";
        }
    }
    false
}

fn contains_yaml_bool_true(line: &str, key: &str) -> bool {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix(&format!("{key}:")) {
        let val = rest
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        return val == "true";
    }
    false
}

fn match_forbidden_pq_primitive(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    if contains_word_bounded(&lower, "ringtail") {
        return Some("ringtail");
    }
    if contains_word_bounded(&lower, "x-wing") || contains_word_bounded(&lower, "xwing") {
        return Some("x-wing");
    }
    None
}

// ── Cross-file checks ────────────────────────────────────────────────────────

fn check_one_value_one_home(root: &Path, yaml_files: &[String], report: &mut GuardReport) {
    for rel in yaml_files {
        if !rel.starts_with("infra/k8s/")
            || rel.starts_with("infra/k8s/operator/")
            || rel.starts_with("infra/k8s/hanzo-cd/")
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let mut kind = String::new();
        let mut name = String::new();
        let mut ns = String::new();
        let flush = |kind: &mut String,
                     name: &mut String,
                     ns: &mut String,
                     report: &mut GuardReport| {
            if (kind == "Deployment" || kind == "StatefulSet") && !name.is_empty() {
                let eff_ns = if ns.is_empty() { "hanzo" } else { ns.as_str() };
                let chart_val = format!("charts/app/values/{eff_ns}/{name}.yaml");
                if root.join(&chart_val).is_file() {
                    report.push(
                        Severity::Error,
                        "one-value-one-home",
                        rel,
                        None,
                        format!("declares {eff_ns}/{name}, also charted in {chart_val}"),
                        None,
                    );
                }
            }
            kind.clear();
            name.clear();
            ns.clear();
        };
        for line in text.lines() {
            if line.trim() == "---" {
                flush(&mut kind, &mut name, &mut ns, report);
                continue;
            }
            if let Some(rest) = line.strip_prefix("kind:") {
                kind = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("  name:") {
                if name.is_empty() {
                    name = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                }
            } else if let Some(rest) = line.strip_prefix("  namespace:") {
                if ns.is_empty() {
                    ns = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                }
            }
        }
        flush(&mut kind, &mut name, &mut ns, report);
    }
}

const PROVIDER_VENDORS: &[&str] = &[
    "OPENAI",
    "ANTHROPIC",
    "OPENROUTER",
    "FIREWORKS",
    "GROQ",
    "TOGETHER",
    "MISTRAL",
    "COHERE",
    "DEEPSEEK",
    "DASHSCOPE",
    "GEMINI",
    "PERPLEXITY",
    "ELEVENLABS",
    "REPLICATE",
    "HUGGINGFACE",
    "XAI",
    "DO_AI",
    "DIGITALOCEAN",
    "AWS_SECRET",
    "AZURE_",
    "GCP_",
];

pub(crate) fn check_provider_credentials(
    root: &Path,
    yaml_files: &[String],
    report: &mut GuardReport,
) {
    let pin_rel = "infra/provider-credentials.allow";
    let pin_path = root.join(pin_rel);
    if !pin_path.is_file() {
        return;
    }
    let Ok(pin_text) = std::fs::read_to_string(&pin_path) else {
        return;
    };
    let pinned: BTreeSet<String> = pin_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();

    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for rel in yaml_files {
        if !rel.starts_with("infra/") && !rel.starts_with("charts/") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        for line in text.lines() {
            let t = line.trim();
            let Some(rest) = t.strip_prefix('-') else {
                continue;
            };
            let candidate = rest.trim();
            if candidate.is_empty()
                || !candidate
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                continue;
            }
            if PROVIDER_VENDORS.iter().any(|v| candidate.contains(v)) {
                found
                    .entry(candidate.to_string())
                    .or_insert_with(|| rel.clone());
            }
        }
    }

    for (name, file) in &found {
        if !pinned.contains(name) {
            report.push(
                Severity::Error,
                "provider-credential-unpinned",
                file,
                None,
                format!(
                    "new provider credential `{name}` synced into cluster — route through hanzoai/egress instead of adding to {pin_rel}"
                ),
                None,
            );
        }
    }
    for name in &pinned {
        if !found.contains_key(name) {
            report.push(
                Severity::Error,
                "provider-credential-stale-pin",
                pin_rel,
                None,
                format!("stale pin `{name}` in {pin_rel} — delete it when no manifest syncs it"),
                None,
            );
        }
    }
}

fn check_identity_hosts_routed(root: &Path, yaml_files: &[String], report: &mut GuardReport) {
    let id_rel = "charts/app/values/hanzo/id.yaml";
    let id_path = root.join(id_rel);
    if !id_path.is_file() {
        return;
    }
    let Ok(id_text) = std::fs::read_to_string(&id_path) else {
        return;
    };
    let Ok(val) = serde_norway::from_str::<serde_norway::Value>(&id_text) else {
        return;
    };
    let catalog_str = val
        .get("env")
        .and_then(|e| e.as_sequence())
        .and_then(|seq| {
            seq.iter().find_map(|item| {
                let name = item.get("name").and_then(|v| v.as_str())?;
                if name == "SPA_IAM_TENANT_CONFIG_JSON" {
                    item.get("value").and_then(|v| v.as_str())
                } else {
                    None
                }
            })
        });
    let Some(catalog_str) = catalog_str else {
        return;
    };
    let Ok(catalog_obj) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(catalog_str)
    else {
        return;
    };

    let mut routed = BTreeSet::new();
    if let Some(hosts) = val
        .get("ingress")
        .and_then(|i| i.get("hosts"))
        .and_then(|h| h.as_sequence())
    {
        for h in hosts {
            if let Some(s) = h.as_str() {
                routed.insert(s.to_string());
            } else if let Some(s) = h.get("host").and_then(|v| v.as_str()) {
                routed.insert(s.to_string());
            }
        }
    }

    for rel in yaml_files {
        if !rel.starts_with("charts/app/values/") && rel != "infra/k8s/ingress/routes.yaml" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        collect_routed_hosts_from_text(&text, &mut routed);
    }

    for host in catalog_obj.keys() {
        if !routed.contains(host) {
            report.push(
                Severity::Warn,
                "unrouted-identity-host",
                id_rel,
                None,
                format!("catalog host `{host}` has no matching ingress host or Host() rule"),
                None,
            );
        }
    }
}

fn collect_routed_hosts_from_text(text: &str, routed: &mut BTreeSet<String>) {
    for line in text.lines() {
        // Match Host(`foo.bar`)
        let mut rest = line;
        while let Some(pos) = rest.find("Host(`") {
            let after = &rest[pos + "Host(`".len()..];
            if let Some(end) = after.find('`') {
                routed.insert(after[..end].to_string());
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
        // Match `- host: foo.bar` or `host: foo.bar`
        let trimmed = line.trim();
        let trimmed = trimmed.strip_prefix('-').map(str::trim).unwrap_or(trimmed);
        if let Some(after) = trimmed.strip_prefix("host:") {
            let h = after
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !h.is_empty()
                && h.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
            {
                routed.insert(h.to_string());
            }
        }
    }
}

fn check_push_isolation_manifests(root: &Path, yaml_files: &[String], report: &mut GuardReport) {
    let mut secret_refs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in yaml_files {
        if !rel.starts_with("infra/k8s/hanzo-build/") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if is_comment_line(line) {
                continue;
            }
            if let Some(pos) = line.find("push-") {
                let name: String = line[pos..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                if matches!(
                    name.as_str(),
                    "push-hanzoai" | "push-luxfi" | "push-zooai" | "push-parsdao"
                ) {
                    secret_refs
                        .entry(name)
                        .or_default()
                        .push(format!("{rel}:{}", idx + 1));
                }
            }
        }
        // Ensure no single manifest wires multiple org push secrets into the same runner pod spec.
        let mut distinct_in_file: BTreeSet<&str> = BTreeSet::new();
        for org_sec in ["push-hanzoai", "push-luxfi", "push-zooai", "push-parsdao"] {
            if text.contains(org_sec) {
                distinct_in_file.insert(org_sec);
            }
        }
        if distinct_in_file.len() > 1 && text.contains("kind: Pod") {
            report.push(
                Severity::Error,
                "push-isolation-multi-org-pod",
                rel,
                None,
                format!(
                    "single Pod manifest references multiple org push secrets ({})",
                    distinct_in_file.into_iter().collect::<Vec<_>>().join(", ")
                ),
                None,
            );
        }
    }
    let _ = secret_refs;
}

// ── Live GHCR push-isolation matrix verifier (pure Rust, zero bash/jq/curl) ─

pub async fn verify_push_isolation(
    ctx: Option<&str>,
    namespace: &str,
    orgs: &[String],
    as_json: bool,
) -> Result<bool> {
    if orgs.is_empty() {
        bail!("at least one org is required for push isolation check");
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let probe = format!("probe-isolation-{}", std::process::id());
    let controls = ["kubernetes", "microsoft", "github"];

    let mut fingerprints = BTreeMap::new();
    let mut tokens = BTreeMap::new();
    for org in orgs {
        match read_push_secret(ctx, namespace, org) {
            Ok((fp, tok)) => {
                fingerprints.insert(org.clone(), fp);
                tokens.insert(org.clone(), tok);
            }
            Err(_) => {
                fingerprints.insert(org.clone(), "<missing>".to_string());
            }
        }
    }

    let first = &orgs[0];
    let mut neg_ok = true;
    for ctrl in controls {
        let verdict = match tokens.get(first) {
            Some(tok) => try_ghcr_push(&client, tok, ctrl, &probe).await,
            None => "nocred".to_string(),
        };
        if verdict != "refused" {
            neg_ok = false;
        }
    }
    let pos = match tokens.get(first) {
        Some(tok) => try_ghcr_push(&client, tok, first, &probe).await,
        None => "nocred".to_string(),
    };
    if !neg_ok || pos != "ALLOW" {
        bail!(
            "INCONCLUSIVE: push-isolation probe cannot discriminate allow vs refuse (pos={pos}, neg_ok={neg_ok})"
        );
    }

    let mut matrix: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut fail = false;
    for src in orgs {
        let mut row = BTreeMap::new();
        for tgt in orgs {
            let verdict = match tokens.get(src) {
                Some(tok) => try_ghcr_push(&client, tok, tgt, &probe).await,
                None => "nocred".to_string(),
            };
            let ok = if src == tgt {
                verdict == "ALLOW"
            } else {
                verdict == "refused"
            };
            if !ok {
                fail = true;
            }
            row.insert(tgt.clone(), verdict);
        }
        matrix.insert(src.clone(), row);
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "passed": !fail,
                "fingerprints": fingerprints,
                "matrix": matrix,
            }))?
        );
    } else {
        println!("## Push Isolation Fingerprints");
        for (o, fp) in &fingerprints {
            println!("  push-{o:<10} {fp}");
        }
        println!("\n## Isolation Matrix (ALLOW on diagonal, refused off-diagonal)");
        for (src, row) in &matrix {
            let cells: Vec<String> = orgs
                .iter()
                .map(|t| format!("{t}={}", row.get(t).map(String::as_str).unwrap_or("?")))
                .collect();
            println!("  push-{src:<10} {}", cells.join("  "));
        }
        if !fail {
            println!("\nPASS — each credential pushes only to its own org.");
        } else {
            println!("\nFAIL — a credential reaches an org that is not its own.");
        }
    }
    Ok(!fail)
}

fn read_push_secret(ctx: Option<&str>, ns: &str, org: &str) -> Result<(String, String)> {
    let mut cmd = Command::new("kubectl");
    if let Some(c) = ctx {
        cmd.args(["--context", c]);
    }
    let out = cmd
        .args([
            "-n",
            ns,
            "get",
            "secret",
            &format!("push-{org}"),
            "-o",
            "jsonpath={.data.\\.dockerconfigjson}",
        ])
        .output()
        .context("invoking kubectl get secret")?;
    if !out.status.success() {
        bail!("secret push-{org} unavailable");
    }
    let b64 = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if b64.is_empty() {
        bail!("empty .dockerconfigjson");
    }
    let mut hasher = Sha256::new();
    hasher.update(b64.as_bytes());
    let fp = format!("{:x}", hasher.finalize())[..16].to_string();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .context("base64 decode .dockerconfigjson")?;
    let json: serde_json::Value = serde_json::from_slice(&decoded)?;
    let ghcr = json
        .pointer("/auths/ghcr.io")
        .context("missing auths[ghcr.io]")?;
    let password = if let Some(p) = ghcr
        .get("password")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        p.to_string()
    } else {
        let auth_b64 = ghcr
            .get("auth")
            .and_then(|v| v.as_str())
            .context("missing auth field")?;
        let auth_raw = base64::engine::general_purpose::STANDARD.decode(auth_b64.as_bytes())?;
        let auth_str = String::from_utf8(auth_raw)?;
        auth_str
            .split_once(':')
            .map(|(_, p)| p.to_string())
            .unwrap_or(auth_str)
    };
    let bearer = base64::engine::general_purpose::STANDARD.encode(password.as_bytes());
    Ok((fp, bearer))
}

async fn try_ghcr_push(
    client: &reqwest::Client,
    bearer_token: &str,
    target_org: &str,
    probe: &str,
) -> String {
    let url = format!("https://ghcr.io/v2/{target_org}/{probe}/blobs/uploads/");
    let Ok(resp) = client
        .post(&url)
        .header("Authorization", format!("Bearer {bearer_token}"))
        .send()
        .await
    else {
        return "HTTP000".to_string();
    };
    let code = resp.status().as_u16();
    match code {
        201 | 202 => {
            if let Some(loc) = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
            {
                let _ = client
                    .delete(loc)
                    .header("Authorization", format!("Bearer {bearer_token}"))
                    .send()
                    .await;
            }
            "ALLOW".to_string()
        }
        401 | 403 => "refused".to_string(),
        other => format!("HTTP{other}"),
    }
}

// ── Pre-push ZT-only Factory guard + JSONL audit log ─────────────────────────

pub fn validate_pre_push_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        bail!("refusing git push: empty remote URL");
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("git://") {
        bail!(
            "refusing unencrypted git push to `{trimmed}`: plaintext http:// and git:// transports are forbidden; use PQ ZT SSH (git@git.hanzo.zt:<org>/<repo>.git)"
        );
    }
    let host = extract_git_host(trimmed)
        .ok_or_else(|| anyhow::anyhow!("refusing git push: cannot parse host from `{trimmed}`"))?;
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lc == "github.com" || host_lc.ends_with(".github.com") {
        bail!("refusing to push to GitHub ({host_lc}): Hanzo Factory over ZT (`*.hanzo.zt` / `git.zt`) is the only permitted push destination");
    }
    if host_lc == "git.zt"
        || host_lc == "factory.hanzo.zt"
        || host_lc.ends_with(".hanzo.zt")
        || host_lc == "git-ssh.hanzo.svc"
    {
        return Ok(host_lc);
    }
    bail!(
        "refusing to push to non-ZT remote (`{trimmed}` -> `{host_lc}`): only Hanzo Zero Trust native fabric (`git.hanzo.zt` / `ssh.hanzo.zt` / `git.zt`) is permitted"
    )
}

fn extract_git_host(url: &str) -> Option<String> {
    if let Some(rest) = url
        .strip_prefix("ssh://")
        .or_else(|| url.strip_prefix("https://"))
    {
        let authority = rest.split('/').next()?;
        let hostport = authority.rsplit('@').next()?;
        let host = hostport.split(':').next()?;
        if !host.is_empty() {
            return Some(host.to_string());
        }
    } else if let Some((lhs, _)) = url.split_once(':') {
        if !lhs.contains('/') {
            let host = lhs.rsplit('@').next()?;
            if !host.is_empty() {
                return Some(host.to_string());
            }
        }
    }
    None
}

fn run_pre_push(root: &Path, remote: &str, url: &str, as_json: bool) -> Result<()> {
    let resolved_host = validate_pre_push_url(url)?;
    let audit_dir = std::env::var("HANZO_AUDIT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".hanzo")
                .join("audit")
        });
    std::fs::create_dir_all(&audit_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o700));
    }
    let audit_log = audit_dir.join("git-push.jsonl");
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let head_sha = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "-q", "HEAD"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let head_ref = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["symbolic-ref", "-q", "HEAD"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HEAD".to_string());
    let record = serde_json::json!({
        "timestamp": ts,
        "remote": remote,
        "remote_url": url,
        "resolved_host": resolved_host,
        "repo_path": root.display().to_string(),
        "ref": head_ref,
        "commit_sha": head_sha,
    });
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&audit_log)?;
    writeln!(f, "{}", serde_json::to_string(&record)?)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&record)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_detects_secrets_banned_tooling_poison_and_python() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("charts/app/values/hanzo")).unwrap();
        std::fs::create_dir_all(dir.path().join("infra/k8s/demo")).unwrap();
        std::fs::create_dir_all(dir.path().join("scripts")).unwrap();

        std::fs::write(
            dir.path().join("scripts/evil.py"),
            "print('python not allowed')\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("charts/app/values/hanzo/app.yaml"),
            "image:\n  repository: postgres\n  tag: latest\npassword: hunter2\ninsecureSkipVerify: true\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("infra/k8s/demo/bad.yaml"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  hostNetwork: true\n  containers:\n  - name: web\n    image: ghcr.io/hanzoai/web:latest\n    securityContext:\n      privileged: true\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("infra/k8s/demo/poison.yaml"),
            "# vendor: satschel\n# domain: pars.cloud\nhost: pars.cloud\n",
        )
        .unwrap();

        let report = scan_repo(dir.path(), false).unwrap();
        assert!(!report.passed);
        let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        for expected in [
            "no-python",
            "raw-postgres-image",
            "hardcoded-password",
            "insecure-skip-verify",
            "container-host-network",
            "container-privileged",
            "nonsemver-image",
            "poison-lineage",
            "unheld-domain",
        ] {
            assert!(rules.contains(expected), "missing rule `{expected}` in {rules:?}");
        }
    }

    #[test]
    fn guard_passes_clean_repo_and_respects_kms_secret_and_comments() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("charts/app/values/hanzo")).unwrap();
        std::fs::write(
            dir.path().join("charts/app/values/hanzo/cloud.yaml"),
            "# password: not-a-secret-comment\nimage:\n  repository: oci.hanzo.ai/hanzoai/sql\n  tag: 19.0.3\n  digest: sha256:a15c51709b39cfa59a7ffb4e0815f5272dcaa866c926d120b73f33f0d14e4e8e\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("charts/app/values/hanzo/kms.yaml"),
            "kind: KMSSecret\nrename:\n  password: DB_PASSWORD\n",
        )
        .unwrap();

        let report = scan_repo(dir.path(), false).unwrap();
        assert!(report.passed, "unexpected findings: {:?}", report.findings);
        assert_eq!(report.errors, 0);
    }

    #[cfg(unix)]
    #[test]
    fn guard_allows_llm_md_symlinks_but_blocks_copies_and_handoff_slop() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("LLM.md"), "# Project Memory\n").unwrap();
        std::os::unix::fs::symlink("LLM.md", dir.path().join("CLAUDE.md")).unwrap();
        std::os::unix::fs::symlink("LLM.md", dir.path().join("AGENTS.md")).unwrap();
        std::os::unix::fs::symlink("LLM.md", dir.path().join("GEMINI.md")).unwrap();

        let ok = scan_repo(dir.path(), false).unwrap();
        assert!(ok.passed, "LLM.md symlinks must pass: {:?}", ok.findings);

        // Non-symlink duplicate copy and HANDOFF slop must fail.
        std::fs::write(dir.path().join("QWEN.md"), "duplicate copy\n").unwrap();
        std::fs::write(dir.path().join("HANDOFF-Q1.md"), "session dump\n").unwrap();
        std::fs::write(dir.path().join(".cursorrules"), "rules\n").unwrap();
        let bad = scan_repo(dir.path(), false).unwrap();
        assert!(!bad.passed);
        assert_eq!(
            bad.findings.iter().filter(|f| f.rule == "ai-slop-file").count(),
            3
        );
    }

    #[test]
    fn guard_enforces_provider_credentials_allowlist_both_directions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("infra")).unwrap();
        std::fs::create_dir_all(dir.path().join("charts/app/values/hanzo")).unwrap();
        std::fs::write(
            dir.path().join("infra/provider-credentials.allow"),
            "ANTHROPIC_API_KEY\nSTALE_OPENAI_KEY\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("charts/app/values/hanzo/api.yaml"),
            "keys:\n  - ANTHROPIC_API_KEY\n  - GROQ_API_KEY\n",
        )
        .unwrap();

        let report = scan_repo(dir.path(), false).unwrap();
        assert!(!report.passed);
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule == "provider-credential-unpinned" && f.message.contains("GROQ_API_KEY")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule == "provider-credential-stale-pin" && f.message.contains("STALE_OPENAI_KEY")));
    }

    #[test]
    fn pre_push_url_validation_allows_only_zt_factory() {
        assert!(validate_pre_push_url("git@git.hanzo.zt:hanzoai/cli.git").is_ok());
        assert!(validate_pre_push_url("ssh://git@ssh.hanzo.zt:2222/hanzo-inc/universe.git").is_ok());
        assert!(validate_pre_push_url("git@git.zt:hanzoai/cli.git").is_ok());
        assert!(validate_pre_push_url("git@github.com:hanzoai/cli.git").is_err());
        assert!(validate_pre_push_url("https://github.com/hanzoai/cli.git").is_err());
        assert!(validate_pre_push_url("http://git.hanzo.zt/hanzoai/cli.git").is_err());
        assert!(validate_pre_push_url("git://git.hanzo.zt/hanzoai/cli.git").is_err());
    }

    #[test]
    fn semver_and_poison_helpers_avoid_false_positives() {
        assert!(is_strict_semver_tag("v1.2.3"));
        assert!(is_strict_semver_tag("1.2.3"));
        assert!(!is_strict_semver_tag("latest"));
        assert!(!is_strict_semver_tag("v1.2.3-blsfix"));
        assert!(match_poison_lineage("simplicity is a virtue").is_none());
        assert!(match_poison_lineage("vendor: Simplici").is_some());
        assert!(match_poison_lineage("https://liquidity.io/app").is_some());
        assert!(match_poison_lineage("market-making liquidity pool").is_none());
    }
}
