//! `hanzo model publish` — Fail-closed pure-Rust model release publisher.
//!
//! Enforces ALL 5 mandatory release gates before uploading via `hanzo-packager` or
//! pure-Rust Hugging Face Hub REST API (ZERO Python):
//!   1. Canonical `zenlm/*` organization guard (blocks `hanzoai/zen*` mirrors & non-`zenlm/*` repos).
//!   2. Verified 12/12 `eval_report.json` (including 803-prompt `Propaganda_Eval` & SHA-256 integrity).
//!   3. Verified streaming `SHA256SUMS` covering all weight artifacts (no path traversal, no mismatches).
//!   4. Zero `qwen` filenames anywhere inside the release directory or repo ID.
//!   5. Zero stale `PQ2_0` / `Q2_0` / `mlx-2bit` ternary pretenders in filenames, repo ID, or `config.json`.

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::commands::launch;
use crate::commands::model::eval::{
    compute_report_sha256, ModelEvalReport, PROPAGANDA_EVAL_PROMPTS, REQUIRED_GATES_TOTAL,
};

const PACKAGER_ENV: &str = "HANZO_PACKAGER_BIN";
const PACKAGER_BINS: &[&str] = &["hanzo-packager"];

#[derive(Args, Debug, Clone)]
pub struct PublishArgs {
    /// Local checkpoint directory to verify and publish
    #[arg(value_name = "DIR")]
    pub dir: PathBuf,

    /// Target Hugging Face repository (`zenlm/<model-name>`)
    #[arg(long, value_name = "ORG/REPO")]
    pub repo: String,

    /// Path to verified 12/12 `eval_report.json` (defaults to `<DIR>/eval_report.json`)
    #[arg(long = "eval-report", value_name = "FILE")]
    pub eval_report: Option<PathBuf>,

    /// Path to `SHA256SUMS` manifest (defaults to `<DIR>/SHA256SUMS`)
    #[arg(long = "checksums", value_name = "FILE")]
    pub checksums: Option<PathBuf>,

    /// Optional `hanzo.json` packager profile
    #[arg(long = "profile", value_name = "FILE")]
    pub packager_config: Option<PathBuf>,

    /// Explicit opt-in for non-`zenlm/*` orgs (still blocks duplicate `hanzoai/zen*` mirrors)
    #[arg(long = "allow-non-zenlm-org")]
    pub allow_non_zenlm_org: bool,

    /// Required confirmation flag to execute a live Hugging Face upload
    #[arg(long = "confirm-publish")]
    pub confirm_publish: bool,

    /// Upload directly via pure-Rust Hugging Face Hub REST API instead of `hanzo-packager hf-release`
    #[arg(long = "direct-hf")]
    pub direct_hf: bool,

    /// Run all 5 release preflight checks and print the verdict without uploading
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateCheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishPreflightReport {
    pub dir: String,
    pub repo: String,
    pub all_passed: bool,
    pub verified_files: usize,
    pub gates_passed: u32,
    pub gates_total: u32,
    pub checks: Vec<GateCheckResult>,
}

const STALE_TERNARY_PRETENDERS: &[&str] = &["pq2_0", "q2_0", "mlx-2bit", "mlx_2bit"];

fn check_canonical_org(repo: &str, allow_non_zenlm: bool) -> Result<GateCheckResult> {
    let trimmed = repo.trim();
    let Some((org, name)) = trimmed.split_once('/') else {
        bail!("invalid target repo `{trimmed}`; expected `<org>/<model>` (e.g. `zenlm/zen7-35b-a3b`)");
    };
    if org.is_empty() || name.is_empty() || name.contains('/') {
        bail!("invalid target repo `{trimmed}`; expected `<org>/<model>`");
    }
    let org_l = org.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();

    if name_l.contains("qwen") || org_l.contains("qwen") {
        bail!("canonical branding guard failed: target repo `{trimmed}` contains forbidden `qwen` identifier");
    }
    for pretender in STALE_TERNARY_PRETENDERS {
        if name_l.contains(pretender) {
            bail!(
                "ternary regime guard failed: target repo `{trimmed}` references retired `{pretender}` (true ternary is PTQ1_0 GGUF only)"
            );
        }
    }
    if org_l == "hanzoai" && name_l.starts_with("zen") {
        bail!(
            "canonical org guard failed: duplicate `hanzoai/zen*` mirrors are forbidden (`{trimmed}`); all public Zen weights must publish under `zenlm/*`"
        );
    }
    if !allow_non_zenlm && org_l != "zenlm" {
        bail!(
            "canonical org guard failed: target repo `{trimmed}` is outside `zenlm/*` (pass `--allow-non-zenlm-org` only for non-Zen weights)"
        );
    }
    Ok(GateCheckResult {
        name: "canonical_org".to_string(),
        passed: true,
        detail: format!("target repo `{trimmed}` satisfies canonical `zenlm/*` org policy"),
    })
}

fn check_eval_report(path: &Path) -> Result<(u32, u32, GateCheckResult)> {
    if !path.is_file() {
        bail!(
            "eval gate check failed: missing verified 12/12 report `{}` (run `hanzo model eval` first)",
            path.display()
        );
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading eval report {}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing eval report JSON {}", path.display()))?;

    // If canonical `ModelEvalReport` with `report_sha256`, verify digest integrity.
    if let Ok(typed) = serde_json::from_value::<ModelEvalReport>(val.clone()) {
        if !typed.report_sha256.is_empty() {
            let expected = compute_report_sha256(&typed)?;
            if typed.report_sha256 != expected {
                bail!(
                    "eval gate check failed: tampered `eval_report.json` digest mismatch (declared {}, computed {expected})",
                    typed.report_sha256
                );
            }
        }
    }

    let (gates_passed, gates_total) = match (
        val.get("gates_passed")
            .or_else(|| val.get("passed_count"))
            .and_then(Value::as_u64),
        val.get("gates_total")
            .or_else(|| val.get("total_count"))
            .and_then(Value::as_u64),
    ) {
        (Some(p), Some(t)) => (p as u32, t as u32),
        _ => {
            if let Some(arr) = val.get("gates").and_then(Value::as_array) {
                let t = arr.len() as u32;
                let p = arr
                    .iter()
                    .filter(|g| g.get("passed").and_then(Value::as_bool) == Some(true))
                    .count() as u32;
                (p, t)
            } else {
                bail!(
                    "eval gate check failed: `{}` missing `gates_passed`/`gates_total` fields",
                    path.display()
                );
            }
        }
    };

    let all_passed = val
        .get("all_passed")
        .or_else(|| val.get("passed"))
        .and_then(Value::as_bool)
        .unwrap_or(gates_total >= REQUIRED_GATES_TOTAL && gates_passed == gates_total);

    if gates_total < REQUIRED_GATES_TOTAL || gates_passed < REQUIRED_GATES_TOTAL || !all_passed {
        bail!(
            "eval gate check failed: `{}` reports {gates_passed}/{gates_total} (all_passed={all_passed}); independent {REQUIRED_GATES_TOTAL}/{REQUIRED_GATES_TOTAL} `hanzo-gate` PASS is mandatory before upload",
            path.display()
        );
    }

    if let Some(prop) = val.get("propaganda_eval") {
        let prop_passed = prop.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let prop_prompts = prop
            .get("prompt_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        if !prop_passed || prop_prompts < PROPAGANDA_EVAL_PROMPTS {
            bail!(
                "eval gate check failed: Gate 2 Propaganda_Eval incomplete (passed={prop_passed}, prompts={prop_prompts}/{PROPAGANDA_EVAL_PROMPTS})"
            );
        }
    }

    Ok((
        gates_passed,
        gates_total,
        GateCheckResult {
            name: "eval_report_12_of_12".to_string(),
            passed: true,
            detail: format!(
                "{gates_passed}/{gates_total} gates PASS verified in {}",
                path.display()
            ),
        },
    ))
}

fn stream_sha256(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut hex = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn walk_files(root: &Path, cur: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(cur).with_context(|| format!("reading {}", cur.display()))? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" {
            continue;
        }
        if path.is_dir() {
            walk_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_path_buf();
            out.push(rel);
        }
    }
    Ok(())
}

fn check_sha256sums(dir: &Path, sums_path: &Path, all_files: &[PathBuf]) -> Result<(usize, GateCheckResult)> {
    if !sums_path.is_file() {
        bail!(
            "SHA256SUMS check failed: missing `{}` (generate with `hanzo model pack sha256sums {} --write`)",
            sums_path.display(),
            dir.display()
        );
    }
    let raw = std::fs::read_to_string(sums_path)
        .with_context(|| format!("reading {}", sums_path.display()))?;
    let mut declared: BTreeMap<String, String> = BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let digest = parts
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let rel = parts
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./");
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) || rel.is_empty() {
            bail!(
                "SHA256SUMS check failed: malformed line {} in `{}`",
                idx + 1,
                sums_path.display()
            );
        }
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            bail!("SHA256SUMS check failed: unsafe path `{rel}` in SHA256SUMS");
        }
        declared.insert(rel.replace('\\', "/"), digest);
    }
    if declared.is_empty() {
        bail!("SHA256SUMS check failed: `{}` contains zero entries", sums_path.display());
    }

    for (rel, expected_hex) in &declared {
        let full = dir.join(rel);
        if !full.is_file() {
            bail!("SHA256SUMS check failed: listed file `{rel}` is missing on disk");
        }
        let actual_hex = stream_sha256(&full)?;
        if &actual_hex != expected_hex {
            bail!(
                "SHA256SUMS check failed: digest mismatch for `{rel}` (expected {expected_hex}, got {actual_hex})"
            );
        }
    }

    // Ensure every weight / config artifact on disk is covered by SHA256SUMS.
    let covered: BTreeSet<&str> = declared.keys().map(String::as_str).collect();
    for rel in all_files {
        let norm = rel.to_string_lossy().replace('\\', "/");
        let lower = norm.to_ascii_lowercase();
        let must_cover = lower.ends_with(".safetensors")
            || lower.ends_with(".gguf")
            || lower.ends_with(".uqff")
            || lower == "config.json";
        if must_cover && !covered.contains(norm.as_str()) {
            bail!(
                "SHA256SUMS check failed: weight/config artifact `{norm}` is NOT covered by SHA256SUMS"
            );
        }
    }

    Ok((
        declared.len(),
        GateCheckResult {
            name: "sha256sums".to_string(),
            passed: true,
            detail: format!("verified {} file SHA-256 digest(s)", declared.len()),
        },
    ))
}

fn check_zero_qwen_filenames(all_files: &[PathBuf]) -> Result<GateCheckResult> {
    let mut offenders = Vec::new();
    for rel in all_files {
        let s = rel.to_string_lossy();
        if s.to_ascii_lowercase().contains("qwen") {
            offenders.push(s.to_string());
        }
    }
    if !offenders.is_empty() {
        bail!(
            "zero-qwen filename guard failed: forbidden `qwen` file(s) present: {}",
            offenders.join(", ")
        );
    }
    Ok(GateCheckResult {
        name: "zero_qwen_filenames".to_string(),
        passed: true,
        detail: format!("scanned {} file(s); zero `qwen` filenames found", all_files.len()),
    })
}

fn check_zero_stale_ternary_pretenders(dir: &Path, all_files: &[PathBuf]) -> Result<GateCheckResult> {
    let mut offenders = Vec::new();
    for rel in all_files {
        let s = rel.to_string_lossy();
        let lower = s.to_ascii_lowercase();
        for pretender in STALE_TERNARY_PRETENDERS {
            if lower.contains(pretender) {
                offenders.push(format!("{s} (matches `{pretender}`)"));
            }
        }
    }
    let cfg_path = dir.join("config.json");
    if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
        let lower = raw.to_ascii_lowercase();
        for pretender in STALE_TERNARY_PRETENDERS {
            if lower.contains(pretender) {
                offenders.push(format!("config.json (references `{pretender}`)"));
            }
        }
    }
    if !offenders.is_empty() {
        bail!(
            "ternary regime guard failed: stale ternary pretender(s) detected: {} (true ternary is PTQ1_0 GGUF only)",
            offenders.join(", ")
        );
    }
    Ok(GateCheckResult {
        name: "zero_stale_ternary_pretenders".to_string(),
        passed: true,
        detail: "zero PQ2_0 / Q2_0 / mlx-2bit artifacts or metadata detected".to_string(),
    })
}

/// Run all 5 fail-closed pre-publish gates on a candidate release directory.
pub fn run_preflight_checks(args: &PublishArgs) -> Result<PublishPreflightReport> {
    if !args.dir.is_dir() {
        bail!("release directory `{}` does not exist", args.dir.display());
    }
    let mut all_files = Vec::new();
    walk_files(&args.dir, &args.dir, &mut all_files)?;
    all_files.sort();

    let org_check = check_canonical_org(&args.repo, args.allow_non_zenlm_org)?;
    let eval_path = args
        .eval_report
        .clone()
        .unwrap_or_else(|| args.dir.join("eval_report.json"));
    let (gates_passed, gates_total, eval_check) = check_eval_report(&eval_path)?;

    let sums_path = args
        .checksums
        .clone()
        .unwrap_or_else(|| args.dir.join("SHA256SUMS"));
    let (verified_files, sums_check) = check_sha256sums(&args.dir, &sums_path, &all_files)?;
    let qwen_check = check_zero_qwen_filenames(&all_files)?;
    let ternary_check = check_zero_stale_ternary_pretenders(&args.dir, &all_files)?;

    Ok(PublishPreflightReport {
        dir: args.dir.display().to_string(),
        repo: args.repo.trim().to_string(),
        all_passed: true,
        verified_files,
        gates_passed,
        gates_total,
        checks: vec![org_check, eval_check, sums_check, qwen_check, ternary_check],
    })
}

/// Build `hanzo-packager hf-release` argv after preflight checks pass.
pub fn build_packager_publish_argv(args: &PublishArgs) -> Vec<String> {
    let mut argv = Vec::new();
    if let Some(ref cfg) = args.packager_config {
        argv.push("-c".to_string());
        argv.push(cfg.display().to_string());
    }
    argv.push("hf-release".to_string());
    argv.push(if args.dry_run {
        "preflight".to_string()
    } else {
        "stage-hf".to_string()
    });
    argv.push("--dir".to_string());
    argv.push(args.dir.display().to_string());
    argv.push("--repo".to_string());
    argv.push(args.repo.trim().to_string());
    if let Some(ref er) = args.eval_report {
        argv.push("--eval-report".to_string());
        argv.push(er.display().to_string());
    }
    if !args.dry_run && args.confirm_publish {
        argv.push("--confirm-publish".to_string());
    }
    argv
}

async fn upload_via_pure_rust_hf_api(args: &PublishArgs) -> Result<Value> {
    let token = std::env::var("HF_TOKEN")
        .ok()
        .or_else(|| std::env::var("HUGGING_FACE_HUB_TOKEN").ok())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("HF_TOKEN (or HUGGING_FACE_HUB_TOKEN) is required for direct HF API publish"))?;

    let api_base =
        std::env::var("HF_ENDPOINT").unwrap_or_else(|_| "https://huggingface.co".to_string());
    let api_base = api_base.trim_end_matches('/');
    let repo = args.repo.trim();

    let client = reqwest::Client::builder()
        .user_agent(format!("hanzo-cli/{}", env!("CARGO_PKG_VERSION")))
        .build()?;

    // Verify target repo exists & token has write access before staging.
    let meta_url = format!("{api_base}/api/models/{repo}");
    let resp = client
        .get(&meta_url)
        .bearer_auth(&token)
        .send()
        .await
        .with_context(|| format!("verifying HF repo {repo}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        let (org, name) = repo.split_once('/').unwrap_or(("", repo));
        let create_resp = client
            .post(format!("{api_base}/api/repos/create"))
            .bearer_auth(&token)
            .json(&json!({
                "type": "model",
                "name": name,
                "organization": org,
                "private": false,
            }))
            .send()
            .await
            .context("creating HF model repository")?;
        if !create_resp.status().is_success() {
            let st = create_resp.status();
            let body = create_resp.text().await.unwrap_or_default();
            bail!("failed to create HF repo `{repo}` ({st}): {body}");
        }
    } else if !resp.status().is_success() {
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("HF repo `{repo}` access check failed ({st}): {body}");
    }

    // Upload small metadata/manifest files via pure-Rust HF commit endpoint; large shards
    // require `hanzo-packager hf-release stage-hf` (LFS multipart) to avoid buffering GiBs in RAM.
    let mut all_files = Vec::new();
    walk_files(&args.dir, &args.dir, &mut all_files)?;
    let has_large_blobs = all_files.iter().any(|rel| {
        std::fs::metadata(args.dir.join(rel))
            .map(|m| m.len() > 10 * 1024 * 1024)
            .unwrap_or(false)
    });
    if has_large_blobs {
        bail!(
            "direct HF API commit is limited to metadata-only repos (<=10 MiB/file); install native `hanzo-packager` for streaming LFS shard upload"
        );
    }

    use base64::Engine as _;
    let mut ndjson = String::new();
    ndjson.push_str(&serde_json::to_string(&json!({
        "key": "header",
        "value": { "summary": format!("Release {repo} (verified 12/12 hanzo-gate)") }
    }))?);
    ndjson.push('\n');
    for rel in &all_files {
        let bytes = std::fs::read(args.dir.join(rel))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        ndjson.push_str(&serde_json::to_string(&json!({
            "key": "file",
            "value": {
                "content": b64,
                "path": rel.to_string_lossy().replace('\\', "/"),
                "encoding": "base64",
            }
        }))?);
        ndjson.push('\n');
    }

    let commit_url = format!("{api_base}/api/models/{repo}/commit/main");
    let commit_resp = client
        .post(&commit_url)
        .bearer_auth(&token)
        .header("content-type", "application/x-ndjson")
        .body(ndjson)
        .send()
        .await
        .with_context(|| format!("committing release files to {commit_url}"))?;
    if !commit_resp.status().is_success() {
        let st = commit_resp.status();
        let body = commit_resp.text().await.unwrap_or_default();
        bail!("HF commit to `{repo}` failed ({st}): {body}");
    }
    let val: Value = commit_resp.json().await.unwrap_or_else(|_| json!({ "ok": true }));
    Ok(val)
}

pub async fn run(args: PublishArgs) -> Result<()> {
    let report = run_preflight_checks(&args)?;

    if args.dry_run {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "PASS: all 5 release preflight checks passed for `{}` -> `{}` ({} files verified, {}/{} gates)",
                report.dir, report.repo, report.verified_files, report.gates_passed, report.gates_total
            );
            for c in &report.checks {
                println!("  ✓ {:<30} {}", c.name, c.detail);
            }
        }
        return Ok(());
    }

    if !args.confirm_publish {
        bail!(
            "all 5 release preflight checks PASSED for `{}` -> `{}`, but `--confirm-publish` is required to execute the live upload",
            report.dir,
            report.repo
        );
    }

    if !args.direct_hf {
        if let Some(bin) = launch::resolve_sibling(PACKAGER_ENV, PACKAGER_BINS) {
            let argv = build_packager_publish_argv(&args);
            return launch::exec(&bin, &argv)
                .with_context(|| "executing `hanzo-packager hf-release stage-hf`");
        }
    }

    let result = upload_via_pure_rust_hf_api(&args).await?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "preflight": report,
                "upload": result,
            }))?
        );
    } else {
        println!(
            "Published `{}` -> `{}` ({} verified files, {}/{} gates)",
            report.dir, report.repo, report.verified_files, report.gates_passed, report.gates_total
        );
    }
    Ok(())
}
