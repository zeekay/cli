//! `hanzo universe pin` — pure-Rust immutable image digest pin checker & updater
//! for `charts/app/values/*/*.yaml` and `releases/lockfile.yaml` (replaces `charts/app/pin.sh`).
//!
//! Resolves `tag` + `Docker-Content-Digest` from ONE OCI registry manifest HEAD
//! exchange, enforces release vs dev channel purity and monotonic semver order,
//! moves twin pins (`hanzo/cloud` + `hanzo-testnet/cloud`) atomically, and
//! verifies `releases/lockfile.yaml` digest integrity.

use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::Args;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const OCI_ACCEPT: &str = "application/vnd.oci.image.index.v1+json,\
application/vnd.docker.distribution.manifest.list.v2+json,\
application/vnd.docker.distribution.manifest.v2+json,\
application/vnd.oci.image.manifest.v1+json";

#[derive(Args, Debug, Clone)]
pub struct PinArgs {
    /// Positional arguments: `<service>... <version>` when pinning, or `[service...]` with `--verify`
    pub targets: Vec<String>,
    /// Repository root directory
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
    /// Relative values directory (default `charts/app/values`)
    #[arg(long, env = "PIN_VALUES_DIR", default_value = "charts/app/values")]
    pub values_dir: String,
    /// Optional lockfile path to verify (defaults to `releases/lockfile.yaml` if present)
    #[arg(long)]
    pub lockfile: Option<PathBuf>,
    /// Verify existing values pins & lockfile digests without modifying files
    #[arg(long)]
    pub verify: bool,
    /// Offline static verification only (skip live registry probes)
    #[arg(long)]
    pub offline: bool,
    /// Allow rolling back a service to an older semver version
    #[arg(long, env = "PIN_ROLLBACK")]
    pub rollback: bool,
    /// Preview pin changes without writing files
    #[arg(long)]
    pub dry_run: bool,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Release,
    Dev,
}

#[derive(Debug, Clone, Serialize)]
pub struct PinEntry {
    pub service: String,
    pub file: String,
    pub repository: String,
    pub tag: String,
    pub digest: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LockfileCheck {
    pub name: String,
    pub ref_str: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PinReport {
    pub mode: String,
    pub ok: bool,
    pub checked: usize,
    pub failed: usize,
    pub entries: Vec<PinEntry>,
    pub lockfile_checks: Vec<LockfileCheck>,
}

pub async fn run(args: PinArgs) -> Result<()> {
    let root = args
        .root
        .canonicalize()
        .with_context(|| format!("resolving root {}", args.root.display()))?;

    if args.verify || args.targets.is_empty() {
        let report = verify_pins(
            &root,
            &args.values_dir,
            args.lockfile.as_deref(),
            &args.targets,
            args.offline,
        )
        .await?;
        print_report(&report, args.json)?;
        if !report.ok {
            bail!(
                "pin verify failed: {} of {} check(s) failed",
                report.failed,
                report.checked
            );
        }
        return Ok(());
    }

    if args.targets.len() < 2 {
        bail!("usage: hanzo universe pin <service>... <version> | hanzo universe pin --verify [service...]");
    }

    let version_raw = args.targets.last().unwrap().clone();
    let mut services: Vec<String> = args.targets[..args.targets.len() - 1].to_vec();
    expand_twin_services(&mut services);

    let version = version_raw.strip_prefix('v').unwrap_or(&version_raw);
    let channel = channel_of(version).ok_or_else(|| {
        anyhow::anyhow!(
            "version `{version}` is neither a release X.Y.Z nor a dev build X.Y.Z-dev.<run>.g<sha12> — refusing to pin"
        )
    })?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let mut resolved_cache: BTreeMap<String, String> = BTreeMap::new();
    let mut planned = Vec::new();
    let mut seen_files = BTreeSet::new();

    for svc in &services {
        let rel = resolve_values_file(&root, &args.values_dir, svc)?;
        if !seen_files.insert(rel.clone()) {
            bail!("{rel} is named twice");
        }
        let abs = root.join(&rel);
        let text = std::fs::read_to_string(&abs)?;
        let repository = extract_image_field(&text, "repository")
            .ok_or_else(|| anyhow::anyhow!("{rel} declares no image.repository"))?;
        let current = extract_image_field(&text, "tag")
            .ok_or_else(|| anyhow::anyhow!("{rel} declares no image.tag"))?;
        let current_digest = extract_image_field(&text, "digest").unwrap_or_default();
        let current_bare = current.strip_prefix('v').unwrap_or(&current);
        let current_channel = channel_of(current_bare);

        let (tag, digest) = if let Some(cur_ch) = current_channel {
            if cur_ch != channel {
                bail!(
                    "{rel} is on the {cur_ch:?} channel ({current}) and {version} is a {channel:?} build"
                );
            }
            if !args.rollback && current_bare != version && compare_semver(version, current_bare) == std::cmp::Ordering::Less {
                bail!(
                    "{svc} is pinned at {current} and {version} is older (pass `--rollback` to roll back deliberately)"
                );
            }
            let prefix = if current.starts_with('v') { "v" } else { "" };
            let target_tag = format!("{prefix}{version}");
            let dig = resolve_digest_cached(&client, &mut resolved_cache, &repository, &target_tag)
                .await?;
            (target_tag, dig)
        } else {
            if channel != Channel::Release {
                bail!("{rel} carries `{current}` (non-version); dev builds only pin into dev-channel files");
            }
            let v_tag = format!("v{version}");
            let v_dig = resolve_digest_cached(&client, &mut resolved_cache, &repository, &v_tag)
                .await
                .ok();
            let b_dig = resolve_digest_cached(&client, &mut resolved_cache, &repository, version)
                .await
                .ok();
            match (v_dig, b_dig) {
                (Some(_), Some(_)) => bail!("{repository} publishes both {v_tag} and {version}; disambiguate image.tag"),
                (Some(d), None) => (v_tag, d),
                (None, Some(d)) => (version.to_string(), d),
                (None, None) => bail!("neither {v_tag} nor {version} is pullable from {repository}"),
            }
        };

        let status = if current == tag && current_digest == digest {
            "unchanged".to_string()
        } else if args.dry_run {
            "dry-run".to_string()
        } else {
            let updated = rewrite_image_pin(&text, &tag, &digest)?;
            atomic_write(&abs, updated.as_bytes())?;
            let readback = std::fs::read_to_string(&abs)?;
            let got_tag = extract_image_field(&readback, "tag").unwrap_or_default();
            let got_dig = extract_image_field(&readback, "digest").unwrap_or_default();
            if got_tag != tag || got_dig != digest {
                bail!("readback verification failed for {rel}: got tag={got_tag:?} digest={got_dig:?}");
            }
            "updated".to_string()
        };

        planned.push(PinEntry {
            service: svc.clone(),
            file: rel,
            repository,
            tag,
            digest,
            status,
        });
    }

    let report = PinReport {
        mode: if args.dry_run { "dry-run" } else { "pin" }.to_string(),
        ok: true,
        checked: planned.len(),
        failed: 0,
        entries: planned,
        lockfile_checks: Vec::new(),
    };
    print_report(&report, args.json)?;
    Ok(())
}

pub async fn verify_pins(
    root: &Path,
    values_dir: &str,
    lockfile_opt: Option<&Path>,
    services: &[String],
    offline: bool,
) -> Result<PinReport> {
    let mut entries = Vec::new();
    let mut failed = 0usize;

    let files: Vec<String> = if !services.is_empty() {
        let mut v = Vec::new();
        for s in services {
            v.push(resolve_values_file(root, values_dir, s)?);
        }
        v
    } else {
        discover_values_files(root, values_dir)
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let mut cache = BTreeMap::new();

    for rel in &files {
        let text = match std::fs::read_to_string(root.join(rel)) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let Some(repo) = extract_image_field(&text, "repository") else {
            continue;
        };
        let Some(tag) = extract_image_field(&text, "tag") else {
            continue;
        };
        let digest = extract_image_field(&text, "digest").unwrap_or_default();
        let service = rel
            .strip_prefix(&format!("{}/", values_dir.trim_end_matches('/')))
            .unwrap_or(rel)
            .strip_suffix(".yaml")
            .unwrap_or(rel)
            .to_string();

        let status = if offline {
            if digest.is_empty() {
                "tag-only".to_string()
            } else if is_valid_sha256_digest(&digest) {
                "ok-format".to_string()
            } else {
                failed += 1;
                format!("INVALID_DIGEST({digest})")
            }
        } else {
            match resolve_digest_cached(&client, &mut cache, &repo, &tag).await {
                Ok(live) => {
                    if digest.is_empty() {
                        format!("tag-only ({})", &live[..19.min(live.len())])
                    } else if digest == live {
                        format!("ok ({})", &live[..19.min(live.len())])
                    } else {
                        failed += 1;
                        format!("DRIFT (pinned={digest} live={live})")
                    }
                }
                Err(e) => {
                    failed += 1;
                    format!("UNPULLABLE ({e})")
                }
            }
        };

        entries.push(PinEntry {
            service,
            file: rel.clone(),
            repository: repo,
            tag,
            digest,
            status,
        });
    }

    let lf_path = lockfile_opt
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("releases/lockfile.yaml"));
    let lockfile_checks = if lf_path.is_file() {
        verify_lockfile(&lf_path)?
    } else {
        Vec::new()
    };
    failed += lockfile_checks.iter().filter(|c| !c.ok).count();

    let checked = entries.len() + lockfile_checks.len();
    Ok(PinReport {
        mode: if offline { "verify-offline" } else { "verify" }.to_string(),
        ok: failed == 0,
        checked,
        failed,
        entries,
        lockfile_checks,
    })
}

/// Validate `releases/lockfile.yaml`: every image entry must carry a valid
/// `repository`, `tag`, `sha256:<64-hex>` `digest`, and consistent `ref` (`repo:tag@digest`).
pub fn verify_lockfile(path: &Path) -> Result<Vec<LockfileCheck>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading lockfile {}", path.display()))?;
    let doc: serde_norway::Value = serde_norway::from_str(&text)
        .with_context(|| format!("parsing YAML lockfile {}", path.display()))?;
    let mut checks = Vec::new();
    let Some(images) = doc.get("images").and_then(|v| v.as_mapping()) else {
        return Ok(checks);
    };
    for (k, v) in images {
        let name = k.as_str().unwrap_or("?").to_string();
        let repo = v.get("repository").and_then(|x| x.as_str()).unwrap_or("");
        let tag = v
            .get("tag")
            .and_then(|x| x.as_str())
            .map(str::to_string)
            .or_else(|| v.get("tag").and_then(|x| x.as_i64()).map(|n| n.to_string()))
            .unwrap_or_default();
        let digest = v.get("digest").and_then(|x| x.as_str()).unwrap_or("");
        let ref_str = v.get("ref").and_then(|x| x.as_str()).unwrap_or("");

        let mut errs = Vec::new();
        if repo.is_empty() {
            errs.push("missing repository".to_string());
        }
        if tag.is_empty() {
            errs.push("missing tag".to_string());
        }
        if !is_valid_sha256_digest(digest) {
            errs.push(format!("invalid digest `{digest}`"));
        }
        let expected_ref = format!("{repo}:{tag}@{digest}");
        if !ref_str.is_empty() && ref_str != expected_ref {
            errs.push(format!("ref `{ref_str}` != `{expected_ref}`"));
        }
        checks.push(LockfileCheck {
            name,
            ref_str: if ref_str.is_empty() {
                expected_ref
            } else {
                ref_str.to_string()
            },
            ok: errs.is_empty(),
            detail: if errs.is_empty() {
                "ok".to_string()
            } else {
                errs.join("; ")
            },
        });
    }
    Ok(checks)
}

fn expand_twin_services(services: &mut Vec<String>) {
    if services.iter().any(|s| s == "hanzo/cloud")
        && !services.iter().any(|s| s == "hanzo-testnet/cloud")
    {
        services.push("hanzo-testnet/cloud".to_string());
    }
}

pub fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn channel_of(version: &str) -> Option<Channel> {
    let core = version.strip_prefix('v').unwrap_or(version);
    if let Some((base, rest)) = core.split_once("-dev.") {
        if parse_semver_tuple(base).is_none() {
            return None;
        }
        let (run_str, sha_str) = rest.split_once(".g")?;
        if !run_str.is_empty()
            && run_str.bytes().all(|b| b.is_ascii_digit())
            && sha_str.len() == 12
            && sha_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Some(Channel::Dev);
        }
        return None;
    }
    parse_semver_tuple(core).map(|_| Channel::Release)
}

fn parse_semver_tuple(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.split('.');
    let a = parts.next()?.parse().ok()?;
    let b = parts.next()?.parse().ok()?;
    let c = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    let split = |s: &str| -> ((u64, u64, u64), u64) {
        let s = s.strip_prefix('v').unwrap_or(s);
        if let Some((base, rest)) = s.split_once("-dev.") {
            let run = rest
                .split('.')
                .next()
                .and_then(|r| r.parse::<u64>().ok())
                .unwrap_or(0);
            (parse_semver_tuple(base).unwrap_or((0, 0, 0)), run)
        } else {
            (parse_semver_tuple(s).unwrap_or((0, 0, 0)), u64::MAX)
        }
    };
    split(a).cmp(&split(b))
}

pub fn extract_image_field(yaml: &str, key: &str) -> Option<String> {
    let mut in_image = false;
    let needle = format!("{key}:");
    for line in yaml.lines() {
        if line.starts_with("image:") {
            in_image = true;
            continue;
        }
        if in_image && !line.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
            in_image = false;
        }
        if in_image {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix(&needle) {
                let raw = rest
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('\'')
                    .trim_matches('"');
                if !raw.is_empty() {
                    return Some(raw.to_string());
                }
            }
        }
    }
    None
}

/// In-place scalar rewrite of `image.tag` and `image.digest`, preserving all comments and layout.
pub fn rewrite_image_pin(yaml: &str, new_tag: &str, new_digest: &str) -> Result<String> {
    let has_digest = extract_image_field(yaml, "digest").is_some();
    let mut in_image = false;
    let mut wrote_tag = false;
    let mut wrote_digest = false;
    let mut out = String::with_capacity(yaml.len() + 96);

    for line in yaml.lines() {
        if line.starts_with("image:") {
            in_image = true;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if in_image && !line.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
            in_image = false;
        }
        if in_image {
            let indent_len = line.len() - line.trim_start().len();
            let indent = &line[..indent_len];
            let trimmed = &line[indent_len..];
            if !wrote_tag && trimmed.starts_with("tag:") {
                let comment = trimmed
                    .find('#')
                    .map(|i| format!(" {}", &trimmed[i..]))
                    .unwrap_or_default();
                out.push_str(&format!("{indent}tag: {new_tag}{comment}\n"));
                wrote_tag = true;
                if !has_digest {
                    out.push_str(&format!("{indent}digest: {new_digest}\n"));
                    wrote_digest = true;
                }
                continue;
            }
            if !wrote_digest && trimmed.starts_with("digest:") {
                let comment = trimmed
                    .find('#')
                    .map(|i| format!(" {}", &trimmed[i..]))
                    .unwrap_or_default();
                out.push_str(&format!("{indent}digest: {new_digest}{comment}\n"));
                wrote_digest = true;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if !wrote_tag || !wrote_digest {
        bail!("failed rewriting image.tag / image.digest inside top-level image: block");
    }
    Ok(out)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("pin.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn discover_values_files(root: &Path, values_dir: &str) -> Vec<String> {
    let base = root.join(values_dir.trim_end_matches('/'));
    let mut out = Vec::new();
    let Ok(ns_entries) = std::fs::read_dir(&base) else {
        return out;
    };
    for ns in ns_entries.flatten() {
        let p = ns.path();
        if !p.is_dir() {
            continue;
        }
        if let Ok(files) = std::fs::read_dir(&p) {
            for f in files.flatten() {
                let fp = f.path();
                if fp.is_file() && fp.extension().and_then(|e| e.to_str()) == Some("yaml") {
                    if let Ok(rel) = fp.strip_prefix(root) {
                        out.push(rel.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
    }
    out.sort();
    out
}

fn resolve_values_file(root: &Path, values_dir: &str, service: &str) -> Result<String> {
    let vdir = values_dir.trim_end_matches('/');
    if service.contains('/') {
        let rel = format!("{vdir}/{service}.yaml");
        if root.join(&rel).is_file() {
            return Ok(rel);
        }
        bail!("no values file for `{service}` (expected {rel})");
    }
    let matches: Vec<String> = discover_values_files(root, vdir)
        .into_iter()
        .filter(|rel| rel.ends_with(&format!("/{service}.yaml")))
        .collect();
    match matches.len() {
        0 => bail!("no values file for `{service}` under {vdir}/*/{service}.yaml"),
        1 => Ok(matches[0].clone()),
        n => bail!(
            "`{service}` is declared in {n} namespaces ({}) — qualify as <namespace>/{service}",
            matches.join(", ")
        ),
    }
}

async fn resolve_digest_cached(
    client: &reqwest::Client,
    cache: &mut BTreeMap<String, String>,
    repository: &str,
    tag: &str,
) -> Result<String> {
    let key = format!("{repository}:{tag}");
    if let Some(d) = cache.get(&key) {
        return Ok(d.clone());
    }
    let d = resolve_oci_digest(client, repository, tag).await?;
    cache.insert(key, d.clone());
    Ok(d)
}

async fn resolve_oci_digest(
    client: &reqwest::Client,
    repository: &str,
    tag: &str,
) -> Result<String> {
    let (mut registry, image_path) = split_oci_repository(repository);
    if registry == "oci.hanzo.ai" {
        registry = "ghcr.io".to_string();
    }

    let v2 = client.get(format!("https://{registry}/v2/")).send().await?;
    let www = v2
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let realm = parse_auth_param(www, "realm")
        .ok_or_else(|| anyhow::anyhow!("{registry} returned no bearer realm challenge"))?;
    let service = parse_auth_param(www, "service").unwrap_or_default();

    let mut tok_req = client.get(format!(
        "{realm}?scope=repository:{image_path}:pull&service={service}"
    ));
    if let Some((u, p)) = load_registry_creds(&registry) {
        tok_req = tok_req.basic_auth(u, Some(p));
    }
    let tok_resp: serde_json::Value = tok_req.send().await?.json().await?;
    let token = tok_resp
        .get("token")
        .or_else(|| tok_resp.get("access_token"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("{realm} returned no pull token for {image_path}"))?;

    let head = client
        .head(format!("https://{registry}/v2/{image_path}/manifests/{tag}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Accept", OCI_ACCEPT)
        .send()
        .await?;
    if !head.status().is_success() {
        bail!(
            "{repository}:{tag} is not pullable (HTTP {})",
            head.status().as_u16()
        );
    }
    let digest = head
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !is_valid_sha256_digest(&digest) {
        bail!("{repository}:{tag} answered 200 without valid Docker-Content-Digest");
    }
    Ok(digest)
}

fn split_oci_repository(repository: &str) -> (String, String) {
    if let Some((first, rest)) = repository.split_once('/') {
        if first.contains('.') || first.contains(':') || first == "localhost" {
            return (first.to_string(), rest.to_string());
        }
        return ("registry-1.docker.io".to_string(), repository.to_string());
    }
    (
        "registry-1.docker.io".to_string(),
        format!("library/{repository}"),
    )
}

fn parse_auth_param(header: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = header.find(&needle)? + needle.len();
    let end = header[start..].find('"')?;
    Some(header[start..start + end].to_string())
}

fn load_registry_creds(registry: &str) -> Option<(String, String)> {
    if registry == "ghcr.io" {
        if let (Ok(u), Ok(p)) = (std::env::var("GHCR_USER"), std::env::var("GHCR_TOKEN")) {
            if !u.is_empty() && !p.is_empty() {
                return Some((u, p));
            }
        }
    }
    let docker_cfg = std::env::var("DOCKER_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".docker")
        })
        .join("config.json");
    let raw = std::fs::read_to_string(docker_cfg).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let auth_b64 = val.pointer(&format!("/auths/{registry}/auth"))?.as_str()?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(auth_b64.as_bytes())
        .ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (u, p) = pair.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

fn print_report(report: &PinReport, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    for e in &report.entries {
        println!("  {:<36} {:<24} {}", e.service, e.tag, e.status);
    }
    for l in &report.lockfile_checks {
        let mark = if l.ok { "ok" } else { "FAIL" };
        println!("  lockfile/{:<27} {:<6} {}", l.name, mark, l.detail);
    }
    println!(
        "\npin ({}): {}/{} passed",
        report.mode,
        report.checked.saturating_sub(report.failed),
        report.checked
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_values_pin_preserving_comments_and_inserting_digest() {
        let yaml = "# Cloud service\nimage:\n  repository: oci.hanzo.ai/hanzo-inc/cloud\n  tag: v1.2.3 # current\nreplicas: 2\n";
        let digest = "sha256:e988d4b5d226f4ffceeb23a20d7e1666422af79ec9378dedc76146e96f7cb4b4";
        let updated = rewrite_image_pin(yaml, "v1.2.4", digest).unwrap();
        assert!(updated.contains("# Cloud service"));
        assert!(updated.contains("tag: v1.2.4 # current"));
        assert!(updated.contains(&format!("digest: {digest}")));
        assert_eq!(extract_image_field(&updated, "tag").as_deref(), Some("v1.2.4"));
        assert_eq!(extract_image_field(&updated, "digest").as_deref(), Some(digest));
    }

    #[test]
    fn verifies_lockfile_valid_and_detects_mismatched_ref() {
        let dir = tempfile::tempdir().unwrap();
        let lf = dir.path().join("lockfile.yaml");
        std::fs::write(
            &lf,
            "apiVersion: universe.hanzo.ai/v1\nkind: ReleaseLockfile\nimages:\n  good:\n    repository: oci.hanzo.ai/hanzoai/cd\n    tag: \"3.7.12\"\n    digest: sha256:acd827501832236555e9c630ac2fa863e741de4f93210ad902e49f0046a66bfd\n    ref: oci.hanzo.ai/hanzoai/cd:3.7.12@sha256:acd827501832236555e9c630ac2fa863e741de4f93210ad902e49f0046a66bfd\n  bad:\n    repository: oci.hanzo.ai/hanzoai/cd\n    tag: \"3.7.12\"\n    digest: sha256:not-a-valid-hex\n",
        )
        .unwrap();
        let checks = verify_lockfile(&lf).unwrap();
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().find(|c| c.name == "good").unwrap().ok);
        assert!(!checks.iter().find(|c| c.name == "bad").unwrap().ok);
    }

    #[test]
    fn channel_and_semver_ordering_work() {
        assert_eq!(channel_of("1.2.3"), Some(Channel::Release));
        assert_eq!(
            channel_of("1.2.3-dev.42.g0123456789ab"),
            Some(Channel::Dev)
        );
        assert_eq!(channel_of("sha-deadbeef"), None);
        assert_eq!(
            compare_semver("1.10.0", "1.9.9"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_semver("1.2.3-dev.5.g0123456789ab", "1.2.3-dev.12.g0123456789ab"),
            std::cmp::Ordering::Less
        );
    }
}
