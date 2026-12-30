//! `hanzo universe cd-publish` — pure-Rust fail-closed release publisher for
//! `POST /v1/cd/applications/<app>/releases` + HMAC-SHA256 signed
//! `POST /v1/cd/webhook/git` notifications (zero shell/Python).

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use hanzo_client::{Method, Reply};
use ring::hmac;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::commands::cd::{validate_app_name, validate_revision};
use crate::commands::product::{envelope_error, Seam};
use crate::commands::status::{opened, reason};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

#[derive(Args, Debug, Clone)]
pub struct CdPublishArgs {
    /// Repository root directory
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
    /// Comma-separated list of changed manifest/values files (auto-detected from git if omitted)
    #[arg(long, value_delimiter = ',')]
    pub files: Vec<String>,
    /// Explicit single CD application name override (inferred from `--files` if omitted)
    #[arg(long)]
    pub app: Option<String>,
    /// Explicit git commit revision (defaults to `git rev-parse HEAD`)
    #[arg(long)]
    pub revision: Option<String>,
    /// Optional git webhook URL override (defaults to `<api>/v1/cd/webhook/git`)
    #[arg(long, env = "HANZO_CD_WEBHOOK_URL")]
    pub webhook_url: Option<String>,
    /// HMAC-SHA256 signing secret for `X-Hub-Signature-256` on `/v1/cd/webhook/git`
    #[arg(long, env = "HANZO_CD_WEBHOOK_SECRET")]
    pub webhook_secret: Option<String>,
    /// Print planned publish & webhook calls without sending network requests
    #[arg(long)]
    pub dry_run: bool,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishedRelease {
    pub app: String,
    pub revision: String,
    pub manifest_sha256: String,
    pub source_file: String,
    pub dry_run: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CdPublishReport {
    pub revision: String,
    pub dry_run: bool,
    pub releases: Vec<PublishedRelease>,
    pub webhook_notified: bool,
}

/// Compute `sha256=<hex>` HMAC-SHA256 signature for `/v1/cd/webhook/git`.
pub fn sign_webhook_payload(secret: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, body);
    let mut hex = String::with_capacity(7 + tag.as_ref().len() * 2);
    hex.push_str("sha256=");
    for b in tag.as_ref() {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

/// Infer CD application name from a universe values or k8s manifest path.
pub fn infer_app_from_path(rel: &str) -> Option<String> {
    let norm = rel.replace('\\', "/");
    if let Some(rest) = norm.strip_prefix("charts/app/values/") {
        let mut parts = rest.split('/');
        let ns = parts.next()?;
        let file = parts.next()?;
        let stem = file
            .strip_suffix(".yaml")
            .or_else(|| file.strip_suffix(".yml"))?;
        if ns == "hanzo" {
            return Some(stem.to_string());
        }
        return Some(format!("{ns}-{stem}"));
    }
    if norm.starts_with("infra/k8s/hanzo-cd/application-") && norm.ends_with(".yaml") {
        let stem = norm
            .rsplit('/')
            .next()?
            .strip_prefix("application-")?
            .strip_suffix(".yaml")?;
        return Some(stem.to_string());
    }
    None
}

/// Shared release publisher used by both `hanzo universe cd-publish` and `hanzo cd deploy`.
pub async fn publish_app_release(
    seam: &Seam,
    app: &str,
    revision: &str,
    manifest_text: Option<&str>,
    image: Option<&str>,
) -> Result<Value> {
    let app = validate_app_name(app)?;
    let rev = validate_revision(revision)?;
    let path = format!("/v1/cd/applications/{app}/releases");
    let mut body = json!({
        "application": app,
        "revision": rev,
    });
    if let Some(text) = manifest_text {
        body["manifest"] = Value::String(text.to_string());
        body["manifestSha256"] = Value::String(sha256_hex(text.as_bytes()));
    }
    if let Some(img) = image {
        body["image"] = Value::String(img.to_string());
    }
    let Reply {
        status,
        body: resp,
    } = seam
        .send(Method::POST, &path, &[], Some(body))
        .await
        .map_err(|e| anyhow!("POST {path}: {e:#}"))?;
    if !(200..300).contains(&status) {
        bail!("POST {path} failed: {}", reason(status, &resp));
    }
    if let Some(err) = envelope_error(&resp) {
        bail!("POST {path} refused: {err}");
    }
    Ok(resp)
}

pub async fn run(cfg: &mut Config, args: CdPublishArgs) -> Result<()> {
    let root = args
        .root
        .canonicalize()
        .with_context(|| format!("resolving root {}", args.root.display()))?;
    let revision = match args.revision.as_deref() {
        Some(r) => validate_revision(r)?.to_string(),
        None => detect_head_sha(&root)?,
    };

    let files = if !args.files.is_empty() {
        args.files.clone()
    } else {
        detect_changed_files(&root)?
    };

    let mut targets: Vec<(String, String, String)> = Vec::new();
    if let Some(ref explicit_app) = args.app {
        let app = validate_app_name(explicit_app)?.to_string();
        let src = files.first().cloned().unwrap_or_default();
        let content = if src.is_empty() {
            String::new()
        } else {
            std::fs::read_to_string(root.join(&src))
                .with_context(|| format!("reading {src}"))?
        };
        targets.push((app, src, content));
    } else {
        for f in &files {
            if let Some(app) = infer_app_from_path(f) {
                let valid = validate_app_name(&app)?.to_string();
                let abs = root.join(f);
                let content = if abs.is_file() {
                    std::fs::read_to_string(&abs)
                        .with_context(|| format!("reading {}", abs.display()))?
                } else {
                    String::new()
                };
                targets.push((valid, f.clone(), content));
            }
        }
    }

    if targets.is_empty() {
        bail!(
            "no publishable CD applications inferred from files {:?} — pass `--app <name>` or `--files charts/app/values/<ns>/<app>.yaml`",
            files
        );
    }

    let mut releases = Vec::with_capacity(targets.len());
    let mut webhook_notified = false;

    if args.dry_run {
        for (app, src, content) in &targets {
            releases.push(PublishedRelease {
                app: app.clone(),
                revision: revision.clone(),
                manifest_sha256: sha256_hex(content.as_bytes()),
                source_file: src.clone(),
                dry_run: true,
                status: "dry-run".to_string(),
            });
        }
    } else {
        let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND)
            .await
            .map_err(|e| anyhow!(opened(&e)))?;
        if seam.token.trim().is_empty() {
            bail!("{}", crate::commands::status::SIGNED_OUT);
        }

        for (app, src, content) in &targets {
            let manifest_opt = if content.is_empty() {
                None
            } else {
                Some(content.as_str())
            };
            publish_app_release(&seam, app, &revision, manifest_opt, None).await?;
            releases.push(PublishedRelease {
                app: app.clone(),
                revision: revision.clone(),
                manifest_sha256: sha256_hex(content.as_bytes()),
                source_file: src.clone(),
                dry_run: false,
                status: "published".to_string(),
            });
        }

        if let Some(secret) = args
            .webhook_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let webhook_url = args.webhook_url.clone().unwrap_or_else(|| {
                format!(
                    "{}/v1/cd/webhook/git",
                    crate::commands::network::active(cfg)
                        .api
                        .trim_end_matches('/')
                )
            });
            let payload = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": revision,
                "repository": { "full_name": "hanzo-inc/universe" },
                "files": files,
                "applications": releases.iter().map(|r| r.app.as_str()).collect::<Vec<_>>(),
            }))?;
            let sig = sign_webhook_payload(secret, &payload);
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()?;
            let resp = client
                .post(&webhook_url)
                .header("Content-Type", "application/json")
                .header("X-Hub-Signature-256", sig)
                .header("X-Git-Event", "push")
                .header("Authorization", format!("Bearer {}", seam.token))
                .body(payload)
                .send()
                .await
                .with_context(|| format!("POST {webhook_url}"))?;
            if !resp.status().is_success() {
                let code = resp.status();
                let body = resp.text().await.unwrap_or_default();
                bail!("CD git webhook {webhook_url} failed ({code}): {body}");
            }
            webhook_notified = true;
        }
    }

    let report = CdPublishReport {
        revision,
        dry_run: args.dry_run,
        releases,
        webhook_notified,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for r in &report.releases {
            println!(
                "cd-publish: {} rev={} sha256={} status={}",
                r.app,
                &r.revision[..r.revision.len().min(12)],
                &r.manifest_sha256[..16],
                r.status
            );
        }
        if report.webhook_notified {
            println!("cd-publish: signed /v1/cd/webhook/git notification delivered");
        }
    }
    Ok(())
}

fn detect_head_sha(root: &Path) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .context("running git rev-parse HEAD")?;
    if !out.status.success() {
        bail!("could not determine HEAD revision (pass `--revision`)");
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    validate_revision(&sha)?;
    Ok(sha)
}

fn detect_changed_files(root: &Path) -> Result<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"])
        .output()
        .context("running git diff-tree HEAD")?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_application_names_and_signs_hmac_sha256() {
        assert_eq!(
            infer_app_from_path("charts/app/values/hanzo/cloud.yaml").as_deref(),
            Some("cloud")
        );
        assert_eq!(
            infer_app_from_path("charts/app/values/hanzo-testnet/cloud.yaml").as_deref(),
            Some("hanzo-testnet-cloud")
        );
        assert_eq!(
            infer_app_from_path("infra/k8s/hanzo-cd/application-iam.yaml").as_deref(),
            Some("iam")
        );
        assert_eq!(infer_app_from_path("README.md"), None);

        let sig = sign_webhook_payload("top-secret", br#"{"after":"abc"}"#);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        // Deterministic verification.
        assert_eq!(sig, sign_webhook_payload("top-secret", br#"{"after":"abc"}"#));
        assert_ne!(sig, sign_webhook_payload("other-secret", br#"{"after":"abc"}"#));
    }
}
