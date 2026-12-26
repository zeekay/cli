//! `hanzo cd` — production Hanzo CD operations over `/v1/cd/*` (and `/v1/platform/apps/{app}/diff`).
//!
//! Covers the operator CD operations (`status`, `gitops`, `sync`, `rollback`, `reconcile`, `diff`)
//! alongside the generated `/v1/cd/*` read commands absorbed onto `hanzo cd`
//! (`applications`, `clusters`, `health`, `live`, `projects`, `release`).
//!
//! Every request goes through `product::Seam` against `api.hanzo.ai` using the caller's IAM
//! identity (e.g. `--as admin`) — zero direct kubeconfig or `:6443` access.

use anyhow::{anyhow, bail, Result};
use hanzo_client::{Method, Reply};
use serde_json::{json, Value};

use crate::commands::product::{envelope_error, Seam};
use crate::commands::status::{opened, reason};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

const HEALTH_ROUTE: &str = "/v1/cd/health";
const GITOPS_ROUTE: &str = "/v1/cd";
const RECONCILE_ROUTE: &str = "/v1/cd/reconcile";

/// Validate a Kubernetes DNS-1123 application label (matches cloud's `appNameRE`).
pub(crate) fn validate_app_name(raw: &str) -> Result<&str> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 63 {
        bail!("application name must be 1..=63 characters (DNS-1123 label)");
    }
    let bytes = name.as_bytes();
    let edge_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !edge_ok(bytes[0]) || !edge_ok(bytes[bytes.len() - 1]) {
        bail!("invalid application name `{name}`: must start and end with lowercase alphanumeric");
    }
    if !bytes.iter().all(|&b| edge_ok(b) || b == b'-') {
        bail!("invalid application name `{name}`: only lowercase letters, digits, and `-` allowed");
    }
    Ok(name)
}

/// Validate a revision string (commit SHA / release id) before sending.
pub(crate) fn validate_revision(raw: &str) -> Result<&str> {
    let rev = raw.trim();
    if rev.is_empty() || rev.len() > 128 {
        bail!("revision must be 1..=128 characters");
    }
    if rev.contains('/')
        || rev.contains('\\')
        || rev.contains("..")
        || rev.contains('?')
        || rev.contains('#')
        || rev.chars().any(char::is_whitespace)
    {
        bail!("invalid revision `{rev}`");
    }
    Ok(rev)
}

fn sync_path(name: &str) -> Result<String> {
    Ok(format!(
        "/v1/cd/applications/{}/sync",
        validate_app_name(name)?
    ))
}

fn diff_path(app: &str) -> Result<String> {
    Ok(format!("/v1/platform/apps/{}/diff", validate_app_name(app)?))
}

async fn open(cfg: &mut Config) -> Result<Seam> {
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND)
        .await
        .map_err(|e| anyhow!(opened(&e)))?;
    if seam.token.is_empty() {
        bail!("{}", crate::commands::status::SIGNED_OUT);
    }
    Ok(seam)
}

async fn call(
    seam: &Seam,
    method: Method,
    path: &str,
    query: &[String],
    body: Option<Value>,
) -> std::result::Result<Value, String> {
    let Reply { status, body } = seam
        .send(method, path, query, body)
        .await
        .map_err(|e| format!("{e:#}"))?;
    if !(200..300).contains(&status) {
        return Err(reason(status, &body));
    }
    match envelope_error(&body) {
        Some(msg) => Err(msg),
        None => Ok(body),
    }
}

fn short_rev(rev: &str) -> &str {
    if rev.len() > 9 {
        &rev[..9]
    } else if rev.is_empty() {
        "-"
    } else {
        rev
    }
}

fn render_gitops_lines(gitops: &Value) -> Vec<String> {
    let installed = gitops
        .get("installed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let apps = gitops
        .get("applications")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !installed && apps.is_empty() {
        let why = gitops
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("CD CRD not served in this cluster");
        return vec![format!("CD not installed: {why}")];
    }
    if apps.is_empty() {
        return vec!["No Hanzo CD Applications found.".to_string()];
    }
    let mut lines = Vec::with_capacity(apps.len() + 1);
    lines.push(format!(
        "{:<20} {:<16} {:<10} {:<10} {:<6} {:<10} {:<20} {}",
        "NAME", "PROJECT", "SYNC", "HEALTH", "AUTO", "REVISION", "RECONCILED", "REPO"
    ));
    for app in &apps {
        let s = |k: &str| app.get(k).and_then(Value::as_str).unwrap_or("");
        let auto = match (
            app.get("automated").and_then(Value::as_bool).unwrap_or(false),
            app.get("selfHeal").and_then(Value::as_bool).unwrap_or(false),
        ) {
            (true, true) => "auto+h",
            (true, false) => "auto",
            _ => "manual",
        };
        let sync = match s("sync") {
            "" => "-",
            v => v,
        };
        let health = match s("health") {
            "" => "-",
            v => v,
        };
        let reconciled = match s("reconciledAt") {
            "" => "-",
            v => v,
        };
        lines.push(format!(
            "{:<20} {:<16} {:<10} {:<10} {:<6} {:<10} {:<20} {}",
            s("name"),
            s("project"),
            sync,
            health,
            auto,
            short_rev(s("revision")),
            reconciled,
            s("repoURL"),
        ));
    }
    lines
}

/// `hanzo cd status [--json]` — delivery plane health + GitOps Application inventory.
pub async fn status(cfg: &mut Config, json_out: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let (health, gitops) = tokio::join!(
        call(&seam, Method::GET, HEALTH_ROUTE, &[], None),
        call(&seam, Method::GET, GITOPS_ROUTE, &[], None),
    );
    let doc = json!({
        "health": match &health {
            Ok(v) => v.clone(),
            Err(e) => json!({ "error": e }),
        },
        "gitops": match &gitops {
            Ok(v) => v.clone(),
            Err(e) => json!({ "error": e }),
        },
    });
    if json_out {
        println!("{}", serde_json::to_string_pretty(&doc)?);
        if health.is_err() && gitops.is_err() {
            bail!("delivery plane unreachable");
        }
        return Ok(());
    }
    match &health {
        Ok(h) => println!(
            "deploy health: {} (k8s={} crd={})",
            h.get("status").and_then(Value::as_str).unwrap_or("unknown"),
            h.get("k8s").and_then(Value::as_bool).map(|b| b.to_string()).unwrap_or_else(|| "?".into()),
            h.get("crd").and_then(Value::as_bool).map(|b| b.to_string()).unwrap_or_else(|| "?".into()),
        ),
        Err(e) => println!("deploy health: unavailable ({e})"),
    }
    match &gitops {
        Ok(g) => {
            for line in render_gitops_lines(g) {
                println!("{line}");
            }
        }
        Err(e) => bail!("GET {GITOPS_ROUTE}: {e}"),
    }
    Ok(())
}

/// `hanzo cd gitops [--json]` — list Hanzo CD Applications from `GET /v1/cd`.
pub async fn gitops(cfg: &mut Config, json_out: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let data = call(&seam, Method::GET, GITOPS_ROUTE, &[], None)
        .await
        .map_err(|e| anyhow!("GET {GITOPS_ROUTE}: {e}"))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        for line in render_gitops_lines(&data) {
            println!("{line}");
        }
    }
    Ok(())
}

/// `hanzo cd sync <name> [--revision <rev>] [--json]` — trigger a sync (or rollback when `--revision` is set).
pub async fn sync(cfg: &mut Config, name: &str, revision: Option<&str>, json_out: bool) -> Result<()> {
    let path = sync_path(name)?;
    let body = match revision {
        Some(r) => json!({ "revision": validate_revision(r)? }),
        None => json!({}),
    };
    let seam = open(cfg).await?;
    let data = call(&seam, Method::POST, &path, &[], Some(body))
        .await
        .map_err(|e| anyhow!("POST {path}: {e}"))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        let sync_status = data
            .pointer("/status/sync/status")
            .and_then(Value::as_str)
            .unwrap_or("queued");
        let rev = data
            .pointer("/status/sync/revision")
            .and_then(Value::as_str)
            .unwrap_or("");
        let health = data
            .pointer("/status/health/status")
            .and_then(Value::as_str)
            .unwrap_or("-");
        println!(
            "sync requested: {name} (sync={sync_status} health={health} rev={})",
            short_rev(rev)
        );
    }
    Ok(())
}

/// `hanzo cd rollback <name> <revision> [--json]` — roll back an application or site to a recorded revision.
pub async fn rollback(cfg: &mut Config, name: &str, revision: &str, json_out: bool) -> Result<()> {
    let rev = validate_revision(revision)?;
    sync(cfg, name, Some(rev), json_out).await
}

/// `hanzo cd reconcile [--source <name>] [--json]` — run the embedded GitOps reconciler.
pub async fn reconcile(cfg: &mut Config, source: Option<&str>, json_out: bool) -> Result<()> {
    let mut query = Vec::new();
    let body = match source {
        Some(s) => {
            let valid = validate_app_name(s)?;
            query.push(format!("source={valid}"));
            json!({ "source": valid })
        }
        None => json!({}),
    };
    let seam = open(cfg).await?;
    let data = call(&seam, Method::POST, RECONCILE_ROUTE, &query, Some(body))
        .await
        .map_err(|e| anyhow!("POST {RECONCILE_ROUTE}: {e}"))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        let instance = data
            .get("instance")
            .and_then(Value::as_str)
            .unwrap_or("hanzo-cd");
        let rev = data.get("revision").and_then(Value::as_str).unwrap_or("");
        let synced = data.get("synced").and_then(Value::as_i64).unwrap_or(0);
        let pruned = data.get("pruned").and_then(Value::as_i64).unwrap_or(0);
        let failed = data.get("failed").and_then(Value::as_i64).unwrap_or(0);
        println!(
            "reconciled {instance} rev={} synced={synced} pruned={pruned} failed={failed}",
            short_rev(rev)
        );
    }
    Ok(())
}

/// `hanzo cd diff <app> [--json]` — inspect live vs desired manifest drift for a CD Application.
pub async fn diff(cfg: &mut Config, app: &str, json_out: bool) -> Result<()> {
    let path = diff_path(app)?;
    let seam = open(cfg).await?;
    let data = call(&seam, Method::GET, &path, &[], None)
        .await
        .map_err(|e| anyhow!("GET {path}: {e}"))?;
    if json_out || !data.is_string() {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else if let Some(text) = data.as_str() {
        println!("{text}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_name_validation_matches_dns_1123() {
        for good in ["cloud", "universe-cd", "backup-lan", "site-my-app", "a", "a0"] {
            assert_eq!(validate_app_name(good).unwrap(), good);
        }
        for bad in ["", "-bad", "bad-", "Bad", "a/b", "../x", "a b", "a_b"] {
            assert!(validate_app_name(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn revision_validation_blocks_traversal() {
        assert_eq!(
            validate_revision("e8137ffb902c3df217864d251cb8cf2e8aff43a0").unwrap(),
            "e8137ffb902c3df217864d251cb8cf2e8aff43a0"
        );
        for bad in ["", "a/b", "..", "rev?x=1", "rev#1", "a b"] {
            assert!(validate_revision(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn paths_format_cleanly() {
        assert_eq!(
            sync_path("universe-cd").unwrap(),
            "/v1/cd/applications/universe-cd/sync"
        );
        assert_eq!(
            diff_path("cloud").unwrap(),
            "/v1/platform/apps/cloud/diff"
        );
    }

    #[test]
    fn render_gitops_formats_rows_and_uninstalled() {
        let empty = render_gitops_lines(&json!({ "installed": false, "reason": "no CRD", "applications": [] }));
        assert_eq!(empty, vec!["CD not installed: no CRD"]);

        let rows = render_gitops_lines(&json!({
            "installed": true,
            "applications": [{
                "name": "universe-cd",
                "project": "hanzo-platform",
                "sync": "Synced",
                "health": "Healthy",
                "automated": true,
                "selfHeal": true,
                "revision": "d1e0071ba999999999",
                "reconciledAt": "2026-12-24T16:00:00Z",
                "repoURL": "ssh://git@git-ssh.hanzo.svc:2222/hanzo-inc/universe.git"
            }]
        }));
        assert_eq!(rows.len(), 2);
        assert!(rows[0].contains("NAME") && rows[0].contains("REVISION"));
        assert!(rows[1].contains("universe-cd") && rows[1].contains("auto+h") && rows[1].contains("d1e0071ba"));
    }
}
