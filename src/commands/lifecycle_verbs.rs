//! Universal top-level lifecycle verbs (`ps`, `logs`, `stop`, `resume`, `retry`, `inspect`)
//! unifying local runtime workloads, `/v1/workflow` runs over native binary ZAP v2
//! (`/v1/ws` + `POST /v1/zap`), and `/v1/science` runs.

use anyhow::{bail, Result};
use colored::*;
use serde_json::json;
use std::path::Path;
use std::time::Duration;

use crate::commands::lifecycle::{self, resources};
use crate::commands::memory;
use crate::commands::product::Seam;
use crate::commands::science;
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;
use crate::runtime::jobs::{self, DEFAULT_FLOW_NAMESPACE};

/// `hanzo ps [--all] [--json]`
///
/// Lists active local runtime/platform/app rows AND active (or `--all`) `/v1/flow`
/// runs cleanly without leaking internal device IDs or queue names.
pub async fn ps(cfg: &mut Config, all: bool, as_json: bool) -> Result<()> {
    let mut rows = lifecycle::status::build_local_ps_rows()
        .await
        .unwrap_or_default();

    let mut flow_runs = Vec::new();
    if let Ok(seam) = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await {
        if seam.current_token().ok().is_some_and(|t| !t.trim().is_empty()) {
            if let Ok(runs) = jobs::list_flow_runs(&seam, DEFAULT_FLOW_NAMESPACE, all).await {
                flow_runs = runs;
            }
        }
    }

    for run in &flow_runs {
        let mut detail = format!("ns/{}", run.namespace);
        if !run.kind.is_empty() {
            detail.push_str(&format!(" · {}", run.kind));
        }
        if let Some(ref tgt) = run.target {
            detail.push_str(&format!(" · on {tgt}"));
        }
        rows.push(lifecycle::client::PsRow {
            component: run.id.clone(),
            layer: "run".to_string(),
            status: run.status.clone(),
            detail,
            namespace: Some(run.namespace.clone()),
            endpoint: None,
        });
    }

    if as_json {
        let out = json!({
            "rows": rows,
            "runs": flow_runs,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!(
        "{:<24} {:<16} {:<12} DETAIL",
        "COMPONENT", "LAYER", "STATUS"
    );
    for row in rows {
        let det = row.display_detail();
        println!(
            "{:<24} {:<16} {:<12} {}",
            row.component,
            row.layer.dimmed(),
            resources::color_state(&row.status),
            if det.is_empty() { "-" } else { &det }
        );
    }
    Ok(())
}

/// `hanzo logs [ID] [--last] [-f|--follow] [--cursor SEQ] [--replay-once] [--namespace NS] [--json]`
///
/// Streams live native binary ZAP v2 workflow events over `/v1/ws` (or one-shot
/// cursor replay over `POST /v1/zap`) when `--follow` or `--replay-once` is used
/// on a remote run (zero polling!).
#[allow(clippy::too_many_arguments)]
pub async fn logs(
    cfg: &mut Config,
    target: Option<String>,
    last: bool,
    follow: bool,
    cursor: Option<u64>,
    replay_once: bool,
    namespace: Option<String>,
    as_json: bool,
) -> Result<()> {
    let wants_flow = last
        || namespace.is_some()
        || cursor.is_some()
        || replay_once
        || as_json
        || target
            .as_deref()
            .is_some_and(|t| is_likely_run_id(t) && !is_registered_local_app(t));

    if wants_flow {
        let (id, ns) = jobs::resolve_run_target(target.as_deref(), last, namespace.as_deref())?;
        let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
        return jobs::stream_run_logs(
            &seam,
            &ns,
            &id,
            follow,
            cursor,
            replay_once,
            Duration::from_secs(3600),
            as_json,
        )
        .await;
    }

    resources::app_logs(cfg, target.as_deref(), follow).await
}

fn is_likely_run_id(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("run-")
        || t.starts_with("job-")
        || t.starts_with("idem-")
        || t.starts_with("disp-")
        || t.contains("-retry-")
        || t.contains("-resume-")
}

fn is_registered_local_app(name: &str) -> bool {
    lifecycle::project::load_state()
        .ok()
        .is_some_and(|st| st.apps.contains_key(name))
}

/// `hanzo stop [ID] [--last] [--namespace NS] [--json]`
///
/// Without a target (and without `--last`), gracefully drains and stops the local
/// Hanzo runtime. With an ID or `--last`, cancels the matching `/v1/flow` run cleanly.
pub async fn stop(
    cfg: &mut Config,
    target: Option<String>,
    last: bool,
    namespace: Option<String>,
    as_json: bool,
) -> Result<()> {
    if !last
        && target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return lifecycle::runtime_stop(cfg).await;
    }
    let (id, ns) = jobs::resolve_run_target(target.as_deref(), last, namespace.as_deref())?;
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
    let val = jobs::cancel_flow_run(&seam, &ns, &id).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        println!("Stopped {id} (namespace={ns})");
    }
    Ok(())
}

/// `hanzo resume [ID] [--last] [--namespace NS] [--json]`
pub async fn resume(
    cfg: &mut Config,
    id: Option<String>,
    last: bool,
    namespace: Option<String>,
    as_json: bool,
) -> Result<()> {
    let (resolved_id, ns) = jobs::resolve_run_target(id.as_deref(), last, namespace.as_deref())?;
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
    let val = jobs::resume_flow_run(&seam, &ns, &resolved_id).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        println!("Resumed {resolved_id} on namespace {ns}");
    }
    Ok(())
}

/// `hanzo retry [ID] [--last] [--namespace NS] [--json]`
pub async fn retry(
    cfg: &mut Config,
    id: Option<String>,
    last: bool,
    namespace: Option<String>,
    as_json: bool,
) -> Result<()> {
    let (resolved_id, ns) = jobs::resolve_run_target(id.as_deref(), last, namespace.as_deref())?;
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
    let val = jobs::retry_flow_run(&seam, &ns, &resolved_id).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        let new_id = val
            .get("activityId")
            .or_else(|| val.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or(&resolved_id);
        println!("Retried {resolved_id} as {new_id} (namespace={ns})");
    }
    Ok(())
}

/// `hanzo inspect [ID] [--last] [--namespace NS] [--json]`
///
/// Inspects local `.hmem` files directly; otherwise resolves a Science run,
/// study, or `/v1/flow` run ID (supporting `--last`).
pub async fn inspect(
    cfg: &mut Config,
    id: Option<String>,
    last: bool,
    namespace: Option<String>,
    as_json: bool,
) -> Result<()> {
    if !last {
        if let Some(trimmed) = id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let path = Path::new(trimmed);
            if path.is_file() && trimmed.ends_with(".hmem") {
                let valid = memory::validate_hmem_file(path)?;
                let out = json!({
                    "kind": "hmem",
                    "path": trimmed,
                    "version": valid.version,
                    "sha256": valid.sha256,
                    "size_bytes": valid.bytes.len(),
                    "payload_len": valid.payload_len,
                    "metadata": valid.metadata,
                });
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    println!(
                        "HMEM v{} {} — {} bytes, sha256={}",
                        valid.version,
                        trimmed,
                        valid.bytes.len(),
                        valid.sha256
                    );
                }
                return Ok(());
            }
        }
    }

    let (resolved_id, ns) = jobs::resolve_run_target(id.as_deref(), last, namespace.as_deref())?;
    if resolved_id.is_empty() {
        bail!("target ID or path is required for `hanzo inspect`");
    }

    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
    let val = match science::lookup_status(&seam, &resolved_id, None, &ns).await {
        Ok(v) => jobs::sanitize_flow_value(&v),
        Err(_) => jobs::fetch_flow_run(&seam, &ns, &resolved_id).await?,
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("run");
        let status = val
            .pointer("/data/status")
            .or_else(|| val.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        println!("Inspect {kind} {resolved_id} (status={status}, namespace={ns})");
    }
    Ok(())
}
