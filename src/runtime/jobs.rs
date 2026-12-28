//! Unified pure-Rust run lifecycle over `/v1/workflow` + native binary ZAP v2
//! streaming (`/v1/ws` + `POST /v1/zap`).
//!
//! Zero polling loops, zero sleep loops, zero leaked internal device/queue identifiers.
//! Persists the most recent run in `~/.hanzo/state/last-run.json` and the durable ZAP
//! sequence cursor in `~/.hanzo/state/zap-cursor`.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::commands::product::{enc, Seam};
use crate::commands::science;
#[cfg(test)]
pub use crate::runtime::flow_stream::{load_sse_cursor, save_sse_cursor, SseEventParser};
pub use crate::runtime::flow_stream::{
    stream_flow_events_resumable, stream_flow_events_zap, FlowEvent, FlowStreamOptions,
};
use crate::runtime::target::sanitize_human_name;

pub const DEFAULT_FLOW_NAMESPACE: &str = "runs";
pub const DEFAULT_WORKFLOW_NAMESPACE: &str = "gpu-jobs";

/// Map the user-facing/default namespace (`""` or `"runs"`) to the live
/// `hanzod` / cloud workflow namespace (`"gpu-jobs"`), preserving explicit
/// custom namespaces verbatim.
pub fn workflow_namespace(namespace: &str) -> &str {
    let trimmed = namespace.trim();
    if trimmed.is_empty() || trimmed == DEFAULT_FLOW_NAMESPACE {
        DEFAULT_WORKFLOW_NAMESPACE
    } else {
        trimmed
    }
}

/// Build `/v1/workflow/namespaces/{ns}/activities` (defaulting to `gpu-jobs`).
pub fn workflow_activities_path(namespace: &str) -> String {
    format!(
        "/v1/workflow/namespaces/{}/activities",
        enc(workflow_namespace(namespace))
    )
}

/// Build `/v1/workflow/namespaces/{ns}/activities/{id}/{run_id}`.
pub fn workflow_activity_path(namespace: &str, id: &str, run_id: &str) -> String {
    format!(
        "/v1/workflow/namespaces/{}/activities/{}/{}",
        enc(workflow_namespace(namespace)),
        enc(id),
        enc(run_id)
    )
}

/// Build `/v1/workflow/namespaces/{ns}/activities/{id}/{run_id}/cancel`.
pub fn workflow_activity_cancel_path(namespace: &str, id: &str, run_id: &str) -> String {
    format!(
        "/v1/workflow/namespaces/{}/activities/{}/{}/cancel",
        enc(workflow_namespace(namespace)),
        enc(id),
        enc(run_id)
    )
}

const TERMINAL_STATUS_TOKENS: &[&str] = &[
    "completed",
    "failed",
    "canceled",
    "cancelled",
    "timed_out",
    "timedout",
    "stopped",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LastRunRecord {
    pub run_id: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub kind: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowRunSummary {
    pub id: String,
    pub run_id: String,
    pub namespace: String,
    pub status: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub active: bool,
}

fn jstr<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .unwrap_or("")
}

// ── Persistent Local State (`~/.hanzo/state/last-run.json` & `zap-cursor`) ───

pub fn state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HANZO_STATE_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".hanzo")
        .join("state")
}

pub fn last_run_path() -> PathBuf {
    state_dir().join("last-run.json")
}

fn write_atomic_text(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating state dir {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, content)
        .with_context(|| format!("writing state file {}", path.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("committing state file {}", path.display()))?;
    Ok(())
}

/// Record the most recent run ID cleanly in `~/.hanzo/state/last-run.json`.
pub fn record_last_run(
    run_id: &str,
    namespace: &str,
    target: Option<&str>,
    kind: &str,
) -> Result<LastRunRecord> {
    let run_id = run_id.trim();
    if run_id.is_empty() {
        bail!("cannot record empty run_id");
    }
    let ns = namespace.trim();
    let ns = if ns.is_empty() || ns == "gpu-jobs" {
        DEFAULT_FLOW_NAMESPACE
    } else {
        ns
    };
    let clean_target = target.and_then(sanitize_human_name);
    let rec = LastRunRecord {
        run_id: run_id.to_string(),
        namespace: ns.to_string(),
        target: clean_target,
        kind: kind.trim().to_string(),
        updated_at: Utc::now().to_rfc3339(),
    };
    let body = serde_json::to_string_pretty(&rec)?;
    write_atomic_text(&last_run_path(), &body)?;
    Ok(rec)
}

/// Extract a run ID from a dispatch/flow JSON response and persist it.
pub fn record_last_run_from_value(
    val: &Value,
    namespace: &str,
    target: Option<&str>,
    kind: &str,
) -> Option<LastRunRecord> {
    let id = val
        .get("run_id")
        .or_else(|| val.get("activityId"))
        .or_else(|| val.get("runId"))
        .or_else(|| val.get("id"))
        .or_else(|| val.get("job_id"))
        .or_else(|| {
            val.get("jobs")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|j| {
                    j.get("activityId")
                        .or_else(|| j.get("runId"))
                        .or_else(|| j.get("id"))
                })
        })
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    record_last_run(id, namespace, target, kind).ok()
}

pub fn load_last_run() -> Result<Option<LastRunRecord>> {
    let path = last_run_path();
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let rec: LastRunRecord =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(rec))
}

/// Resolve an explicit ID or `--last` from `~/.hanzo/state/last-run.json`.
pub fn resolve_run_target(
    explicit_id: Option<&str>,
    use_last: bool,
    namespace_override: Option<&str>,
) -> Result<(String, String)> {
    let explicit = explicit_id.map(str::trim).filter(|s| !s.is_empty());
    if use_last && explicit.is_some() {
        bail!("cannot pass both an explicit ID and `--last`");
    }
    if use_last {
        let Some(rec) = load_last_run()? else {
            bail!(
                "no previous run recorded in {} — run a workload first or pass an explicit ID",
                last_run_path().display()
            );
        };
        let ns = namespace_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec.namespace)
            .to_string();
        return Ok((rec.run_id, ns));
    }
    let Some(id) = explicit else {
        bail!("run ID is required (or pass `--last` to target the most recent run)");
    };
    let ns = namespace_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_FLOW_NAMESPACE)
        .to_string();
    Ok((id.to_string(), ns))
}

// ── `/v1/flow` Run Operations (Zero Internal Queue / Device Leaks) ───────────

fn normalize_run_status(raw: &str) -> (String, bool) {
    let lower = raw
        .trim()
        .strip_prefix("ACTIVITY_TASK_STATE_")
        .unwrap_or(raw.trim())
        .to_ascii_lowercase();
    let is_terminal = TERMINAL_STATUS_TOKENS.iter().any(|t| lower == *t);
    let label = match lower.as_str() {
        "" | "scheduled" | "queued" | "pending" => "Queued",
        "running" | "started" | "active" => "Running",
        "completed" | "succeeded" | "done" => "Completed",
        "failed" | "error" => "Failed",
        "canceled" | "cancelled" => "Canceled",
        "timed_out" | "timedout" => "TimedOut",
        "paused" => "Paused",
        _ => "Running",
    };
    (label.to_string(), !is_terminal)
}

fn clean_target_from_activity(item: &Value) -> Option<String> {
    for key in ["target", "machine", "node", "hostname"] {
        if let Some(s) = item.get(key).and_then(Value::as_str) {
            if let Some(clean) = sanitize_human_name(s) {
                return Some(clean);
            }
        }
    }
    if let Some(tq) = item.get("taskQueue").and_then(Value::as_str) {
        let stripped = tq
            .trim()
            .strip_prefix("gpu:")
            .or_else(|| tq.trim().strip_prefix("queue:"))
            .unwrap_or(tq.trim());
        let host = stripped.split('.').next().unwrap_or(stripped);
        if let Some(clean) = sanitize_human_name(host) {
            return Some(clean);
        }
    }
    None
}

/// Sanitize arbitrary `/v1/flow` JSON so no raw `dev_*`, `queue:*`, `gpu-jobs`,
/// or `hanzod.run` strings ever leak into user output.
pub fn sanitize_flow_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if k == "taskQueue" || k == "device_id" || k == "deviceId" {
                    if let Some(s) = v.as_str() {
                        let stripped = s
                            .trim()
                            .strip_prefix("gpu:")
                            .or_else(|| s.trim().strip_prefix("queue:"))
                            .unwrap_or(s.trim());
                        let host = stripped.split('.').next().unwrap_or(stripped);
                        if let Some(clean) = sanitize_human_name(host) {
                            out.insert("target".to_string(), json!(clean));
                        }
                    }
                    continue;
                }
                out.insert(k.clone(), sanitize_flow_value(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_flow_value).collect()),
        Value::String(s) => {
            if s.eq_ignore_ascii_case("gpu-jobs") {
                json!(DEFAULT_FLOW_NAMESPACE)
            } else {
                json!(s)
            }
        }
        other => other.clone(),
    }
}

/// Resolve the latest/active `runId` for a workflow activity `id` in `namespace`
/// by scanning `/v1/workflow/namespaces/{ns}/activities`. Prefers an active
/// (non-terminal) execution over a terminal one, and the latest `startTime`
/// among matches. Falls back to `id` when no matching entry is listed.
pub async fn resolve_workflow_run_id(
    seam: &Seam,
    namespace: &str,
    id: &str,
    explicit: Option<&str>,
) -> String {
    if let Some(rid) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return rid.to_string();
    }
    let path = workflow_activities_path(namespace);
    let mut cursor = String::new();
    let mut seen_cursors = HashSet::new();
    let mut best: Option<(bool, String, String)> = None; // (is_active, start_time, run_id)

    for _ in 0..10 {
        let mut q = vec!["pageSize=100".to_string()];
        if !cursor.is_empty() {
            q.push(format!("cursor={}", enc(&cursor)));
        }
        let Ok(resp) = seam
            .send_json(Method::GET, &path, &q, None, "resolve workflow run id")
            .await
        else {
            break;
        };
        let items = resp
            .get("activities")
            .or_else(|| resp.get("runs"))
            .or_else(|| resp.get("data"))
            .or_else(|| resp.get("jobs"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for item in &items {
            let aid = item
                .pointer("/execution/workflowId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| jstr(item, &["activityId", "id", "workflow_id"]));
            if aid != id {
                continue;
            }
            let rid = item
                .pointer("/execution/runId")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| jstr(item, &["runId", "run_id"]))
                .trim();
            if rid.is_empty() {
                continue;
            }
            let (_, active) = normalize_run_status(jstr(item, &["status", "state"]));
            let start_time = jstr(item, &["startTime", "start_time", "createdAt"]).to_string();
            let take = match &best {
                None => true,
                Some((best_active, best_start, _)) => {
                    (active && !best_active)
                        || (active == *best_active && start_time >= *best_start)
                }
            };
            if take {
                best = Some((active, start_time, rid.to_string()));
            }
        }
        let next = resp
            .get("nextCursor")
            .or_else(|| resp.get("nextPageToken"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if next.is_empty() || !seen_cursors.insert(next.clone()) {
            break;
        }
        cursor = next;
    }

    best.map(|(_, _, rid)| rid)
        .unwrap_or_else(|| id.to_string())
}

pub async fn list_flow_runs(
    seam: &Seam,
    namespace: &str,
    include_all: bool,
) -> Result<Vec<FlowRunSummary>> {
    let path = workflow_activities_path(namespace);
    let query = vec!["limit=100".to_string()];
    let raw = seam
        .send_json(Method::GET, &path, &query, None, "list flow runs")
        .await?;
    let items = raw
        .get("activities")
        .or_else(|| raw.get("runs"))
        .or_else(|| raw.get("data"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut runs = Vec::new();
    for item in items {
        let id = item
            .pointer("/execution/workflowId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| jstr(&item, &["activityId", "id", "workflow_id"]))
            .to_string();
        if id.is_empty() {
            continue;
        }
        let run_id = item
            .pointer("/execution/runId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let r = jstr(&item, &["runId", "run_id"]);
                if r.is_empty() {
                    id.clone()
                } else {
                    r.to_string()
                }
            });
        let raw_status = jstr(&item, &["status", "state"]);
        let (status, active) = normalize_run_status(raw_status);
        if !include_all && !active {
            continue;
        }
        let kind = item
            .pointer("/type/name")
            .and_then(Value::as_str)
            .or_else(|| item.pointer("/activityType/name").and_then(Value::as_str))
            .or_else(|| item.get("type").and_then(Value::as_str))
            .unwrap_or("run")
            .to_string();
        let target = clean_target_from_activity(&item);
        runs.push(FlowRunSummary {
            id,
            run_id,
            namespace: namespace.to_string(),
            status,
            kind,
            target,
            active,
        });
    }
    Ok(runs)
}

pub async fn fetch_flow_run(seam: &Seam, namespace: &str, id: &str) -> Result<Value> {
    let rid = resolve_workflow_run_id(seam, namespace, id, None).await;
    let path = workflow_activity_path(namespace, id, &rid);
    let raw = seam
        .send_json(Method::GET, &path, &[], None, "fetch flow run")
        .await?;
    Ok(sanitize_flow_value(&raw))
}

pub async fn cancel_flow_run(seam: &Seam, namespace: &str, id: &str) -> Result<Value> {
    let rid = resolve_workflow_run_id(seam, namespace, id, None).await;
    let flow_path = workflow_activity_cancel_path(namespace, id, &rid);
    let val = match seam
        .send_json(
            Method::POST,
            &flow_path,
            &[],
            Some(json!({ "reason": "stopped via `hanzo stop`" })),
            "cancel flow run",
        )
        .await
    {
        Ok(v) => v,
        Err(_) => science::cancel_research_dispatch(seam, id).await?,
    };
    Ok(sanitize_flow_value(&val))
}

pub async fn resume_flow_run(seam: &Seam, namespace: &str, id: &str) -> Result<Value> {
    let flow_path = workflow_activities_path(namespace);
    let resume_id = format!("{id}-resume-{:08x}", rand::random::<u32>());
    let body = json!({
        "id": resume_id,
        "activityId": resume_id,
        "runId": resume_id,
        "type": "flow.resume",
        "activityType": { "name": "flow.resume" },
        "taskQueue": namespace,
        "input": { "resume_id": id, "namespace": namespace },
    });
    let val = seam
        .send_json(Method::POST, &flow_path, &[], Some(body), "resume flow run")
        .await?;
    let clean = sanitize_flow_value(&val);
    let _ = record_last_run_from_value(&clean, namespace, None, "flow.resume")
        .or_else(|| record_last_run(&resume_id, namespace, None, "flow.resume").ok());
    Ok(clean)
}

pub async fn retry_flow_run(seam: &Seam, namespace: &str, id: &str) -> Result<Value> {
    let existing = fetch_flow_run(seam, namespace, id)
        .await
        .unwrap_or(Value::Null);
    let nonce = rand::random::<u64>();
    let retry_id = format!("{id}-retry-{:08x}", (nonce & 0xffff_ffff) as u32);
    let idempotency_key = format!("retry-{id}-{nonce:016x}");
    let post_path = workflow_activities_path(namespace);
    let activity_type = existing
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| {
            existing
                .get("activityType")
                .and_then(|v| v.get("name"))
                .and_then(Value::as_str)
        })
        .unwrap_or("research.bench");
    let body = json!({
        "id": retry_id,
        "activityId": retry_id,
        "runId": retry_id,
        "idempotencyKey": idempotency_key,
        "type": activity_type,
        "activityType": { "name": activity_type },
        "taskQueue": namespace,
        "input": {
            "retry_of": id,
            "idempotency_key": idempotency_key,
            "previous_input": existing.get("input").cloned().unwrap_or(Value::Null),
        },
    });
    let val = seam
        .send_json(Method::POST, &post_path, &[], Some(body), "retry flow run")
        .await?;
    let mut clean = sanitize_flow_value(&val);
    if let Some(obj) = clean.as_object_mut() {
        obj.entry("idempotency_key".to_string())
            .or_insert_with(|| json!(idempotency_key));
        obj.entry("retry_of".to_string())
            .or_insert_with(|| json!(id));
    }
    let _ = record_last_run_from_value(&clean, namespace, None, activity_type)
        .or_else(|| record_last_run(&retry_id, namespace, None, activity_type).ok());
    Ok(clean)
}

/// Stream logs for a `/v1/workflow` run: fetches initial snapshot/logs, then if
/// `follow` or `replay_once` is set subscribes/replays over native binary ZAP v2
/// (`/v1/ws` + `POST /v1/zap`, zero polling!).
#[allow(clippy::too_many_arguments)]
pub async fn stream_run_logs(
    seam: &Seam,
    namespace: &str,
    id: &str,
    follow: bool,
    cursor: Option<u64>,
    replay_once: bool,
    timeout: Duration,
    as_json: bool,
) -> Result<()> {
    let initial = fetch_flow_run(seam, namespace, id).await.ok();
    if let Some(ref snap) = initial {
        if as_json {
            println!("{}", serde_json::to_string_pretty(snap)?);
        } else if let Some(logs) = snap.get("logs").and_then(Value::as_str) {
            if !logs.is_empty() {
                print!("{logs}");
                if !logs.ends_with('\n') {
                    println!();
                }
            }
        } else if let Some(lines) = snap.get("lines").and_then(Value::as_array) {
            for line in lines {
                if let Some(s) = line.as_str() {
                    println!("{s}");
                }
            }
        } else if !follow && !replay_once {
            println!("{}", serde_json::to_string_pretty(snap)?);
        }
    } else if !follow && !replay_once {
        bail!("run {id:?} not found in namespace {namespace:?}");
    }

    if !follow && !replay_once {
        return Ok(());
    }

    let mut tracked = HashSet::new();
    tracked.insert(id.to_string());
    stream_flow_events_zap(
        seam,
        namespace,
        &tracked,
        timeout,
        FlowStreamOptions {
            topic: None,
            cursor,
            replay_once,
            persist_cursor: true,
        },
        |ev| {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "seq": ev.seq,
                        "topic": ev.topic,
                        "event": ev.event,
                        "id": ev.id,
                        "kind": ev.kind,
                        "run_id": ev.run_id,
                        "namespace": ev.namespace,
                        "message": ev.message,
                        "data": ev.data,
                    })
                );
            } else if let Some(ref msg) = ev.message {
                println!("{msg}");
            } else {
                println!("[{}] {}", ev.kind, ev.run_id);
            }
        },
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn last_run_and_sse_cursor_persist_cleanly() {
        let _g = ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("HANZO_STATE_DIR", dir.path());

        assert!(load_last_run().unwrap().is_none());
        assert!(resolve_run_target(None, true, None).is_err());

        let rec = record_last_run("run-42", "runs", Some("dgx"), "science.eval").unwrap();
        assert_eq!(rec.run_id, "run-42");
        assert_eq!(rec.namespace, "runs");
        assert_eq!(rec.target.as_deref(), Some("dgx"));

        let (id, ns) = resolve_run_target(None, true, None).unwrap();
        assert_eq!((id.as_str(), ns.as_str()), ("run-42", "runs"));
        assert!(resolve_run_target(Some("run-99"), true, None).is_err());

        save_sse_cursor("evt-100").unwrap();
        assert_eq!(load_sse_cursor().as_deref(), Some("evt-100"));

        std::env::remove_var("HANZO_STATE_DIR");
    }

    #[test]
    fn workflow_activity_url_builder_targets_gpu_jobs_by_default() {
        assert_eq!(workflow_namespace(""), "gpu-jobs");
        assert_eq!(workflow_namespace("runs"), "gpu-jobs");
        assert_eq!(workflow_namespace("gpu-jobs"), "gpu-jobs");
        assert_eq!(workflow_namespace("fleet"), "fleet");

        assert_eq!(
            workflow_activities_path(""),
            "/v1/workflow/namespaces/gpu-jobs/activities"
        );
        assert_eq!(
            workflow_activities_path("runs"),
            "/v1/workflow/namespaces/gpu-jobs/activities"
        );
        assert_eq!(
            workflow_activities_path("gpu-jobs"),
            "/v1/workflow/namespaces/gpu-jobs/activities"
        );
        assert_eq!(
            workflow_activities_path("custom-ns"),
            "/v1/workflow/namespaces/custom-ns/activities"
        );
        assert_eq!(
            workflow_activity_path("runs", "aa-wedges-35b-ckpt2-zen7-dgx-v3", "a166d93e"),
            "/v1/workflow/namespaces/gpu-jobs/activities/aa-wedges-35b-ckpt2-zen7-dgx-v3/a166d93e"
        );
        assert_eq!(
            workflow_activity_cancel_path("gpu-jobs", "job-1", "run-1"),
            "/v1/workflow/namespaces/gpu-jobs/activities/job-1/run-1/cancel"
        );
    }

    #[test]
    fn sanitize_flow_value_strips_internal_queues_and_device_ids() {
        let raw = json!({
            "activityId": "run-7",
            "device_id": "dev_dgx_999",
            "taskQueue": "queue:dgx.hanzod.run",
            "namespace": "gpu-jobs",
            "status": "ACTIVITY_TASK_STATE_RUNNING"
        });
        let clean = sanitize_flow_value(&raw);
        let text = clean.to_string();
        for forbidden in ["dev_", "queue:", "hanzod.run", "gpu-jobs"] {
            assert!(!text.contains(forbidden), "leaked {forbidden} in {text}");
        }
        assert_eq!(clean["target"], json!("dgx"));
        assert_eq!(clean["namespace"], json!("runs"));
    }

    #[tokio::test]
    async fn resumable_sse_sends_last_event_id_and_persists_cursor_zero_polling() {
        let _g = ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("HANZO_STATE_DIR", dir.path());
        save_sse_cursor("evt-prev-9").unwrap();

        let seen_last_event_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let seen_ref = Arc::clone(&seen_last_event_id);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let first = head.lines().next().unwrap_or("");
                if first.starts_with("GET /v1/ws ") {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    continue;
                }
                let hdr = head.lines().find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("last-event-id"))
                        .map(|(_, v)| v.trim().to_string())
                });
                *seen_ref.lock().unwrap() = hdr;

                let sse = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/event-stream\r\n",
                    "Cache-Control: no-cache\r\n",
                    "Connection: close\r\n\r\n",
                    "event: activity.log\n",
                    "id: evt-10\n",
                    "data: {\"kind\":\"activity.log\",\"namespace\":\"runs\",\"workflow_id\":\"run-7\",\"run_id\":\"run-7\",\"line\":\"step 1\"}\n\n",
                    "event: activity.completed\n",
                    "id: evt-11\n",
                    "data: {\"kind\":\"activity.completed\",\"namespace\":\"runs\",\"workflow_id\":\"run-7\",\"run_id\":\"run-7\"}\n\n"
                );
                let _ = stream.write_all(sse.as_bytes()).await;
                break;
            }
        });

        let seam = Seam::for_http_test(format!("http://127.0.0.1:{}", addr.port()), "tok", None);
        let mut tracked = HashSet::new();
        tracked.insert("run-7".to_string());
        let events = stream_flow_events_resumable(
            &seam,
            "runs",
            &tracked,
            Duration::from_secs(5),
            true,
            |_| {},
        )
        .await
        .unwrap();

        assert_eq!(
            seen_last_event_id.lock().unwrap().as_deref(),
            Some("evt-prev-9")
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].message.as_deref(), Some("step 1"));
        assert!(events[1].is_terminal());
        assert_eq!(load_sse_cursor().as_deref(), Some("evt-11"));

        std::env::remove_var("HANZO_STATE_DIR");
    }
}
