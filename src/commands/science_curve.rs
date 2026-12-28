//! `hanzo science curve` — 6-checkpoint curve, matched 4-suite eval, native ZAP v2 orchestration.
//! One verb per operation (zero aliases): `status`, `eval`, `resume-rung1`.
//! Live event streaming lives exclusively on top-level `hanzo watch`.

use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use crate::commands::product::Seam;
use crate::runtime::flow_stream::{stream_flow_events_zap, FlowStreamOptions};

#[path = "science_curve_eval.rs"]
mod eval;
pub use eval::CurveEvalArgs;
use eval::{eval_curve, fetch_promotion_gate, jrows, jstr};

pub const CURVE_SUITES: &[&str] = &["aime_2025", "ifbench", "gpqa_diamond", "oss_40_replication"];
pub const MAX_CANARY_DRIFT_PP: f64 = 1.0;
pub const EXCLUSION_MANIFEST: &str = "gpqa-exclusion-manifest-v1";
pub const DEFAULT_JOBS_NAMESPACE: &str = "runs";
const QWEN4_REF: &str = "Qwen/Qwen4-35B-A3B@c93e56b88723044caa5fb44d752795e41f7a0cc8";
const TERMINAL_STATES: &[&str] = &[
    "ACTIVITY_TASK_STATE_COMPLETED",
    "ACTIVITY_TASK_STATE_FAILED",
    "ACTIVITY_TASK_STATE_CANCELED",
    "ACTIVITY_TASK_STATE_TIMED_OUT",
];
const TERMINAL_SSE: &[&str] = &[
    "activity.completed",
    "activity.failed",
    "activity.canceled",
    "activity.timedout",
];

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct CurveCheckpoint {
    pub id: &'static str,
    pub model_ref: &'static str,
    pub role: &'static str,
    pub order: u8,
    pub gated_by_10k: bool,
}

macro_rules! cp {
    ($id:expr, $m:expr, $r:expr, $o:expr, $g:expr) => {
        CurveCheckpoint {
            id: $id,
            model_ref: $m,
            role: $r,
            order: $o,
            gated_by_10k: $g,
        }
    };
}

pub const CURVE_CHECKPOINTS: &[CurveCheckpoint] = &[
    cp!("qwen4_35b", QWEN4_REF, "Foundation baseline", 0, false),
    cp!(
        "zen7_current",
        "zenlm/zen7-current",
        "Pre-training baseline",
        1,
        false
    ),
    cp!(
        "zen7_10k",
        "zenlm/zen7-rung1-10k",
        "First measured gain (Rung-1 10K)",
        2,
        false
    ),
    cp!(
        "zen7_100k",
        "zenlm/zen7-rung2-100k",
        "Scaling efficiency",
        3,
        true
    ),
    cp!("zen7_1m", "zenlm/zen7-rung3-1m", "Generalization", 4, true),
    cp!(
        "zen8_adaptive",
        "zenlm/zen8-adaptive",
        "Continual-learning advantage",
        5,
        true
    ),
];

pub fn find_checkpoint(id: &str) -> Result<&'static CurveCheckpoint> {
    let k = id.trim();
    CURVE_CHECKPOINTS
        .iter()
        .find(|c| c.id == k)
        .ok_or_else(|| anyhow::anyhow!("unknown checkpoint {id:?}"))
}

pub fn validate_suite(suite: &str) -> Result<&'static str> {
    let k = suite.trim();
    CURVE_SUITES
        .iter()
        .copied()
        .find(|s| *s == k)
        .ok_or_else(|| anyhow::anyhow!("unknown suite {suite:?}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromotionGate {
    pub zen7_10k_evaluated: bool,
    pub evaluated_suites: Vec<String>,
    pub protected_canary_drift_pp: Option<f64>,
}

impl PromotionGate {
    pub fn check(&self, target_checkpoint: &str) -> Result<()> {
        let target = find_checkpoint(target_checkpoint)?;
        if !target.gated_by_10k {
            return Ok(());
        }
        if !self.zen7_10k_evaluated {
            bail!(
                "promotion gate blocked for {}: zen7_10k not evaluated",
                target.id
            );
        }
        let miss: Vec<&str> = CURVE_SUITES
            .iter()
            .copied()
            .filter(|s| !self.evaluated_suites.iter().any(|e| e == s))
            .collect();
        if !miss.is_empty() {
            bail!(
                "promotion gate blocked for {}: missing zen7_10k suites {}",
                target.id,
                miss.join(", ")
            );
        }
        let Some(drift) = self.protected_canary_drift_pp else {
            bail!(
                "promotion gate blocked for {}: canary drift not measured",
                target.id
            );
        };
        if !drift.is_finite() || drift.abs() > MAX_CANARY_DRIFT_PP {
            bail!(
                "promotion gate blocked for {}: canary drift {drift:.3} pp > {MAX_CANARY_DRIFT_PP:.1} pp",
                target.id
            );
        }
        Ok(())
    }
}

#[derive(Args, Debug, Clone)]
#[command(args_conflicts_with_subcommands = true)]
pub struct CurveArgs {
    #[command(subcommand)]
    pub command: Option<CurveCommand>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CurveCommand {
    /// Show 6-checkpoint curve registry, active jobs, and 10K -> 100K promotion gate
    Status(CurveStatusArgs),
    /// Run a fail-closed matched 4-suite benchmark directly against a serving engine
    Eval(Box<CurveEvalArgs>),
    /// Skip active/completed Rung-1 10K jobs, dispatch missing ones, and stream SSE until done
    ResumeRung1(Box<ResumeRung1Args>),
    #[command(external_subcommand)]
    Other(Vec<String>),
}

#[derive(Args, Debug, Clone)]
pub struct CurveStatusArgs {
    #[arg(long, default_value = "zen-sota-curve")]
    pub study: String,
    #[arg(long, default_value = DEFAULT_JOBS_NAMESPACE)]
    pub namespace: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct ResumeRung1Args {
    #[arg(long, default_value = DEFAULT_JOBS_NAMESPACE)]
    pub namespace: String,
    #[arg(long, default_value = "zen-sota-curve")]
    pub study: String,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long = "timeout-secs", default_value_t = 3600)]
    pub timeout_secs: u64,
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    #[arg(long = "no-wait")]
    pub no_wait: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowSseEvent {
    pub event: String,
    pub id: Option<String>,
    pub data: String,
    pub kind: String,
    pub namespace: String,
    pub workflow_id: String,
    pub run_id: String,
}

impl WorkflowSseEvent {
    pub fn is_terminal(&self) -> bool {
        TERMINAL_SSE.contains(&self.kind.as_str())
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct SseEventParser {
    event: String,
    id: Option<String>,
    data_lines: Vec<String>,
}

#[cfg(test)]
impl SseEventParser {
    pub fn feed_line(&mut self, line: &str) -> Option<WorkflowSseEvent> {
        let line = line.trim_end_matches('\r');
        if line.starts_with(':') {
            return None;
        }
        if line.is_empty() {
            return self.flush();
        }
        if let Some(v) = line.strip_prefix("event:") {
            self.event = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("id:") {
            self.id = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("data:") {
            self.data_lines
                .push(v.strip_prefix(' ').unwrap_or(v).to_string());
        }
        None
    }

    pub fn flush(&mut self) -> Option<WorkflowSseEvent> {
        if self.data_lines.is_empty() {
            self.event.clear();
            self.id = None;
            return None;
        }
        let data = std::mem::take(&mut self.data_lines).join("\n");
        let event = std::mem::take(&mut self.event);
        let id = self.id.take();
        let v: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
        let k = jstr(&v, &["kind", "type"]);
        Some(WorkflowSseEvent {
            kind: if k.is_empty() {
                event.clone()
            } else {
                k.to_string()
            },
            event,
            id,
            data,
            namespace: jstr(&v, &["namespace"]).to_string(),
            workflow_id: jstr(&v, &["workflow_id", "activityId", "id"]).to_string(),
            run_id: jstr(&v, &["run_id", "runId"]).to_string(),
        })
    }
}

async fn status_curve(seam: &Seam, args: &CurveStatusArgs) -> Result<Value> {
    let gate = fetch_promotion_gate(seam, &args.study, None).await?;
    let path = crate::runtime::jobs::workflow_activities_path(&args.namespace);
    let acts = seam
        .send_json(
            Method::GET,
            &path,
            &["pageSize=100".into()],
            None,
            "list activities",
        )
        .await
        .unwrap_or_default();
    let active = jrows(&acts, &["activities", "data"])
        .iter()
        .filter(|r| !TERMINAL_STATES.contains(&jstr(r, &["status", "state"])))
        .count();
    let gate_err = gate.check("zen7_100k").err().map(|e| e.to_string());
    Ok(json!({
        "study": args.study,
        "namespace": args.namespace,
        "suites": CURVE_SUITES,
        "checkpoints": CURVE_CHECKPOINTS,
        "active_activities": active,
        "promotion_gate_100k": { "passed": gate_err.is_none(), "reason": gate_err, "gate": gate },
    }))
}

/// Pure event-driven workflow event stream over native binary ZAP v2 (`/v1/ws`),
/// with loopback-only local dev daemon fallback — zero polling, zero sleep.
pub(crate) async fn watch_sse_events(
    seam: &Seam,
    namespace: &str,
    tracked: &HashSet<String>,
    timeout: Duration,
    mut on_event: impl FnMut(&WorkflowSseEvent),
) -> Result<Vec<WorkflowSseEvent>> {
    let mut seen = Vec::new();
    let _ = stream_flow_events_zap(
        seam,
        namespace,
        tracked,
        timeout,
        FlowStreamOptions {
            topic: None,
            cursor: None,
            replay_once: false,
            persist_cursor: false,
        },
        |ev| {
            let mapped = WorkflowSseEvent {
                event: ev.event.clone(),
                id: ev.id.clone(),
                data: ev.data.clone(),
                kind: ev.kind.clone(),
                namespace: ev.namespace.clone(),
                workflow_id: ev.workflow_id.clone(),
                run_id: ev.run_id.clone(),
            };
            on_event(&mapped);
            seen.push(mapped);
        },
    )
    .await?;
    Ok(seen)
}

pub(crate) async fn resume_rung1(seam: &Seam, args: &ResumeRung1Args) -> Result<Value> {
    let ns = args.namespace.trim();
    let path = crate::runtime::jobs::workflow_activities_path(ns);
    let existing = seam
        .send_json(
            Method::GET,
            &path,
            &["pageSize=100".into()],
            None,
            "query rung1",
        )
        .await?;
    let mut states = BTreeMap::new();
    for raw in jrows(&existing, &["activities", "data"]) {
        let mut id = jstr(raw, &["activityId", "id"]);
        if id.is_empty() {
            id = raw
                .pointer("/execution/workflowId")
                .and_then(Value::as_str)
                .unwrap_or("");
        }
        if !id.is_empty() {
            states.insert(id.to_string(), jstr(raw, &["status", "state"]).to_string());
        }
    }
    let queue = match args
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
    {
        Some(t) if t.starts_with("gpu:") => t.to_string(),
        Some(t) => format!("gpu:{t}"),
        None => DEFAULT_JOBS_NAMESPACE.to_string(),
    };
    let mut specs = vec![(
        format!("{}-rung1-10k-train", args.study),
        format!(
            "hanzo model train --checkpoint zen7_10k --steps 10000 --exclusion-manifest {EXCLUSION_MANIFEST}"
        ),
        true,
    )];
    for s in CURVE_SUITES {
        specs.push((
            format!("{}-rung1-10k-eval-{s}", args.study),
            format!(
                "hanzo science curve eval --study {} --checkpoint zen7_10k --suite {s}",
                args.study
            ),
            false,
        ));
    }
    let (mut skipped_completed, mut skipped_active, mut dispatched, mut tracked) =
        (Vec::new(), Vec::new(), Vec::new(), HashSet::new());
    for (job_id, cmd, is_train) in specs {
        if let Some(st) = states.get(&job_id) {
            if st == "ACTIVITY_TASK_STATE_COMPLETED" {
                skipped_completed.push(job_id);
                continue;
            }
            if !TERMINAL_STATES.contains(&st.as_str()) {
                skipped_active.push(job_id.clone());
                tracked.insert(job_id);
                continue;
            }
        }
        if !args.dry_run {
            let kind = if is_train {
                "research.train"
            } else {
                "research.bench"
            };
            let body = json!({
                "id": job_id,
                "activityId": job_id,
                "runId": job_id,
                "type": kind,
                "activityType": { "name": kind },
                "taskQueue": queue,
                "input": {
                    "command": cmd,
                    "study_id": args.study,
                    "checkpoint": "zen7_10k",
                    "exclusion_manifest": EXCLUSION_MANIFEST,
                    "sealed_benchmarks_excluded": CURVE_SUITES,
                    "trainable": is_train,
                },
            });
            seam.send_json(Method::POST, &path, &[], Some(body), "dispatch rung1 job")
                .await?;
            tracked.insert(job_id.clone());
        }
        dispatched.push(job_id);
    }
    let terminal_events: Vec<Value> = if !args.dry_run && !args.no_wait && !tracked.is_empty() {
        watch_sse_events(
            seam,
            ns,
            &tracked,
            Duration::from_secs(args.timeout_secs.max(1)),
            |_| {},
        )
        .await?
        .into_iter()
        .filter(WorkflowSseEvent::is_terminal)
        .map(|e| json!({ "workflow_id": e.workflow_id, "kind": e.kind }))
        .collect()
    } else {
        Vec::new()
    };
    Ok(json!({
        "study": args.study,
        "namespace": ns,
        "exclusion_manifest": EXCLUSION_MANIFEST,
        "skipped_completed": skipped_completed,
        "skipped_active": skipped_active,
        "dispatched": dispatched,
        "terminal_events": terminal_events,
    }))
}

fn emit(val: &Value, as_json: bool, summary: String) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(val)?);
    } else {
        println!("{summary}");
    }
    Ok(())
}

pub async fn run(seam: &Seam, args: CurveArgs, default_json: bool) -> Result<()> {
    let as_json = args.json || default_json;
    let cmd = args
        .command
        .unwrap_or(CurveCommand::Status(CurveStatusArgs {
            study: "zen-sota-curve".into(),
            namespace: DEFAULT_JOBS_NAMESPACE.into(),
            json: as_json,
        }));
    match cmd {
        CurveCommand::Status(opts) => {
            let out = status_curve(seam, &opts).await?;
            emit(&out, opts.json || as_json, format_status(&out))
        }
        CurveCommand::Eval(opts) => {
            let wal = dirs::home_dir()
                .unwrap_or_else(std::env::temp_dir)
                .join(".hanzo/research/wal");
            let out = eval_curve(seam, &opts, &wal).await?;
            let msg = format!(
                "{}/{} passed ({}/{}, filed={})",
                opts.checkpoint, opts.suite, out["run"]["passed"], out["run"]["n"], out["filed"]
            );
            emit(&out, opts.json || as_json, msg)
        }
        CurveCommand::ResumeRung1(opts) => {
            let out = resume_rung1(seam, &opts).await?;
            let msg = format!(
                "Rung-1 {}: dispatched={}, skipped_active={}, skipped_completed={}",
                opts.study,
                jrows(&out, &["dispatched"]).len(),
                jrows(&out, &["skipped_active"]).len(),
                jrows(&out, &["skipped_completed"]).len(),
            );
            emit(&out, opts.json || as_json, msg)
        }
        CurveCommand::Other(words) => {
            let w = words.first().map(String::as_str).unwrap_or_default();
            bail!("hanzo science curve: no verb `{w}`. Verbs: status, eval, resume-rung1 (use `hanzo watch` for live events)");
        }
    }
}

fn format_status(val: &Value) -> String {
    let gate_ok = val
        .pointer("/promotion_gate_100k/passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reason = val
        .pointer("/promotion_gate_100k/reason")
        .and_then(Value::as_str)
        .unwrap_or("ready");
    format!(
        "Curve {} ({} checkpoints, active_activities={}, gate_100k={}: {reason})",
        jstr(val, &["study"]),
        CURVE_CHECKPOINTS.len(),
        val.get("active_activities")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        if gate_ok { "PASS" } else { "BLOCKED" }
    )
}

#[cfg(test)]
#[path = "science_curve_tests.rs"]
mod tests;
