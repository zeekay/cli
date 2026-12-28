//! `hanzo science heartbeat` & `hanzo science fleet` — live Zoo Science agent
//! heartbeats (`POST /v1/zoo/agents/heartbeat`, `DELETE /v1/zoo/agents/<id>`)
//! and real-time fleet visibility (`GET /v1/zoo/fleet`) with collision and
//! stale-lease alerting.
//!
//! Dispatches over Pure-PQ ZAP when configured, falling back transparently to
//! authenticated HTTPS (`api.hanzo.ai`) if ZAP transport is unavailable.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::Args;
use hanzo_client::{Method, Reply};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use crate::commands::product::{enc, HttpStatusError, Seam};

pub const HEARTBEAT_PATH: &str = "/v1/zoo/agents/heartbeat";
pub const AGENT_DELETE_PREFIX: &str = "/v1/zoo/agents";
pub const FLEET_PATH: &str = "/v1/zoo/fleet";
pub const DEFAULT_HARNESS: &str = "hanzo-cli";
pub const DEFAULT_HEARTBEAT_TTL_SECS: u64 = 300;
const DEFAULT_HTTPS_API: &str = "https://api.hanzo.ai";

pub const HEARTBEAT_BACKENDS: &[&str] = &["metal", "cuda", "rocm", "vulkan", "cpu"];
pub const HEARTBEAT_PHASES: &[&str] = &[
    "train", "distill", "quantize", "gate", "bench", "audit", "eval", "idle", "blocked",
];

// ── Validated CLI Types & Parsers ────────────────────────────────────────────

/// Parsed `CUR/TOT` progress step for `hanzo science heartbeat --step`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepProgress {
    pub current: u64,
    pub total: u64,
}

impl StepProgress {
    /// Parse a `CUR/TOT` step string (e.g. `42/100`), rejecting zero totals,
    /// negative/non-numeric inputs, extra slashes, and `current > total`.
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split('/');
        let cur_str = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid --step {raw:?}; expected CUR/TOT (e.g. 42/100)"))?;
        let tot_str = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid --step {raw:?}; expected CUR/TOT (e.g. 42/100)"))?;
        if parts.next().is_some() {
            return Err(format!(
                "invalid --step {raw:?}; expected exactly one '/' (CUR/TOT)"
            ));
        }
        let current: u64 = cur_str.parse().map_err(|_| {
            format!("invalid --step current {cur_str:?}; expected non-negative integer")
        })?;
        let total: u64 = tot_str
            .parse()
            .map_err(|_| format!("invalid --step total {tot_str:?}; expected positive integer"))?;
        if total == 0 {
            return Err("invalid --step: total must be >= 1".to_string());
        }
        if current > total {
            return Err(format!(
                "invalid --step {raw:?}: current ({current}) exceeds total ({total})"
            ));
        }
        Ok(Self { current, total })
    }

    /// Percentage complete rounded to 0.1%.
    pub fn progress_pct(self) -> f64 {
        ((self.current as f64) * 1000.0 / (self.total as f64)).round() / 10.0
    }
}

fn parse_non_empty(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("value must not be empty".to_string());
    }
    Ok(trimmed.to_string())
}

fn parse_positive_u64(raw: &str) -> std::result::Result<u64, String> {
    let n: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid positive integer {raw:?}"))?;
    if n == 0 {
        return Err("ttl must be >= 1".to_string());
    }
    Ok(n)
}

pub fn parse_backend(raw: &str) -> std::result::Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if HEARTBEAT_BACKENDS.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(format!(
            "invalid backend {raw:?}; must be one of: {}",
            HEARTBEAT_BACKENDS.join(", ")
        ))
    }
}

pub fn parse_phase(raw: &str) -> std::result::Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if HEARTBEAT_PHASES.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(format!(
            "invalid phase {raw:?}; must be one of: {}",
            HEARTBEAT_PHASES.join(", ")
        ))
    }
}

// ── CLI Argument Structs ─────────────────────────────────────────────────────

#[derive(Args, Debug, Clone)]
pub struct HeartbeatArgs {
    /// Unique agent ID (defaults to `$HANZO_AGENT_ID` or `<hostname>-<pid>`)
    #[arg(long, value_name = "ID", value_parser = parse_non_empty)]
    pub agent: Option<String>,
    /// Logical session or track name
    #[arg(long, value_name = "NAME")]
    pub session: Option<String>,
    /// Agent harness name
    #[arg(long, value_name = "NAME", default_value = DEFAULT_HARNESS)]
    pub harness: String,
    /// Driving LLM model (e.g. `claude-opus-4-6`, `gpt-5.4`, `zen7`)
    #[arg(long, value_name = "MODEL")]
    pub llm: Option<String>,
    /// Machine identifier (e.g. `dgx`, `isis`, `ra`, `evo`)
    #[arg(long, value_name = "ID")]
    pub machine: Option<String>,
    /// Hardware / GPU class (e.g. `gb10-blackwell`, `m4-max-128gb`)
    #[arg(long, value_name = "CLASS")]
    pub hardware: Option<String>,
    /// Execution backend (`metal|cuda|rocm|vulkan|cpu`)
    #[arg(long, value_name = "BACKEND", value_parser = parse_backend)]
    pub backend: Option<String>,
    /// Target Zoo model (e.g. `zen7-35b-a3b`, `zen6-9b-ptq1`)
    #[arg(long, value_name = "TARGET_ZOO_MODEL")]
    pub model: Option<String>,
    /// Associated Science study ID
    #[arg(long, value_name = "STUDY_ID")]
    pub study: Option<String>,
    /// Work phase (`train|distill|quantize|gate|bench|audit|eval|idle|blocked`)
    #[arg(long, value_name = "PHASE", value_parser = parse_phase)]
    pub phase: Option<String>,
    /// Progress step as `CUR/TOT` (e.g. `42/100`)
    #[arg(long, value_name = "CUR/TOT", value_parser = StepProgress::parse)]
    pub step: Option<StepProgress>,
    /// Latest live metric summary text (e.g. `loss=0.412 tok/s=68.4`)
    #[arg(long, value_name = "TEXT")]
    pub metric: Option<String>,
    /// Associated job ID
    #[arg(long, value_name = "JOB_ID")]
    pub job: Option<String>,
    /// Estimated time remaining (e.g. `12m`, `1h30m`)
    #[arg(long, value_name = "TEXT")]
    pub eta: Option<String>,
    /// Heartbeat lease TTL in seconds
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_HEARTBEAT_TTL_SECS,
        value_parser = parse_positive_u64
    )]
    pub ttl: u64,
    /// Mark agent work complete and deregister (`DELETE /v1/zoo/agents/<id>`)
    #[arg(long)]
    pub done: bool,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct FleetArgs {
    /// Filter fleet by machine ID
    #[arg(long, value_name = "ID")]
    pub machine: Option<String>,
    /// Filter fleet by target Zoo model
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Filter fleet by work phase (`train|distill|quantize|gate|bench|audit|eval|idle|blocked`)
    #[arg(long, value_name = "PHASE", value_parser = parse_phase)]
    pub phase: Option<String>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

// ── Agent ID, Path & Payload Builders ────────────────────────────────────────

fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "localhost".to_string())
}

/// Resolve the effective agent ID with precedence:
/// explicit `--agent` > `$HANZO_AGENT_ID` > `<hostname>-<pid>`.
pub fn resolve_agent_id(
    explicit: Option<&str>,
    env_agent_id: Option<&str>,
    host: &str,
    pid: u32,
) -> String {
    if let Some(id) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return id.to_string();
    }
    if let Some(id) = env_agent_id.map(str::trim).filter(|s| !s.is_empty()) {
        return id.to_string();
    }
    let clean_host = host.trim();
    let host_part = if clean_host.is_empty() {
        "localhost"
    } else {
        clean_host
    };
    format!("{host_part}-{pid}")
}

fn effective_agent_id(explicit: Option<&str>) -> String {
    let env_id = std::env::var("HANZO_AGENT_ID").ok();
    let host = local_hostname();
    resolve_agent_id(explicit, env_id.as_deref(), &host, std::process::id())
}

/// Build the percent-encoded `DELETE /v1/zoo/agents/<id>` path for `--done`.
pub fn agent_delete_path(agent_id: &str) -> String {
    format!("{AGENT_DELETE_PREFIX}/{}", enc(agent_id))
}

fn insert_opt_str(obj: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    if let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert(key.to_string(), json!(v));
    }
}

/// Construct the JSON payload sent to `POST /v1/zoo/agents/heartbeat`.
pub fn build_heartbeat_payload(args: &HeartbeatArgs, agent_id: &str) -> Value {
    let mut obj = Map::new();
    obj.insert("agent_id".to_string(), json!(agent_id));
    let harness = args.harness.trim();
    obj.insert(
        "harness".to_string(),
        json!(if harness.is_empty() {
            DEFAULT_HARNESS
        } else {
            harness
        }),
    );
    obj.insert("ttl_seconds".to_string(), json!(args.ttl));

    insert_opt_str(&mut obj, "session", args.session.as_deref());
    insert_opt_str(&mut obj, "llm", args.llm.as_deref());
    insert_opt_str(&mut obj, "machine", args.machine.as_deref());
    insert_opt_str(&mut obj, "hardware", args.hardware.as_deref());
    insert_opt_str(&mut obj, "backend", args.backend.as_deref());
    insert_opt_str(&mut obj, "model", args.model.as_deref());
    insert_opt_str(&mut obj, "study", args.study.as_deref());
    insert_opt_str(&mut obj, "phase", args.phase.as_deref());
    if let Some(step) = args.step {
        obj.insert("step_current".to_string(), json!(step.current));
        obj.insert("step_total".to_string(), json!(step.total));
        obj.insert("progress_pct".to_string(), json!(step.progress_pct()));
    }
    insert_opt_str(&mut obj, "metric", args.metric.as_deref());
    insert_opt_str(&mut obj, "job_id", args.job.as_deref());
    insert_opt_str(&mut obj, "eta", args.eta.as_deref());

    Value::Object(obj)
}

fn build_fleet_query(args: &FleetArgs) -> Vec<String> {
    let mut q = Vec::new();
    if let Some(m) = args.machine.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        q.push(format!("machine={}", enc(m)));
    }
    if let Some(m) = args.model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        q.push(format!("model={}", enc(m)));
    }
    if let Some(p) = args.phase.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        q.push(format!("phase={}", enc(p)));
    }
    q
}

// ── Transport (Pure-PQ ZAP preferred, authenticated HTTPS fallback) ──────────

fn should_fallback_to_https(err: &anyhow::Error) -> bool {
    if err.downcast_ref::<HttpStatusError>().is_some() {
        return false;
    }
    if std::env::var("HANZO_API_URL")
        .ok()
        .is_some_and(|u| !u.trim().is_empty())
    {
        return false;
    }
    // Never mask explicit authentication refusals from Seam::send_json.
    let msg = err.to_string();
    if msg.contains("sign in") || msg.contains("HANZO_API_KEY_FILE") {
        return false;
    }
    true
}

fn https_fallback_base(seam: &Seam) -> String {
    let base = seam.http_base_url();
    if base.starts_with("https://") {
        base
    } else {
        DEFAULT_HTTPS_API.to_string()
    }
}

fn decode_reply_json(reply: Reply, path: &str, action: &str) -> Result<Value> {
    if (200..300).contains(&reply.status) {
        if reply.body.get("status").and_then(Value::as_str) == Some("error")
            || reply.body.get("ok").and_then(Value::as_bool) == Some(false)
        {
            let msg = reply
                .body
                .get("error")
                .or_else(|| reply.body.get("message"))
                .or_else(|| reply.body.get("detail"))
                .and_then(Value::as_str)
                .unwrap_or("request rejected");
            bail!("{action} failed: {msg}");
        }
        return Ok(reply.body);
    }
    let detail = reply
        .body
        .get("detail")
        .or_else(|| reply.body.get("message"))
        .or_else(|| reply.body.get("error"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| reply.body.to_string());
    Err(HttpStatusError {
        path: path.to_string(),
        status: reply.status,
        detail,
        hint: None,
    }
    .into())
}

async fn send_zoo_json(
    seam: &Seam,
    method: Method,
    path: &str,
    query: &[String],
    body: Option<Value>,
    action: &str,
) -> Result<Value> {
    match seam
        .send_json(method.clone(), path, query, body.clone(), action)
        .await
    {
        Ok(val) => Ok(val),
        Err(err) if !seam.is_http_origin() && should_fallback_to_https(&err) => {
            let fallback_base = https_fallback_base(seam);
            let reply = seam
                .send_at(&fallback_base, method, path, query, body)
                .await
                .with_context(|| {
                    format!(
                        "{action}: ZAP transport failed ({err}) and HTTPS fallback to {fallback_base} failed"
                    )
                })?;
            decode_reply_json(reply, path, action)
        }
        Err(err) => Err(err),
    }
}

// ── Fleet Response Parsing & Terminal Table Rendering ────────────────────────

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FleetAgentRow {
    pub agent_id: String,
    pub session: String,
    pub harness: String,
    pub llm: String,
    pub machine: String,
    pub hardware: String,
    pub backend: String,
    pub model: String,
    pub study: String,
    pub phase: String,
    pub step_current: Option<u64>,
    pub step_total: Option<u64>,
    pub step_text: String,
    pub progress_pct: Option<f64>,
    pub metric: String,
    pub job_id: String,
    pub eta: String,
    pub lease_health: String,
    pub ttl_seconds: Option<u64>,
    pub ttl_remaining_seconds: Option<i64>,
    pub expires_at: String,
    pub stale: bool,
    pub collision: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FleetAlert {
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FleetSnapshot {
    pub agents: Vec<FleetAgentRow>,
    pub alerts: Vec<FleetAlert>,
}

fn str_field(obj: &Map<String, Value>, keys: &[&str]) -> String {
    for key in keys {
        if let Some(s) = obj
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
    }
    String::new()
}

fn u64_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
            if let Some(n) = v.as_i64().filter(|n| *n >= 0) {
                return Some(n as u64);
            }
        }
    }
    None
}

fn i64_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<i64> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(n) = v.as_i64() {
                return Some(n);
            }
            if let Some(n) = v.as_f64().filter(|n| n.is_finite()) {
                return Some(n.round() as i64);
            }
        }
    }
    None
}

fn f64_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<f64> {
    for key in keys {
        if let Some(n) = obj.get(*key).and_then(Value::as_f64).filter(|n| n.is_finite()) {
            return Some(n);
        }
    }
    None
}

fn bool_field(obj: &Map<String, Value>, keys: &[&str]) -> bool {
    for key in keys {
        if let Some(b) = obj.get(*key).and_then(Value::as_bool) {
            return b;
        }
    }
    false
}

fn parse_agent_row(val: &Value) -> Option<FleetAgentRow> {
    let obj = val.as_object()?;
    let agent_id = str_field(obj, &["agent_id", "id", "agent"]);
    if agent_id.is_empty() {
        return None;
    }

    let mut step_current = u64_field(obj, &["step_current", "current_step"]);
    let mut step_total = u64_field(obj, &["step_total", "total_steps"]);
    let mut step_text = String::new();
    if let Some(step_val) = obj.get("step") {
        if let Some(s) = step_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(parsed) = StepProgress::parse(s) {
                step_current.get_or_insert(parsed.current);
                step_total.get_or_insert(parsed.total);
            } else {
                step_text = s.to_string();
            }
        } else if let Some(n) = step_val.as_u64() {
            step_current.get_or_insert(n);
        }
    }

    let lease_obj = obj.get("lease").and_then(Value::as_object);
    let lease_health = {
        let top = str_field(obj, &["lease_health", "health", "lease_status", "status"]);
        if !top.is_empty() {
            top
        } else if let Some(l) = lease_obj {
            str_field(l, &["health", "status"])
        } else {
            String::new()
        }
    };
    let ttl_seconds = u64_field(obj, &["ttl_seconds", "ttl"])
        .or_else(|| lease_obj.and_then(|l| u64_field(l, &["ttl_seconds", "ttl"])));
    let ttl_remaining_seconds = i64_field(
        obj,
        &[
            "ttl_remaining_seconds",
            "remaining_seconds",
            "ttl_remaining",
            "expires_in_seconds",
        ],
    )
    .or_else(|| {
        lease_obj.and_then(|l| {
            i64_field(
                l,
                &[
                    "ttl_remaining_seconds",
                    "remaining_seconds",
                    "ttl_remaining",
                    "expires_in_seconds",
                ],
            )
        })
    });
    let expires_at = {
        let top = str_field(obj, &["expires_at"]);
        if !top.is_empty() {
            top
        } else if let Some(l) = lease_obj {
            str_field(l, &["expires_at"])
        } else {
            String::new()
        }
    };
    let stale = bool_field(obj, &["stale", "is_stale"])
        || lease_health.eq_ignore_ascii_case("stale")
        || lease_health.eq_ignore_ascii_case("expired")
        || ttl_remaining_seconds.is_some_and(|rem| rem <= 0);
    let collision = bool_field(obj, &["collision", "has_collision", "conflicting"])
        || lease_health.eq_ignore_ascii_case("collision");

    Some(FleetAgentRow {
        agent_id,
        session: str_field(obj, &["session", "track"]),
        harness: str_field(obj, &["harness", "agent_harness"]),
        llm: str_field(obj, &["llm", "driving_llm", "agent_model", "agent_llm"]),
        machine: str_field(obj, &["machine", "node", "host"]),
        hardware: str_field(obj, &["hardware", "gpu", "accelerator"]),
        backend: str_field(obj, &["backend"]),
        model: str_field(obj, &["model", "target_model", "zoo_model"]),
        study: str_field(obj, &["study", "study_id"]),
        phase: str_field(obj, &["phase"]),
        step_current,
        step_total,
        step_text,
        progress_pct: f64_field(obj, &["progress_pct", "progress"]),
        metric: str_field(obj, &["metric", "metrics_summary"]),
        job_id: str_field(obj, &["job_id", "job"]),
        eta: str_field(obj, &["eta"]),
        lease_health,
        ttl_seconds,
        ttl_remaining_seconds,
        expires_at,
        stale,
        collision,
    })
}

fn parse_alert_item(val: &Value, default_kind: &str) -> Option<FleetAlert> {
    if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(FleetAlert {
            kind: default_kind.to_ascii_uppercase(),
            message: s.to_string(),
        });
    }
    let obj = val.as_object()?;
    let raw_kind = str_field(obj, &["kind", "type", "severity"]);
    let kind = if raw_kind.is_empty() {
        default_kind.to_ascii_uppercase()
    } else {
        raw_kind.to_ascii_uppercase()
    };
    let mut message = str_field(obj, &["message", "detail", "summary", "reason"]);
    if message.is_empty() {
        let mut parts = Vec::new();
        let machine = str_field(obj, &["machine", "node"]);
        let model = str_field(obj, &["model", "target_model", "resource"]);
        if !machine.is_empty() {
            parts.push(format!("machine={machine}"));
        }
        if !model.is_empty() {
            parts.push(format!("model={model}"));
        }
        let agent = str_field(obj, &["agent_id", "agent"]);
        if !agent.is_empty() {
            parts.push(format!("agent={agent}"));
        }
        if let Some(agents) = obj.get("agents").and_then(Value::as_array) {
            let names: Vec<&str> = agents
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !names.is_empty() {
                parts.push(format!("agents=[{}]", names.join(", ")));
            }
        }
        message = parts.join(" ");
    }
    if message.is_empty() {
        return None;
    }
    Some(FleetAlert { kind, message })
}

impl FleetSnapshot {
    /// Parse a `GET /v1/zoo/fleet` JSON payload (supporting top-level `agents`,
    /// `fleet`, or `{ "data": ... }` envelopes plus `alerts`, `collisions`, and
    /// `stale` / `stale_agents` arrays).
    pub fn from_value(val: &Value) -> Self {
        let root = val
            .get("data")
            .filter(|d| d.is_object())
            .unwrap_or(val);

        let raw_agents = root
            .get("agents")
            .and_then(Value::as_array)
            .or_else(|| root.get("fleet").and_then(Value::as_array))
            .or_else(|| val.get("data").and_then(Value::as_array))
            .or_else(|| val.as_array());

        let agents: Vec<FleetAgentRow> = raw_agents
            .map(|arr| arr.iter().filter_map(parse_agent_row).collect())
            .unwrap_or_default();

        let mut alerts = Vec::new();
        let mut seen = BTreeSet::new();
        fn push_alert(
            alerts: &mut Vec<FleetAlert>,
            seen: &mut BTreeSet<String>,
            alert: FleetAlert,
        ) {
            let key = format!("{}:{}", alert.kind, alert.message);
            if seen.insert(key) {
                alerts.push(alert);
            }
        }

        for source in [root, val] {
            if let Some(arr) = source.get("alerts").and_then(Value::as_array) {
                for item in arr {
                    if let Some(a) = parse_alert_item(item, "ALERT") {
                        push_alert(&mut alerts, &mut seen, a);
                    }
                }
            }
            if let Some(arr) = source.get("collisions").and_then(Value::as_array) {
                for item in arr {
                    if let Some(a) = parse_alert_item(item, "COLLISION") {
                        push_alert(&mut alerts, &mut seen, a);
                    }
                }
            }
            for stale_key in ["stale", "stale_agents"] {
                if let Some(arr) = source.get(stale_key).and_then(Value::as_array) {
                    for item in arr {
                        if let Some(a) = parse_alert_item(item, "STALE") {
                            push_alert(&mut alerts, &mut seen, a);
                        }
                    }
                }
            }
        }

        // Synthesize missing stale / collision alerts from row state when the
        // server did not already report an explicit alert for them.
        let has_server_collision = alerts.iter().any(|a| a.kind.contains("COLLISION"));
        let mut active_by_machine_model: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
        for row in &agents {
            if row.stale
                && !alerts
                    .iter()
                    .any(|a| a.kind.contains("STALE") && a.message.contains(&row.agent_id))
            {
                let mut detail = format!("{} lease stale", row.agent_id);
                if !row.machine.is_empty() || !row.model.is_empty() {
                    detail.push_str(&format!(
                        " (machine={} model={})",
                        dash_if_empty(&row.machine),
                        dash_if_empty(&row.model)
                    ));
                }
                push_alert(
                    &mut alerts,
                    &mut seen,
                    FleetAlert {
                        kind: "STALE".to_string(),
                        message: detail,
                    },
                );
            }
            if row.collision
                && !alerts
                    .iter()
                    .any(|a| a.kind.contains("COLLISION") && a.message.contains(&row.agent_id))
            {
                push_alert(
                    &mut alerts,
                    &mut seen,
                    FleetAlert {
                        kind: "COLLISION".to_string(),
                        message: format!(
                            "{} flagged with active lease collision on {} / {}",
                            row.agent_id,
                            dash_if_empty(&row.machine),
                            dash_if_empty(&row.model)
                        ),
                    },
                );
            }
            if !row.stale
                && !row.phase.eq_ignore_ascii_case("idle")
                && !row.machine.is_empty()
                && !row.model.is_empty()
            {
                active_by_machine_model
                    .entry((row.machine.clone(), row.model.clone()))
                    .or_default()
                    .push(row.agent_id.clone());
            }
        }
        if !has_server_collision {
            for ((machine, model), ids) in active_by_machine_model {
                if ids.len() > 1 {
                    push_alert(
                        &mut alerts,
                        &mut seen,
                        FleetAlert {
                            kind: "COLLISION".to_string(),
                            message: format!(
                                "{} agents ({}) concurrently targeting {} on {}",
                                ids.len(),
                                ids.join(", "),
                                model,
                                machine
                            ),
                        },
                    );
                }
            }
        }

        Self { agents, alerts }
    }
}

fn dash_if_empty(s: &str) -> &str {
    if s.trim().is_empty() {
        "-"
    } else {
        s.trim()
    }
}

fn truncate(s: &str, max: usize) -> String {
    let clean = s.replace(['\n', '\r'], " ");
    let count = clean.chars().count();
    if count <= max {
        clean
    } else if max <= 1 {
        "…".to_string()
    } else {
        let head: String = clean.chars().take(max - 1).collect();
        format!("{head}…")
    }
}

fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(&format!("{:<width$}", h, width = widths[i]));
    }
    out.push('\n');
    for (i, w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(&"-".repeat(*w));
    }
    out.push('\n');
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let w = widths.get(i).copied().unwrap_or(cell.len());
            out.push_str(&format!("{:<width$}", cell, width = w));
        }
        out.push('\n');
    }
    out
}

fn format_agent_cell(row: &FleetAgentRow) -> String {
    let text = if !row.session.is_empty() && row.session != row.agent_id {
        format!("{} ({})", row.agent_id, row.session)
    } else {
        row.agent_id.clone()
    };
    truncate(&text, 28)
}

fn format_llm_cell(row: &FleetAgentRow) -> String {
    let text = match (row.llm.is_empty(), row.harness.is_empty()) {
        (false, false) => format!("{} [{}]", row.llm, row.harness),
        (false, true) => row.llm.clone(),
        (true, false) => row.harness.clone(),
        (true, true) => "-".to_string(),
    };
    truncate(&text, 28)
}

fn format_machine_cell(row: &FleetAgentRow) -> String {
    let mut base = match (row.machine.is_empty(), row.hardware.is_empty()) {
        (false, false) => format!("{} · {}", row.machine, row.hardware),
        (false, true) => row.machine.clone(),
        (true, false) => row.hardware.clone(),
        (true, true) => String::new(),
    };
    if !row.backend.is_empty() {
        if base.is_empty() {
            base = row.backend.clone();
        } else {
            base.push_str(&format!(" ({})", row.backend));
        }
    }
    if base.is_empty() {
        "-".to_string()
    } else {
        truncate(&base, 30)
    }
}

fn format_model_cell(row: &FleetAgentRow) -> String {
    let text = match (row.model.is_empty(), row.study.is_empty()) {
        (false, false) => format!("{} [{}]", row.model, row.study),
        (false, true) => row.model.clone(),
        (true, false) => format!("[{}]", row.study),
        (true, true) => "-".to_string(),
    };
    truncate(&text, 28)
}

fn format_phase_progress_cell(row: &FleetAgentRow) -> String {
    let mut parts = Vec::new();
    if !row.phase.is_empty() {
        parts.push(row.phase.clone());
    }
    match (row.step_current, row.step_total) {
        (Some(cur), Some(tot)) if tot > 0 => {
            let pct = row
                .progress_pct
                .unwrap_or_else(|| ((cur as f64) * 100.0) / (tot as f64));
            parts.push(format!("{cur}/{tot} ({pct:.0}%)"));
        }
        (Some(cur), None) => parts.push(format!("step {cur}")),
        _ if !row.step_text.is_empty() => parts.push(row.step_text.clone()),
        _ if row.progress_pct.is_some() => {
            parts.push(format!("{:.0}%", row.progress_pct.unwrap_or(0.0)));
        }
        _ => {}
    }
    if !row.eta.is_empty() {
        parts.push(format!("ETA {}", row.eta));
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        truncate(&parts.join(" "), 32)
    }
}

fn format_metric_cell(row: &FleetAgentRow) -> String {
    if !row.metric.is_empty() {
        truncate(&row.metric, 30)
    } else if !row.job_id.is_empty() {
        truncate(&format!("job:{}", row.job_id), 30)
    } else {
        "-".to_string()
    }
}

fn remaining_seconds(row: &FleetAgentRow, now: DateTime<Utc>) -> Option<i64> {
    if let Some(rem) = row.ttl_remaining_seconds {
        return Some(rem);
    }
    if !row.expires_at.is_empty() {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&row.expires_at) {
            return Some((dt.with_timezone(&Utc) - now).num_seconds());
        }
    }
    None
}

fn format_lease_health_cell(row: &FleetAgentRow, now: DateTime<Utc>) -> String {
    let rem = remaining_seconds(row, now);
    if row.collision {
        return match rem {
            Some(s) if s > 0 => format!("COLLISION ({s}s)"),
            _ => "COLLISION".to_string(),
        };
    }
    if row.stale {
        return match rem {
            Some(s) if s < 0 => format!("STALE ({}s ago)", -s),
            Some(0) => "STALE (0s)".to_string(),
            _ => "STALE".to_string(),
        };
    }
    if !row.lease_health.is_empty() {
        return match rem {
            Some(s) => format!("{} ({s}s)", row.lease_health),
            None => row.lease_health.clone(),
        };
    }
    if let Some(s) = rem {
        if s <= 0 {
            format!("STALE ({}s ago)", (-s).max(0))
        } else if s <= 60 {
            format!("expiring ({s}s)")
        } else {
            format!("healthy ({s}s)")
        }
    } else if let Some(ttl) = row.ttl_seconds {
        format!("ttl {ttl}s")
    } else {
        "-".to_string()
    }
}

/// Render the crisp terminal table and active collision/stale alerts for
/// `hanzo science fleet`.
pub fn render_fleet(snapshot: &FleetSnapshot) -> String {
    render_fleet_at(snapshot, Utc::now())
}

pub(crate) fn render_fleet_at(snapshot: &FleetSnapshot, now: DateTime<Utc>) -> String {
    let mut out = String::new();
    let total = snapshot.agents.len();
    let stale_count = snapshot.agents.iter().filter(|a| a.stale).count();
    let collision_count = snapshot.agents.iter().filter(|a| a.collision).count();
    let healthy_count = total.saturating_sub(stale_count + collision_count);

    if total == 0 {
        out.push_str("Zoo Science Fleet — 0 active agents\n");
        if snapshot.alerts.is_empty() {
            out.push_str("No active agents reported by /v1/zoo/fleet.\n");
            return out;
        }
    } else {
        out.push_str(&format!(
            "Zoo Science Fleet — {total} agent{} ({healthy_count} healthy",
            if total == 1 { "" } else { "s" }
        ));
        if stale_count > 0 {
            out.push_str(&format!(", {stale_count} stale"));
        }
        if collision_count > 0 {
            out.push_str(&format!(", {collision_count} collision"));
        }
        if !snapshot.alerts.is_empty() {
            out.push_str(&format!(
                ", {} alert{}",
                snapshot.alerts.len(),
                if snapshot.alerts.len() == 1 { "" } else { "s" }
            ));
        }
        out.push_str(")\n\n");

        let headers = [
            "AGENT",
            "DRIVING LLM",
            "MACHINE / GPU",
            "TARGET MODEL",
            "PHASE / PROGRESS",
            "METRIC",
            "LEASE HEALTH",
        ];
        let rows: Vec<Vec<String>> = snapshot
            .agents
            .iter()
            .map(|row| {
                vec![
                    format_agent_cell(row),
                    format_llm_cell(row),
                    format_machine_cell(row),
                    format_model_cell(row),
                    format_phase_progress_cell(row),
                    format_metric_cell(row),
                    format_lease_health_cell(row, now),
                ]
            })
            .collect();
        out.push_str(&render_table(&headers, &rows));
    }

    if !snapshot.alerts.is_empty() {
        out.push_str(&format!("\nACTIVE ALERTS ({}):\n", snapshot.alerts.len()));
        for alert in &snapshot.alerts {
            out.push_str(&format!("  [{}] {}\n", alert.kind, alert.message));
        }
    } else {
        out.push_str("\nAlerts: none (fleet healthy)\n");
    }

    out
}

fn render_heartbeat_confirmation(args: &HeartbeatArgs, agent_id: &str) -> String {
    if args.done {
        return format!("heartbeat done: deregistered agent={agent_id}\n");
    }
    let mut parts = vec![format!("agent={agent_id}")];
    if let Some(phase) = args.phase.as_deref() {
        parts.push(format!("phase={phase}"));
    }
    if let Some(model) = args.model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("model={model}"));
    }
    if let Some(machine) = args
        .machine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("machine={machine}"));
    }
    if let Some(step) = args.step {
        parts.push(format!(
            "step={}/{} ({:.0}%)",
            step.current,
            step.total,
            step.progress_pct()
        ));
    }
    parts.push(format!("ttl={}s", args.ttl));
    format!("heartbeat ok: {}\n", parts.join(" "))
}

// ── Command Runners ──────────────────────────────────────────────────────────

pub async fn run_heartbeat(seam: &Seam, args: HeartbeatArgs, default_json: bool) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    execute_heartbeat(seam, args, default_json, &mut stdout).await
}

pub(crate) async fn execute_heartbeat(
    seam: &Seam,
    args: HeartbeatArgs,
    default_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    let as_json = args.json || default_json;
    let agent_id = effective_agent_id(args.agent.as_deref());

    let reply = if args.done {
        let path = agent_delete_path(&agent_id);
        let res = send_zoo_json(
            seam,
            Method::DELETE,
            &path,
            &[],
            None,
            "deregister Zoo Science agent heartbeat",
        )
        .await?;
        if res.is_null() {
            json!({ "ok": true, "agent_id": agent_id, "done": true })
        } else {
            res
        }
    } else {
        let payload = build_heartbeat_payload(&args, &agent_id);
        send_zoo_json(
            seam,
            Method::POST,
            HEARTBEAT_PATH,
            &[],
            Some(payload),
            "emit Zoo Science agent heartbeat",
        )
        .await?
    };

    if as_json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&reply).context("serializing heartbeat response")?
        )?;
    } else {
        write!(out, "{}", render_heartbeat_confirmation(&args, &agent_id))?;
    }
    Ok(())
}

pub async fn run_fleet(seam: &Seam, args: FleetArgs, default_json: bool) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    execute_fleet(seam, args, default_json, &mut stdout).await
}

pub(crate) async fn execute_fleet(
    seam: &Seam,
    args: FleetArgs,
    default_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    let as_json = args.json || default_json;
    let query = build_fleet_query(&args);
    let reply = send_zoo_json(
        seam,
        Method::GET,
        FLEET_PATH,
        &query,
        None,
        "fetch Zoo Science agent fleet",
    )
    .await?;

    if as_json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&reply).context("serializing fleet response")?
        )?;
    } else {
        let snapshot = FleetSnapshot::from_value(&reply);
        write!(out, "{}", render_fleet(&snapshot))?;
    }
    Ok(())
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::science::{ScienceArgs, ScienceCommand};
    use clap::Parser;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Parser)]
    struct TestScienceCli {
        #[command(flatten)]
        science: ScienceArgs,
    }

    #[derive(Debug, Clone)]
    struct RecordedReq {
        method: String,
        target: String,
        authorization: Option<String>,
        org: Option<String>,
        body: Value,
    }

    async fn spawn_mock_zoo_server<F>(handler: F) -> (String, Arc<Mutex<Vec<RecordedReq>>>)
    where
        F: Fn(&RecordedReq) -> (u16, Option<Value>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let recorded = Arc::clone(&recorded_bg);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break None;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    };
                    let Some(header_end) = header_end else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                    let content_len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + content_len {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let req_line = head.lines().next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    let header_val = |name: &str| {
                        head.lines().find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                        })
                    };
                    let body_bytes = &raw[header_end..raw.len().min(header_end + content_len)];
                    let body = if body_bytes.is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_slice(body_bytes).unwrap_or(Value::Null)
                    };
                    let req = RecordedReq {
                        method,
                        target,
                        authorization: header_val("authorization"),
                        org: header_val("x-org-id"),
                        body,
                    };
                    let (status, resp_body) = handler(&req);
                    recorded.lock().unwrap().push(req);

                    let reason = match status {
                        200 => "OK",
                        204 => "No Content",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        404 => "Not Found",
                        409 => "Conflict",
                        _ => "Error",
                    };
                    let payload = resp_body
                        .map(|v| serde_json::to_string(&v).unwrap())
                        .unwrap_or_default();
                    let resp = if status == 204 {
                        format!(
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (format!("http://{addr}"), recorded)
    }

    #[test]
    fn step_progress_parses_valid_and_rejects_invalid() {
        let s = StepProgress::parse("42/100").unwrap();
        assert_eq!(s, StepProgress { current: 42, total: 100 });
        assert_eq!(s.progress_pct(), 42.0);

        let spaced = StepProgress::parse(" 3 / 12 ").unwrap();
        assert_eq!(spaced, StepProgress { current: 3, total: 12 });
        assert_eq!(spaced.progress_pct(), 25.0);

        let zero = StepProgress::parse("0/10").unwrap();
        assert_eq!(zero.progress_pct(), 0.0);

        let done = StepProgress::parse("1000/1000").unwrap();
        assert_eq!(done.progress_pct(), 100.0);

        for bad in [
            "",
            "42",
            "42/",
            "/100",
            "5/0",
            "11/10",
            "1/2/3",
            "-1/10",
            "abc/10",
            "10/xyz",
        ] {
            assert!(
                StepProgress::parse(bad).is_err(),
                "expected StepProgress::parse({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn cli_parses_all_heartbeat_and_fleet_flags_and_rejects_invalid() {
        let parsed = TestScienceCli::try_parse_from([
            "hanzo",
            "heartbeat",
            "--agent",
            "dgx-track24",
            "--session",
            "zen7-qat",
            "--harness",
            "codex",
            "--llm",
            "claude-opus-4-6",
            "--machine",
            "dgx",
            "--hardware",
            "gb10-blackwell",
            "--backend",
            "CUDA",
            "--model",
            "zen7-35b-a3b",
            "--study",
            "study-10k",
            "--phase",
            "Quantize",
            "--step",
            "42/100",
            "--metric",
            "ppl=4.12 tok/s=68.4",
            "--job",
            "job-99",
            "--eta",
            "12m",
            "--ttl",
            "600",
        ])
        .unwrap();

        match parsed.science.command {
            Some(ScienceCommand::Heartbeat(h)) => {
                assert_eq!(h.agent.as_deref(), Some("dgx-track24"));
                assert_eq!(h.session.as_deref(), Some("zen7-qat"));
                assert_eq!(h.harness, "codex");
                assert_eq!(h.llm.as_deref(), Some("claude-opus-4-6"));
                assert_eq!(h.machine.as_deref(), Some("dgx"));
                assert_eq!(h.hardware.as_deref(), Some("gb10-blackwell"));
                assert_eq!(h.backend.as_deref(), Some("cuda"));
                assert_eq!(h.model.as_deref(), Some("zen7-35b-a3b"));
                assert_eq!(h.study.as_deref(), Some("study-10k"));
                assert_eq!(h.phase.as_deref(), Some("quantize"));
                assert_eq!(h.step, Some(StepProgress { current: 42, total: 100 }));
                assert_eq!(h.metric.as_deref(), Some("ppl=4.12 tok/s=68.4"));
                assert_eq!(h.job.as_deref(), Some("job-99"));
                assert_eq!(h.eta.as_deref(), Some("12m"));
                assert_eq!(h.ttl, 600);
                assert!(!h.done);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Defaults check
        let minimal = TestScienceCli::try_parse_from(["hanzo", "heartbeat"]).unwrap();
        match minimal.science.command {
            Some(ScienceCommand::Heartbeat(h)) => {
                assert_eq!(h.harness, DEFAULT_HARNESS);
                assert_eq!(h.ttl, DEFAULT_HEARTBEAT_TTL_SECS);
                assert!(!h.done);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Fleet flags check
        let fleet = TestScienceCli::try_parse_from([
            "hanzo",
            "fleet",
            "--machine",
            "dgx",
            "--model",
            "zen7-35b-a3b",
            "--phase",
            "TRAIN",
            "--json",
        ])
        .unwrap();
        match fleet.science.command {
            Some(ScienceCommand::Fleet(f)) => {
                assert_eq!(f.machine.as_deref(), Some("dgx"));
                assert_eq!(f.model.as_deref(), Some("zen7-35b-a3b"));
                assert_eq!(f.phase.as_deref(), Some("train"));
                assert!(f.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Invalid values fail closed
        for bad in [
            vec!["hanzo", "heartbeat", "--backend", "tpu"],
            vec!["hanzo", "heartbeat", "--phase", "deploy"],
            vec!["hanzo", "heartbeat", "--step", "15/10"],
            vec!["hanzo", "heartbeat", "--ttl", "0"],
            vec!["hanzo", "heartbeat", "--agent", "   "],
            vec!["hanzo", "fleet", "--phase", "bogus"],
        ] {
            assert!(
                TestScienceCli::try_parse_from(&bad).is_err(),
                "expected invalid CLI args {bad:?} to fail"
            );
        }
    }

    #[test]
    fn resolve_agent_id_precedence_and_delete_path_encoding() {
        assert_eq!(
            resolve_agent_id(Some("  explicit-1  "), Some("env-1"), "dgx", 42),
            "explicit-1"
        );
        assert_eq!(
            resolve_agent_id(None, Some("  env-agent "), "dgx", 42),
            "env-agent"
        );
        assert_eq!(resolve_agent_id(None, Some("   "), "dgx", 42), "dgx-42");
        assert_eq!(resolve_agent_id(None, None, "", 99), "localhost-99");

        assert_eq!(agent_delete_path("dgx-1"), "/v1/zoo/agents/dgx-1");
        assert_eq!(
            agent_delete_path("org/agent 1?x=1"),
            "/v1/zoo/agents/org%2Fagent%201%3Fx%3D1"
        );
    }

    #[test]
    fn build_heartbeat_payload_constructs_minimal_and_full_json() {
        let minimal = HeartbeatArgs {
            agent: None,
            session: None,
            harness: DEFAULT_HARNESS.to_string(),
            llm: None,
            machine: None,
            hardware: None,
            backend: None,
            model: None,
            study: None,
            phase: None,
            step: None,
            metric: None,
            job: None,
            eta: None,
            ttl: DEFAULT_HEARTBEAT_TTL_SECS,
            done: false,
            json: false,
        };
        let p = build_heartbeat_payload(&minimal, "isis-1234");
        assert_eq!(
            p,
            json!({
                "agent_id": "isis-1234",
                "harness": "hanzo-cli",
                "ttl_seconds": 300,
            })
        );

        let full = HeartbeatArgs {
            agent: Some("dgx-a".to_string()),
            session: Some("track-24".to_string()),
            harness: "hanzo-dev".to_string(),
            llm: Some("claude-opus-4-6".to_string()),
            machine: Some("dgx".to_string()),
            hardware: Some("gb10-blackwell".to_string()),
            backend: Some("cuda".to_string()),
            model: Some("zen7-35b-a3b".to_string()),
            study: Some("study-zen7".to_string()),
            phase: Some("distill".to_string()),
            step: Some(StepProgress { current: 25, total: 100 }),
            metric: Some("kl=0.042".to_string()),
            job: Some("job-77".to_string()),
            eta: Some("18m".to_string()),
            ttl: 450,
            done: false,
            json: false,
        };
        let fp = build_heartbeat_payload(&full, "dgx-a");
        assert_eq!(
            fp,
            json!({
                "agent_id": "dgx-a",
                "harness": "hanzo-dev",
                "ttl_seconds": 450,
                "session": "track-24",
                "llm": "claude-opus-4-6",
                "machine": "dgx",
                "hardware": "gb10-blackwell",
                "backend": "cuda",
                "model": "zen7-35b-a3b",
                "study": "study-zen7",
                "phase": "distill",
                "step_current": 25,
                "step_total": 100,
                "progress_pct": 25.0,
                "metric": "kl=0.042",
                "job_id": "job-77",
                "eta": "18m",
            })
        );
    }

    #[test]
    fn render_fleet_formats_table_and_collision_and_stale_alerts() {
        let now = DateTime::parse_from_rfc3339("2026-12-27T20:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let raw = json!({
            "agents": [
                {
                    "agent_id": "dgx-worker-1",
                    "session": "rung1",
                    "harness": "hanzo-cli",
                    "llm": "claude-opus-4-6",
                    "machine": "dgx",
                    "hardware": "gb10-blackwell",
                    "backend": "cuda",
                    "model": "zen7-35b-a3b",
                    "study": "s-10k",
                    "phase": "train",
                    "step_current": 42,
                    "step_total": 100,
                    "progress_pct": 42.0,
                    "metric": "loss=0.412",
                    "eta": "12m",
                    "lease_health": "healthy",
                    "ttl_remaining_seconds": 240
                },
                {
                    "agent_id": "isis-gate-2",
                    "harness": "codex",
                    "llm": "gpt-5.4",
                    "machine": "isis",
                    "hardware": "m4-max-128gb",
                    "backend": "metal",
                    "model": "zen6-9b-ptq1",
                    "phase": "gate",
                    "step": "9/12",
                    "metric": "9/12 PASS",
                    "stale": true,
                    "ttl_remaining_seconds": -45
                }
            ],
            "alerts": [
                {
                    "kind": "collision",
                    "message": "dgx-worker-1 and dgx-worker-2 both hold zen7-35b-a3b on dgx"
                }
            ]
        });

        let snapshot = FleetSnapshot::from_value(&raw);
        assert_eq!(snapshot.agents.len(), 2);
        // Server collision alert + synthesized stale alert for isis-gate-2
        assert_eq!(snapshot.alerts.len(), 2);

        let rendered = render_fleet_at(&snapshot, now);
        for expected in [
            "AGENT",
            "DRIVING LLM",
            "MACHINE / GPU",
            "TARGET MODEL",
            "PHASE / PROGRESS",
            "METRIC",
            "LEASE HEALTH",
            "dgx-worker-1 (rung1)",
            "claude-opus-4-6 [hanzo-cli]",
            "dgx · gb10-blackwell (cuda)",
            "zen7-35b-a3b [s-10k]",
            "train 42/100 (42%) ETA 12m",
            "loss=0.412",
            "healthy (240s)",
            "isis-gate-2",
            "gpt-5.4 [codex]",
            "isis · m4-max-128gb (metal)",
            "gate 9/12 (75%)",
            "STALE (45s ago)",
            "ACTIVE ALERTS (2):",
            "[COLLISION] dgx-worker-1 and dgx-worker-2 both hold zen7-35b-a3b on dgx",
            "[STALE] isis-gate-2 lease stale",
        ] {
            assert!(
                rendered.contains(expected),
                "rendered fleet table missing {expected:?}:\n{rendered}"
            );
        }

        // Empty fleet renders cleanly
        let empty = FleetSnapshot::from_value(&json!({"agents": []}));
        let empty_out = render_fleet_at(&empty, now);
        assert!(empty_out.contains("0 active agents"));
        assert!(empty_out.contains("No active agents"));
    }

    #[test]
    fn fleet_synthesizes_client_collision_when_two_agents_share_machine_and_model() {
        let raw = json!({
            "data": {
                "agents": [
                    {
                        "agent_id": "a1",
                        "machine": "dgx",
                        "model": "zen7-35b-a3b",
                        "phase": "train",
                        "ttl_remaining_seconds": 200
                    },
                    {
                        "agent_id": "a2",
                        "machine": "dgx",
                        "model": "zen7-35b-a3b",
                        "phase": "quantize",
                        "ttl_remaining_seconds": 180
                    }
                ]
            }
        });
        let snapshot = FleetSnapshot::from_value(&raw);
        assert_eq!(snapshot.agents.len(), 2);
        assert!(snapshot
            .alerts
            .iter()
            .any(|a| a.kind == "COLLISION" && a.message.contains("a1, a2")));
    }

    #[tokio::test]
    async fn mock_http_roundtrip_heartbeat_done_and_fleet() {
        let (base_url, reqs) = spawn_mock_zoo_server(|req| match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/v1/zoo/agents/heartbeat") => (
                200,
                Some(json!({
                    "ok": true,
                    "agent_id": req.body["agent_id"],
                    "ttl_seconds": req.body["ttl_seconds"],
                })),
            ),
            ("DELETE", path) if path.starts_with("/v1/zoo/agents/") => (204, None),
            ("GET", target) if target.starts_with("/v1/zoo/fleet") => (
                200,
                Some(json!({
                    "agents": [
                        {
                            "agent_id": "dgx-track24",
                            "llm": "claude-opus-4-6",
                            "harness": "hanzo-cli",
                            "machine": "dgx",
                            "hardware": "gb10-blackwell",
                            "backend": "cuda",
                            "model": "zen7-35b-a3b",
                            "phase": "bench",
                            "step_current": 7,
                            "step_total": 10,
                            "metric": "68.4 tok/s",
                            "ttl_remaining_seconds": 290
                        }
                    ],
                    "alerts": []
                })),
            ),
            _ => (404, Some(json!({"error": "not found"}))),
        })
        .await;

        let seam = Seam::for_http_test(&base_url, "test-bearer-token", Some("hanzo".to_string()));

        // 1. POST /v1/zoo/agents/heartbeat
        let hb_args = HeartbeatArgs {
            agent: Some("dgx-track24".to_string()),
            session: Some("t24".to_string()),
            harness: DEFAULT_HARNESS.to_string(),
            llm: Some("claude-opus-4-6".to_string()),
            machine: Some("dgx".to_string()),
            hardware: Some("gb10-blackwell".to_string()),
            backend: Some("cuda".to_string()),
            model: Some("zen7-35b-a3b".to_string()),
            study: Some("s-24".to_string()),
            phase: Some("bench".to_string()),
            step: Some(StepProgress { current: 7, total: 10 }),
            metric: Some("68.4 tok/s".to_string()),
            job: Some("job-24".to_string()),
            eta: Some("5m".to_string()),
            ttl: 300,
            done: false,
            json: false,
        };
        let mut out = Vec::new();
        execute_heartbeat(&seam, hb_args, false, &mut out)
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("heartbeat ok: agent=dgx-track24"));
        assert!(text.contains("step=7/10 (70%)"));

        // 2. DELETE /v1/zoo/agents/<id> via --done (handles 204 No Content & percent-encoding)
        let done_args = HeartbeatArgs {
            agent: Some("dgx/worker 1".to_string()),
            session: None,
            harness: DEFAULT_HARNESS.to_string(),
            llm: None,
            machine: None,
            hardware: None,
            backend: None,
            model: None,
            study: None,
            phase: None,
            step: None,
            metric: None,
            job: None,
            eta: None,
            ttl: 300,
            done: true,
            json: true,
        };
        let mut done_out = Vec::new();
        execute_heartbeat(&seam, done_args, false, &mut done_out)
            .await
            .unwrap();
        let done_json: Value = serde_json::from_slice(&done_out).unwrap();
        assert_eq!(done_json["ok"], json!(true));
        assert_eq!(done_json["done"], json!(true));

        // 3. GET /v1/zoo/fleet (table output + query params)
        let fleet_args = FleetArgs {
            machine: Some("dgx".to_string()),
            model: None,
            phase: Some("bench".to_string()),
            json: false,
        };
        let mut fleet_out = Vec::new();
        execute_fleet(&seam, fleet_args, false, &mut fleet_out)
            .await
            .unwrap();
        let fleet_text = String::from_utf8(fleet_out).unwrap();
        assert!(fleet_text.contains("dgx-track24"));
        assert!(fleet_text.contains("68.4 tok/s"));
        assert!(fleet_text.contains("Alerts: none (fleet healthy)"));

        // 4. GET /v1/zoo/fleet --json
        let mut fleet_json_out = Vec::new();
        execute_fleet(
            &seam,
            FleetArgs {
                json: true,
                ..Default::default()
            },
            false,
            &mut fleet_json_out,
        )
        .await
        .unwrap();
        let fleet_json: Value = serde_json::from_slice(&fleet_json_out).unwrap();
        assert_eq!(fleet_json["agents"][0]["agent_id"], json!("dgx-track24"));

        // Verify recorded HTTP requests & auth headers
        let log = reqs.lock().unwrap();
        assert_eq!(log.len(), 4);
        assert_eq!(log[0].method, "POST");
        assert_eq!(log[0].target, "/v1/zoo/agents/heartbeat");
        assert_eq!(
            log[0].authorization.as_deref(),
            Some("Bearer test-bearer-token")
        );
        assert_eq!(log[0].org.as_deref(), Some("hanzo"));
        assert_eq!(log[0].body["step_current"], json!(7));
        assert_eq!(log[0].body["step_total"], json!(10));
        assert_eq!(log[0].body["progress_pct"], json!(70.0));

        assert_eq!(log[1].method, "DELETE");
        assert_eq!(log[1].target, "/v1/zoo/agents/dgx%2Fworker%201");
        assert_eq!(
            log[1].authorization.as_deref(),
            Some("Bearer test-bearer-token")
        );

        assert_eq!(log[2].method, "GET");
        assert_eq!(log[2].target, "/v1/zoo/fleet?machine=dgx&phase=bench");

        assert_eq!(log[3].method, "GET");
        assert_eq!(log[3].target, "/v1/zoo/fleet");
    }
}
