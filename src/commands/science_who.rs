//! `hanzo science who` — live fleet GPU workers, active scientist agents across
//! computers, GPU queue & schedules, attribution health %, and newest runs.
//!
//! Works with zero environment variables out of the box:
//! - Queries Cloud concurrently (`/v1/fleet/workers`, `/v1/workflow/namespaces/runs/activities`,
//!   `/v1/workflow/namespaces/runs/schedules`, `/v1/research/scientists/live`,
//!   `/v1/science/correlate`, `/v1/science/runs`).
//! - Gracefully handles 404 on `/v1/research/scientists/live` and offline/signed-out
//!   states by falling back to local host process + `:36900` engine detection.

use anyhow::Result;
use chrono::{DateTime, Utc};
use clap::Args;
use colored::*;
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(any(unix, test))]
use std::collections::HashMap;
use std::collections::{BTreeMap, HashSet};
#[cfg(any(unix, test))]
use std::path::Path;
use std::time::Duration;

use crate::commands::product::Seam;
use crate::commands::science::{is_science_unavailable_error, send_with_fallback};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

const DEFAULT_ENGINE_PORT: u16 = 36900;
#[cfg(any(unix, test))]
const MAX_LOCAL_AGENTS: usize = 64;

#[derive(Args, Debug, Clone, Default)]
pub struct WhoArgs {
    /// Include legacy/duplicate offline worker entries in the fleet table
    #[arg(long)]
    pub all: bool,
    /// Maximum number of recent jobs and runs to show
    #[arg(long, default_value_t = 8)]
    pub limit: usize,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FleetWorkerView {
    pub host: String,
    pub id: String,
    pub status: String,
    pub busy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub busy_reason: Option<String>,
    pub gpu: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vram_gib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub util_pct: Option<f64>,
    #[serde(default)]
    pub loaded_models: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_heartbeat: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_age: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveScientistView {
    pub host: String,
    pub harness: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub study: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueueJobView {
    pub id: String,
    pub status: String,
    pub queue: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduleView {
    pub id: String,
    pub state: String,
    pub queue: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttributionGroupSummary {
    pub harness: String,
    pub model: String,
    pub runs: u64,
    pub complete: u64,
    pub attributed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttributionHealth {
    pub total_runs: u64,
    pub attributed_runs: u64,
    pub unattributed_runs: u64,
    pub health_pct: f64,
    pub groups: Vec<AttributionGroupSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecentRunView {
    pub id: String,
    pub benchmark: String,
    pub harness: String,
    pub model: String,
    pub completion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScienceWhoReport {
    pub generated_at: String,
    pub local_host: String,
    pub cloud_connected: bool,
    pub fleet: Vec<FleetWorkerView>,
    pub online_workers: usize,
    pub active_jobs: Vec<QueueJobView>,
    pub recent_jobs: Vec<QueueJobView>,
    pub schedules: Vec<ScheduleView>,
    pub scientists_source: String,
    pub scientists: Vec<LiveScientistView>,
    pub attribution: AttributionHealth,
    pub newest_runs: Vec<RecentRunView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded: Vec<String>,
}

// ── Pure helpers (privacy-safe local detection + normalization) ──────────────

fn is_sentinel(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("unknown")
        || t.eq_ignore_ascii_case("unattributed")
        || t.eq_ignore_ascii_case("none")
        || t.eq_ignore_ascii_case("null")
        || t.eq_ignore_ascii_case("default")
}

fn sanitize_host(raw: &str) -> String {
    let short = raw.trim().split('.').next().unwrap_or("").trim();
    let cleaned: String = short
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    if cleaned.is_empty() {
        "local".to_string()
    } else {
        cleaned
    }
}

pub fn detect_local_hostname() -> String {
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("hostname").arg("-s").output() {
            if out.status.success() {
                let s = sanitize_host(&String::from_utf8_lossy(&out.stdout));
                if s != "local" {
                    return s;
                }
            }
        }
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(v) = std::env::var(key) {
            let s = sanitize_host(&v);
            if s != "local" {
                return s;
            }
        }
    }
    "local".to_string()
}

#[cfg(any(unix, test))]
fn canonicalize_model(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if is_sentinel(s) {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("models/")
        .or_else(|| s.strip_prefix("MODELS/"))
    {
        s = rest.trim();
    }
    if let Some((head, _)) = s.split_once('[') {
        s = head.trim();
    }
    let lowered = s.to_ascii_lowercase();
    if is_sentinel(&lowered)
        || lowered.len() > 96
        || !lowered
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/@+".contains(&b))
    {
        return None;
    }
    Some(lowered)
}

#[cfg(any(unix, test))]
fn parse_etime_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (days, rest) = match trimmed.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0u64, trimmed),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let hms = match parts.as_slice() {
        [m, s] => m.checked_mul(60)?.checked_add(*s)?,
        [h, m, s] => h
            .checked_mul(3600)?
            .checked_add(m.checked_mul(60)?)?
            .checked_add(*s)?,
        _ => return None,
    };
    days.checked_mul(86_400)?.checked_add(hms)
}

fn format_age_secs(secs: u64) -> String {
    match secs {
        0..=119 => format!("{secs}s"),
        120..=7199 => format!("{}m", secs / 60),
        7200..=172_799 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

fn format_rfc3339_age(raw: &str, now: DateTime<Utc>) -> Option<String> {
    let ts = DateTime::parse_from_rfc3339(raw.trim())
        .ok()?
        .with_timezone(&Utc);
    let diff = (now - ts).num_seconds().max(0) as u64;
    Some(format!("{} ago", format_age_secs(diff)))
}

#[cfg(any(unix, test))]
fn path_basename(raw: &str) -> &str {
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    s.rsplit(['/', '\\']).next().unwrap_or(s)
}

#[cfg(any(unix, test))]
fn extract_safe_model_flag(tokens: &[&str]) -> Option<String> {
    let mut i = 1usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            break;
        }
        if let Some(val) = tok.strip_prefix("--model=") {
            return canonicalize_model(val);
        }
        if matches!(tok, "--model" | "-m") {
            if let Some(next) = tokens.get(i + 1) {
                if !next.starts_with('-') {
                    return canonicalize_model(next);
                }
            }
        }
        i += 1;
    }
    None
}

#[cfg(any(unix, test))]
fn classify_local_process(comm: &str, args: &str) -> Option<(&'static str, Option<String>)> {
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let comm_base = path_basename(comm).to_ascii_lowercase();
    let arg0_base = tokens
        .first()
        .map(|s| path_basename(s).to_ascii_lowercase())
        .unwrap_or_default();

    let match_exact = |bin: &str| -> Option<&'static str> {
        match bin {
            "claude" | "claude-code" => Some("claude-code"),
            "codex" | "codex-cli" => Some("codex"),
            "agy" | "antigravity" => Some("antigravity"),
            "hanzo-dev" | "hanzo-gen" => Some("hanzo-dev"),
            _ => None,
        }
    };

    let harness = match_exact(&comm_base)
        .or_else(|| match_exact(&arg0_base))
        .or_else(|| {
            if (comm_base == "hanzo" || arg0_base == "hanzo")
                && tokens.get(1).is_some_and(|t| *t == "dev")
            {
                return Some("hanzo-dev");
            }
            if matches!(comm_base.as_str(), "node" | "bun")
                || matches!(arg0_base.as_str(), "node" | "bun")
            {
                if let Some(script) = tokens.get(1) {
                    let lower = script.to_ascii_lowercase();
                    if let Some(h) = match_exact(path_basename(&lower)) {
                        return Some(h);
                    }
                    if lower.contains("@anthropic-ai/claude-code") {
                        return Some("claude-code");
                    }
                    if lower.contains("@openai/codex") {
                        return Some("codex");
                    }
                }
            }
            None
        })?;

    Some((harness, extract_safe_model_flag(&tokens)))
}

#[cfg(any(unix, test))]
fn cwd_basename_or_repo(path: &Path) -> Option<String> {
    let mut candidate = path;
    let mut cur = Some(path);
    for _ in 0..=3 {
        if let Some(dir) = cur {
            if dir.join(".git").exists() {
                candidate = dir;
                break;
            }
            cur = dir.parent();
        } else {
            break;
        }
    }
    let name = candidate.file_name()?.to_str()?.trim();
    if name.is_empty() || name == "/" || name == "." || name == ".." {
        return None;
    }
    let cleaned: String = name
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('-').to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(any(unix, test))]
fn fallback_model_from_local_config(harness: &str, home_dir: Option<&Path>) -> Option<String> {
    let home = home_dir?;
    match harness {
        "claude-code" => {
            let text = std::fs::read_to_string(home.join(".claude/settings.json")).ok()?;
            let val: Value = serde_json::from_str(&text).ok()?;
            val.get("model")
                .and_then(Value::as_str)
                .and_then(canonicalize_model)
        }
        "codex" => {
            let text = std::fs::read_to_string(home.join(".codex/config.toml")).ok()?;
            let val: toml::Value = toml::from_str(&text).ok()?;
            val.get("model")
                .and_then(toml::Value::as_str)
                .and_then(canonicalize_model)
        }
        "hanzo-dev" => {
            for rel in [".hanzo/dev.toml", ".hanzo/config.toml"] {
                if let Ok(text) = std::fs::read_to_string(home.join(rel)) {
                    if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                        let m = val
                            .get("model")
                            .and_then(toml::Value::as_str)
                            .or_else(|| {
                                val.get("dev")
                                    .and_then(|d| d.get("model"))
                                    .and_then(toml::Value::as_str)
                            });
                        if let Some(c) = m.and_then(canonicalize_model) {
                            return Some(c);
                        }
                    }
                }
            }
            None
        }
        "antigravity" => {
            for rel in [".gemini/antigravity/settings.json", ".gemini/settings.json"] {
                if let Ok(text) = std::fs::read_to_string(home.join(rel)) {
                    if let Ok(val) = serde_json::from_str::<Value>(&text) {
                        if let Some(c) = val
                            .get("model")
                            .and_then(Value::as_str)
                            .and_then(canonicalize_model)
                        {
                            return Some(c);
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(any(unix, test))]
pub fn parse_local_ps_agents(
    stdout: &str,
    host: &str,
    self_pid: u32,
    home_dir: Option<&Path>,
) -> Vec<LiveScientistView> {
    let mut out = Vec::new();
    let mut seen_pids = HashSet::new();
    let mut model_cache: HashMap<&'static str, Option<String>> = HashMap::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid || !seen_pids.insert(pid) {
            continue;
        }
        let Some(etime_str) = parts.next() else {
            continue;
        };
        let age_s = parse_etime_secs(etime_str).unwrap_or(0);
        let Some(comm) = parts.next() else {
            continue;
        };
        let args = parts.collect::<Vec<_>>().join(" ");
        let Some((harness, flag_model)) = classify_local_process(comm, &args) else {
            continue;
        };
        let model = flag_model.or_else(|| {
            model_cache
                .entry(harness)
                .or_insert_with(|| fallback_model_from_local_config(harness, home_dir))
                .clone()
        });
        out.push(LiveScientistView {
            host: host.to_string(),
            harness: harness.to_string(),
            model,
            cwd: None,
            study: None,
            task: None,
            pid: Some(pid),
            age_s: Some(age_s),
            last_seen: Some(format!("up {}", format_age_secs(age_s))),
            source: "local".to_string(),
        });
        if out.len() >= MAX_LOCAL_AGENTS {
            break;
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn parse_lsof_cwds(stdout: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let mut current_pid: Option<u32> = None;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            current_pid = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix('n') {
            if let Some(pid) = current_pid {
                if let Some(label) = cwd_basename_or_repo(Path::new(rest.trim())) {
                    map.entry(pid).or_insert(label);
                }
            }
        }
    }
    map
}

fn scan_local_agents_sync(host: &str) -> Vec<LiveScientistView> {
    #[cfg(unix)]
    {
        let Ok(out) = std::process::Command::new("ps")
            .args(["-axo", "pid=,etime=,comm=,args="])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let home = dirs::home_dir();
        let mut agents = parse_local_ps_agents(
            &String::from_utf8_lossy(&out.stdout),
            host,
            std::process::id(),
            home.as_deref(),
        );
        #[cfg(target_os = "macos")]
        if !agents.is_empty() {
            let pids = agents
                .iter()
                .filter_map(|a| a.pid.map(|p| p.to_string()))
                .collect::<Vec<_>>()
                .join(",");
            if let Ok(lsof) = std::process::Command::new("lsof")
                .args(["-a", "-d", "cwd", "-Fn", "-p", &pids])
                .output()
            {
                let cwds = parse_lsof_cwds(&String::from_utf8_lossy(&lsof.stdout));
                for a in agents.iter_mut() {
                    if let Some(pid) = a.pid {
                        if let Some(c) = cwds.get(&pid) {
                            a.cwd = Some(c.clone());
                        }
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        for a in agents.iter_mut() {
            if let Some(pid) = a.pid {
                if let Ok(path) = std::fs::read_link(format!("/proc/{pid}/cwd")) {
                    a.cwd = cwd_basename_or_repo(&path);
                }
            }
        }
        agents
    }
    #[cfg(not(unix))]
    {
        let _ = host;
        Vec::new()
    }
}

async fn probe_local_engine_models() -> Vec<String> {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_millis(750))
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let url = format!("http://127.0.0.1:{DEFAULT_ENGINE_PORT}/v1/models");
    let Ok(resp) = client.get(&url).send().await else {
        return Vec::new();
    };
    let Ok(val) = resp.json::<Value>().await else {
        return Vec::new();
    };
    val.get("data")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::trim))
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

// ── Parsers for Cloud payloads ───────────────────────────────────────────────

fn parse_mib_to_gib(raw: &str) -> Option<u64> {
    let lower = raw.trim().to_ascii_lowercase();
    let num: f64 = lower
        .split_whitespace()
        .next()?
        .trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.')
        .parse()
        .ok()?;
    if lower.contains("mib") || lower.contains("mb") {
        Some((num / 1024.0).round() as u64)
    } else if lower.contains("gib") || lower.contains("gb") {
        Some(num.round() as u64)
    } else if num > 2048.0 {
        Some((num / 1024.0).round() as u64)
    } else {
        Some(num.round() as u64)
    }
}

fn is_online_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "online" | "ready" | "idle" | "busy" | "running" | "active"
    )
}

pub fn parse_fleet_workers(
    raw: &Value,
    local_host: &str,
    local_models: &[String],
    include_all: bool,
    now: DateTime<Utc>,
) -> Vec<FleetWorkerView> {
    let rows = ["workers", "devices", "data", "machines"]
        .iter()
        .find_map(|k| raw.get(*k).and_then(Value::as_array))
        .or_else(|| raw.as_array())
        .cloned()
        .unwrap_or_default();

    let mut by_host: BTreeMap<String, FleetWorkerView> = BTreeMap::new();
    let mut extras: Vec<FleetWorkerView> = Vec::new();

    for w in &rows {
        let id = w
            .get("id")
            .or_else(|| w.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let host_raw = w
            .get("hostname")
            .or_else(|| w.get("name"))
            .or_else(|| w.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if host_raw.is_empty() && id.is_empty() {
            continue;
        }
        let host = sanitize_host(if host_raw.is_empty() { &id } else { host_raw });
        let status = w
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("offline")
            .to_ascii_lowercase();
        let busy = w.get("busy").and_then(Value::as_bool).unwrap_or(false);
        let busy_reason = w
            .get("busy_reason")
            .or_else(|| w.get("busyReason"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);

        let gpus = w.get("gpus").and_then(Value::as_array);
        let (gpu, vram_gib) = if let Some(arr) = gpus.filter(|a| !a.is_empty()) {
            let first = &arr[0];
            let name = first
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("GPU")
                .trim();
            let vram = first
                .get("memoryTotal")
                .or_else(|| first.get("memory_total"))
                .and_then(Value::as_str)
                .and_then(parse_mib_to_gib)
                .or_else(|| first.get("memory_gb").and_then(Value::as_u64));
            let label = if arr.len() > 1 {
                format!("{}x {name}", arr.len())
            } else {
                name.to_string()
            };
            (label, vram)
        } else {
            let mem_gib = w
                .get("memory")
                .and_then(Value::as_u64)
                .filter(|&b| b > 0)
                .map(|b| b >> 30);
            ("CPU-only".to_string(), mem_gib)
        };

        let util_pct = w
            .get("gpu_util")
            .or_else(|| w.get("gpuUtil"))
            .or_else(|| w.pointer("/details/gpu_util"))
            .and_then(Value::as_f64);

        let mut loaded_models: Vec<String> = Vec::new();
        let mut seen_m = HashSet::new();
        if let Some(arr) = w.pointer("/engine/models").and_then(Value::as_array) {
            for m in arr {
                if let Some(s) = m.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if seen_m.insert(s.to_string()) {
                        loaded_models.push(s.to_string());
                    }
                }
            }
        }
        if let Some(arr) = w.get("loaded_models").and_then(Value::as_array) {
            for m in arr {
                if let Some(s) = m.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if seen_m.insert(s.to_string()) {
                        loaded_models.push(s.to_string());
                    }
                }
            }
        }
        if let Some(arr) = w.get("models").and_then(Value::as_array) {
            for m in arr {
                let s = m
                    .as_str()
                    .or_else(|| m.get("id").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(s) = s {
                    if seen_m.insert(s.to_string()) {
                        loaded_models.push(s.to_string());
                    }
                }
            }
        }

        let last_hb = w
            .get("lastHeartbeat")
            .or_else(|| w.get("last_heartbeat"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let heartbeat_age = last_hb
            .as_deref()
            .and_then(|ts| format_rfc3339_age(ts, now));

        let view = FleetWorkerView {
            host: host.clone(),
            id: if id.is_empty() { host.clone() } else { id },
            status,
            busy,
            busy_reason,
            gpu,
            vram_gib,
            util_pct,
            loaded_models,
            last_heartbeat: last_hb,
            heartbeat_age,
        };

        // Collapse legacy `<host>-hanzod` / `<host>-queue` offline duplicates unless `--all`.
        let canonical_key = host
            .strip_suffix("-hanzod")
            .or_else(|| host.strip_suffix("-queue"))
            .unwrap_or(&host)
            .to_string();

        if include_all {
            extras.push(view);
        } else {
            let prefer_new = match by_host.get(&canonical_key) {
                None => true,
                Some(prev) => {
                    let new_online = is_online_status(&view.status);
                    let prev_online = is_online_status(&prev.status);
                    if new_online != prev_online {
                        new_online
                    } else if (view.host == canonical_key) != (prev.host == canonical_key) {
                        view.host == canonical_key
                    } else {
                        view.last_heartbeat.as_deref().unwrap_or("")
                            > prev.last_heartbeat.as_deref().unwrap_or("")
                    }
                }
            };
            if prefer_new {
                by_host.insert(canonical_key, view);
            }
        }
    }

    let mut workers: Vec<FleetWorkerView> = if include_all {
        extras
    } else {
        by_host.into_values().collect()
    };

    // Enrich local host with locally probed `:36900` models if missing, or add local entry.
    let local_norm = sanitize_host(local_host);
    if let Some(w) = workers
        .iter_mut()
        .find(|w| sanitize_host(&w.host) == local_norm)
    {
        for m in local_models {
            if !w.loaded_models.iter().any(|x| x == m) {
                w.loaded_models.push(m.clone());
            }
        }
    } else if !local_models.is_empty() {
        workers.push(FleetWorkerView {
            host: local_norm.clone(),
            id: local_norm,
            status: "local".to_string(),
            busy: false,
            busy_reason: None,
            gpu: "local".to_string(),
            vram_gib: None,
            util_pct: None,
            loaded_models: local_models.to_vec(),
            last_heartbeat: None,
            heartbeat_age: Some("local".to_string()),
        });
    }

    workers.sort_by(|a, b| {
        is_online_status(&b.status)
            .cmp(&is_online_status(&a.status))
            .then_with(|| a.host.cmp(&b.host))
    });
    workers
}

pub fn parse_queue_jobs(
    raw: &Value,
    limit: usize,
    now: DateTime<Utc>,
) -> (Vec<QueueJobView>, Vec<QueueJobView>) {
    let mut rows = raw
        .get("activities")
        .or_else(|| raw.get("data"))
        .and_then(Value::as_array)
        .or_else(|| raw.as_array())
        .cloned()
        .unwrap_or_default();

    rows.sort_by(|a, b| {
        let ta = a.get("startTime").and_then(Value::as_str).unwrap_or("");
        let tb = b.get("startTime").and_then(Value::as_str).unwrap_or("");
        tb.cmp(ta)
    });

    let mut active = Vec::new();
    let mut recent = Vec::new();
    for r in rows {
        let id = r
            .pointer("/execution/workflowId")
            .or_else(|| r.get("activityId"))
            .or_else(|| r.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string();
        let st_raw = r
            .get("status")
            .or_else(|| r.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN");
        let status = st_raw
            .strip_prefix("ACTIVITY_TASK_STATE_")
            .unwrap_or(st_raw)
            .to_string();
        let queue = r
            .get("taskQueue")
            .or_else(|| r.get("task_queue"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string();
        let worker = r
            .get("identity")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let harness = r
            .pointer("/input/agent_harness")
            .or_else(|| r.pointer("/input/scientist/harness"))
            .and_then(Value::as_str)
            .filter(|s| !is_sentinel(s))
            .map(String::from);
        let model = r
            .pointer("/input/agent_model")
            .or_else(|| r.pointer("/input/scientist/model"))
            .and_then(Value::as_str)
            .filter(|s| !is_sentinel(s))
            .map(String::from);
        let age = r
            .get("startTime")
            .and_then(Value::as_str)
            .and_then(|ts| format_rfc3339_age(ts, now));

        let view = QueueJobView {
            id,
            status: status.clone(),
            queue,
            worker,
            harness,
            model,
            age,
        };
        if matches!(
            status.as_str(),
            "SCHEDULED" | "STARTED" | "RUNNING" | "QUEUED" | "PENDING"
        ) {
            active.push(view.clone());
        }
        if recent.len() < limit {
            recent.push(view);
        }
    }
    (active, recent)
}

fn parse_schedules(raw: &Value) -> Vec<ScheduleView> {
    let rows = raw
        .get("schedules")
        .or_else(|| raw.get("data"))
        .and_then(Value::as_array)
        .or_else(|| raw.as_array())
        .cloned()
        .unwrap_or_default();

    rows.into_iter()
        .map(|s| {
            let id = s
                .get("scheduleId")
                .or_else(|| s.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string();
            let paused = s
                .pointer("/state/paused")
                .or_else(|| s.get("paused"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let queue = s
                .get("taskQueue")
                .or_else(|| s.pointer("/action/taskQueue"))
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string();
            let spec = s
                .pointer("/spec/cronExpressions/0")
                .or_else(|| s.get("cron"))
                .or_else(|| s.pointer("/spec/intervals/0/every"))
                .and_then(Value::as_str)
                .map(String::from);
            ScheduleView {
                id,
                state: if paused {
                    "paused".to_string()
                } else {
                    "active".to_string()
                },
                queue,
                spec,
            }
        })
        .collect()
}

pub fn parse_cloud_scientists(raw: &Value, now: DateTime<Utc>) -> Vec<LiveScientistView> {
    let rows = ["scientists", "agents", "data"]
        .iter()
        .find_map(|k| raw.get(*k).and_then(Value::as_array))
        .or_else(|| raw.as_array())
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::new();
    for item in rows {
        // Support both flat agent objects and host-grouped `{ host, agents: [...] }` shapes.
        if let Some(nested) = item.get("agents").and_then(Value::as_array) {
            let host = item
                .get("host")
                .or_else(|| item.get("hostname"))
                .and_then(Value::as_str)
                .map(sanitize_host)
                .unwrap_or_else(|| "unknown".to_string());
            let parent_seen = item
                .get("last_seen")
                .or_else(|| item.get("ts"))
                .and_then(Value::as_str);
            for a in nested {
                out.push(scientist_row_from_value(a, Some(&host), parent_seen, now));
            }
        } else {
            out.push(scientist_row_from_value(&item, None, None, now));
        }
    }
    out
}

fn scientist_row_from_value(
    v: &Value,
    default_host: Option<&str>,
    default_ts: Option<&str>,
    now: DateTime<Utc>,
) -> LiveScientistView {
    let host = v
        .get("host")
        .or_else(|| v.get("hostname"))
        .or_else(|| v.get("agent_host"))
        .and_then(Value::as_str)
        .map(sanitize_host)
        .or_else(|| default_host.map(String::from))
        .unwrap_or_else(|| "unknown".to_string());
    let harness = v
        .get("harness")
        .or_else(|| v.get("agent_harness"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string();
    let model = v
        .get("model")
        .or_else(|| v.get("agent_model"))
        .and_then(Value::as_str)
        .filter(|s| !is_sentinel(s))
        .map(String::from);
    let cwd = v
        .get("cwd")
        .or_else(|| v.get("repo"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let study = v
        .get("study")
        .or_else(|| v.get("study_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let task = v
        .get("task_summary")
        .or_else(|| v.get("task"))
        .or_else(|| v.get("active_job_id"))
        .or_else(|| v.get("benchmark"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let pid = v
        .get("pid")
        .and_then(Value::as_u64)
        .map(|p| p as u32)
        .or_else(|| {
            v.get("agent_id")
                .and_then(Value::as_str)
                .and_then(|s| s.rsplit_once(':').or_else(|| s.rsplit_once('-')))
                .and_then(|(_, tail)| tail.parse::<u32>().ok())
        });
    let age_s = v.get("age_s").and_then(Value::as_u64);
    let raw_ts = v
        .get("last_seen")
        .or_else(|| v.get("lastSeen"))
        .or_else(|| v.get("ts"))
        .and_then(Value::as_str)
        .or(default_ts);
    let last_seen = raw_ts
        .and_then(|ts| format_rfc3339_age(ts, now))
        .or_else(|| age_s.map(|s| format!("up {}", format_age_secs(s))));
    LiveScientistView {
        host,
        harness,
        model,
        cwd,
        study,
        task,
        pid,
        age_s,
        last_seen,
        source: "cloud".to_string(),
    }
}

pub fn merge_scientists(
    cloud: Vec<LiveScientistView>,
    local: Vec<LiveScientistView>,
) -> Vec<LiveScientistView> {
    let mut out = cloud;
    let mut seen_pid: HashSet<(String, u32)> = HashSet::new();
    let mut seen_sig: HashSet<(String, String, String)> = HashSet::new();
    for a in &out {
        if let Some(pid) = a.pid {
            seen_pid.insert((a.host.clone(), pid));
        }
        seen_sig.insert((
            a.host.clone(),
            a.harness.clone(),
            a.cwd.clone().unwrap_or_default(),
        ));
    }
    for a in local {
        if let Some(pid) = a.pid {
            if seen_pid.contains(&(a.host.clone(), pid)) {
                continue;
            }
        }
        let sig = (
            a.host.clone(),
            a.harness.clone(),
            a.cwd.clone().unwrap_or_default(),
        );
        if !out.is_empty() && seen_sig.contains(&sig) && a.pid.is_none() {
            continue;
        }
        if let Some(pid) = a.pid {
            seen_pid.insert((a.host.clone(), pid));
        }
        seen_sig.insert(sig);
        out.push(a);
    }
    out.sort_by(|a, b| {
        a.host
            .cmp(&b.host)
            .then_with(|| a.harness.cmp(&b.harness))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out
}

pub fn compute_attribution_health(correlate_val: &Value) -> AttributionHealth {
    let root = correlate_val.get("upstream").unwrap_or(correlate_val);
    let raw_groups = root
        .get("groups")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut groups = Vec::new();
    let mut total_runs = 0u64;
    let mut attributed_runs = 0u64;
    let mut unattributed_runs = 0u64;

    for g in raw_groups {
        let harness = g
            .get("agent_harness")
            .and_then(Value::as_str)
            .unwrap_or("unattributed")
            .to_string();
        let model = g
            .get("agent_model")
            .and_then(Value::as_str)
            .unwrap_or("unattributed")
            .to_string();
        let complete = g.get("complete_count").and_then(Value::as_u64).unwrap_or(0);
        let runs = g
            .get("run_count")
            .or_else(|| g.get("count"))
            .and_then(Value::as_u64)
            .unwrap_or(complete);
        let attributed = !is_sentinel(&harness) || !is_sentinel(&model);
        total_runs = total_runs.saturating_add(runs);
        if attributed {
            attributed_runs = attributed_runs.saturating_add(runs);
        } else {
            unattributed_runs = unattributed_runs.saturating_add(runs);
        }
        groups.push(AttributionGroupSummary {
            harness,
            model,
            runs,
            complete,
            attributed,
        });
    }

    groups.sort_by(|a, b| b.runs.cmp(&a.runs).then_with(|| a.harness.cmp(&b.harness)));
    let health_pct = if total_runs == 0 {
        100.0
    } else {
        (attributed_runs as f64) * 100.0 / (total_runs as f64)
    };
    AttributionHealth {
        total_runs,
        attributed_runs,
        unattributed_runs,
        health_pct,
        groups,
    }
}

fn parse_newest_runs(raw: &Value, limit: usize) -> Vec<RecentRunView> {
    let rows = raw
        .get("data")
        .or_else(|| raw.get("runs"))
        .or_else(|| raw.pointer("/upstream/data"))
        .and_then(Value::as_array)
        .or_else(|| raw.as_array())
        .cloned()
        .unwrap_or_default();

    rows.into_iter()
        .take(limit)
        .map(|r| {
            let id = r
                .get("id")
                .or_else(|| r.get("run_id"))
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string();
            let benchmark = r
                .get("benchmark")
                .or_else(|| r.get("benchmark_id"))
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string();
            let harness = r
                .get("agent_harness")
                .and_then(Value::as_str)
                .filter(|s| !is_sentinel(s))
                .unwrap_or("unattributed")
                .to_string();
            let model = r
                .get("agent_model")
                .and_then(Value::as_str)
                .filter(|s| !is_sentinel(s))
                .unwrap_or("unattributed")
                .to_string();
            let completion = r
                .get("completion")
                .or_else(|| r.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string();
            RecentRunView {
                id,
                benchmark,
                harness,
                model,
                completion,
            }
        })
        .collect()
}

fn is_not_found(err: &anyhow::Error) -> bool {
    crate::commands::product::http_status_error(err)
        .is_some_and(|e| matches!(e.status, 404 | 405 | 501))
        || is_science_unavailable_error(err)
}

async fn fetch_fleet_raw(seam: &Seam) -> Result<Value> {
    match seam
        .send_json(
            Method::GET,
            "/v1/fleet/workers",
            &[],
            None,
            "list fleet workers",
        )
        .await
    {
        Ok(v) => Ok(v),
        Err(e) if is_not_found(&e) => {
            send_with_fallback(
                seam,
                Method::GET,
                "/v1/compute/fleet/workers",
                &[],
                None,
                "/v1/devices",
                &[],
                None,
                "list fleet workers",
            )
            .await
        }
        Err(e) => Err(e),
    }
}

pub async fn run(cfg: &mut Config, args: WhoArgs, default_json: bool) -> Result<()> {
    let as_json = args.json || default_json;
    let limit = args.limit.max(1);
    let now = Utc::now();
    let local_host = detect_local_hostname();

    let local_host_scan = local_host.clone();
    let local_agents_fut =
        tokio::task::spawn_blocking(move || scan_local_agents_sync(&local_host_scan));
    let local_models_fut = probe_local_engine_models();

    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND)
        .await
        .ok()
        .filter(|s| !s.token.trim().is_empty());

    let mut degraded: Vec<String> = Vec::new();
    let (
        cloud_connected,
        fleet_raw,
        jobs_raw,
        schedules_raw,
        live_raw,
        correlate_raw,
        runs_raw,
        local_agents,
        local_models,
    ) = if let Some(ref s) = seam {
        let jobs_q = vec![format!("pageSize={}", (limit * 4).clamp(20, 100))];
        let runs_q = vec![("limit".to_string(), limit.to_string())];
        let (f, j, sc, lv, co, ru, la, lm) = tokio::join!(
            fetch_fleet_raw(s),
            s.send_json(
                Method::GET,
                "/v1/workflow/namespaces/runs/activities",
                &jobs_q,
                None,
                "list gpu queue jobs",
            ),
            s.send_json(
                Method::GET,
                "/v1/workflow/namespaces/runs/schedules",
                &[],
                None,
                "list gpu schedules",
            ),
            s.send_json(
                Method::GET,
                "/v1/research/scientists/live",
                &[],
                None,
                "list live scientists",
            ),
            send_with_fallback(
                s,
                Method::GET,
                "/v1/science/correlate",
                &[],
                None,
                "/v1/research/correlate",
                &[],
                None,
                "correlate scientist attribution",
            ),
            send_with_fallback(
                s,
                Method::GET,
                "/v1/science/runs",
                &runs_q,
                None,
                "/v1/research/runs",
                &runs_q,
                None,
                "list newest science runs",
            ),
            local_agents_fut,
            local_models_fut,
        );
        let fleet_val = match f {
            Ok(v) => Some(v),
            Err(e) => {
                degraded.push(format!("fleet: {e:#}"));
                None
            }
        };
        let jobs_val = match j {
            Ok(v) => Some(v),
            Err(e) => {
                degraded.push(format!("queue: {e:#}"));
                None
            }
        };
        let sched_val = match sc {
            Ok(v) => Some(v),
            Err(e) if is_not_found(&e) => None,
            Err(e) => {
                degraded.push(format!("schedules: {e:#}"));
                None
            }
        };
        let live_val = match lv {
            Ok(v) => Some(v),
            Err(e) if is_not_found(&e) => None,
            Err(e) => {
                degraded.push(format!("scientists/live: {e:#}"));
                None
            }
        };
        let corr_val = match co {
            Ok(v) => Some(v),
            Err(e) => {
                degraded.push(format!("correlate: {e:#}"));
                None
            }
        };
        let runs_val = match ru {
            Ok(v) => Some(v),
            Err(e) => {
                degraded.push(format!("runs: {e:#}"));
                None
            }
        };
        let connected = fleet_val.is_some()
            || jobs_val.is_some()
            || live_val.is_some()
            || corr_val.is_some()
            || runs_val.is_some();
        (
            connected,
            fleet_val,
            jobs_val,
            sched_val,
            live_val,
            corr_val,
            runs_val,
            la.unwrap_or_default(),
            lm,
        )
    } else {
        degraded.push("cloud: not signed in (showing local host only)".to_string());
        let (la, lm) = tokio::join!(local_agents_fut, local_models_fut);
        (
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            la.unwrap_or_default(),
            lm,
        )
    };

    let fleet = parse_fleet_workers(
        fleet_raw.as_ref().unwrap_or(&Value::Null),
        &local_host,
        &local_models,
        args.all,
        now,
    );
    let online_workers = fleet.iter().filter(|w| is_online_status(&w.status)).count();
    let (active_jobs, recent_jobs) =
        parse_queue_jobs(jobs_raw.as_ref().unwrap_or(&Value::Null), limit, now);
    let schedules = parse_schedules(schedules_raw.as_ref().unwrap_or(&Value::Null));

    let (scientists_source, cloud_scientists) = match live_raw.as_ref() {
        Some(v) => ("live+local".to_string(), parse_cloud_scientists(v, now)),
        None => ("local_fallback".to_string(), Vec::new()),
    };
    let scientists = merge_scientists(cloud_scientists, local_agents);
    let attribution = compute_attribution_health(correlate_raw.as_ref().unwrap_or(&Value::Null));
    let newest_runs = parse_newest_runs(runs_raw.as_ref().unwrap_or(&Value::Null), limit.min(10));

    let report = ScienceWhoReport {
        generated_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        local_host,
        cloud_connected,
        fleet,
        online_workers,
        active_jobs,
        recent_jobs,
        schedules,
        scientists_source,
        scientists,
        attribution,
        newest_runs,
        degraded,
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_report(&report));
    }
    Ok(())
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

pub fn render_report(r: &ScienceWhoReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}  ({} online / {} workers · {} active jobs · {} scientists · host={})\n",
        "Hanzo Science — Live Fleet & Scientists".bold(),
        r.online_workers,
        r.fleet.len(),
        r.active_jobs.len(),
        r.scientists.len(),
        r.local_host,
    ));

    // 1. Fleet GPU Workers
    out.push_str(&format!("\n{}\n", "Fleet GPU Workers".bold().underline()));
    if r.fleet.is_empty() {
        out.push_str("  (no fleet workers reported)\n");
    } else {
        out.push_str(&format!(
            "  {:<12} {:<10} {:<24} {:>6}  {:<28} {}\n",
            "HOST", "STATUS", "GPU / VRAM", "UTIL", "LOADED MODELS", "HEARTBEAT"
        ));
        for w in &r.fleet {
            let status_txt = if w.busy {
                "busy".yellow().to_string()
            } else if is_online_status(&w.status) {
                w.status.green().to_string()
            } else if w.status == "local" {
                "local".cyan().to_string()
            } else {
                w.status.dimmed().to_string()
            };
            let gpu_vram = match w.vram_gib {
                Some(gb) => format!("{} ({gb}G)", clip(&w.gpu, 16)),
                None => clip(&w.gpu, 24),
            };
            let util = w
                .util_pct
                .map(|u| format!("{u:.0}%"))
                .unwrap_or_else(|| "—".to_string());
            let models = if w.loaded_models.is_empty() {
                "—".to_string()
            } else {
                clip(&w.loaded_models.join(", "), 28)
            };
            let hb = w.heartbeat_age.as_deref().unwrap_or("—");
            // Pad uncolored status width cleanly.
            let raw_status = if w.busy { "busy" } else { w.status.as_str() };
            let pad = 10usize.saturating_sub(raw_status.len());
            out.push_str(&format!(
                "  {:<12} {status_txt}{} {:<24} {:>6}  {:<28} {hb}\n",
                clip(&w.host, 12),
                " ".repeat(pad),
                gpu_vram,
                util,
                models,
            ));
        }
    }

    // 2. Active Scientist Agents
    out.push_str(&format!(
        "\n{} ({})\n",
        "Active Scientist Agents".bold().underline(),
        r.scientists_source
    ));
    if r.scientists.is_empty() {
        out.push_str("  (no active scientist agents detected)\n");
    } else {
        out.push_str(&format!(
            "  {:<10} {:<13} {:<20} {:<16} {:<16} {}\n",
            "HOST", "HARNESS", "MODEL", "CWD / STUDY", "TASK", "LAST SEEN"
        ));
        for a in &r.scientists {
            let model = a.model.as_deref().unwrap_or("—");
            let scope = match (&a.cwd, &a.study) {
                (Some(c), Some(s)) => format!("{c}/{s}"),
                (Some(c), None) => c.clone(),
                (None, Some(s)) => s.clone(),
                (None, None) => "—".to_string(),
            };
            let task = a
                .task
                .as_deref()
                .map(String::from)
                .or_else(|| a.pid.map(|p| format!("pid:{p}")))
                .unwrap_or_else(|| "—".to_string());
            let seen = a.last_seen.as_deref().unwrap_or("—");
            out.push_str(&format!(
                "  {:<10} {:<13} {:<20} {:<16} {:<16} {seen}\n",
                clip(&a.host, 10),
                clip(&a.harness, 13),
                clip(model, 20),
                clip(&scope, 16),
                clip(&task, 16),
            ));
        }
    }

    // 3. GPU Queue & Schedules
    out.push_str(&format!("\n{}\n", "GPU Queue & Schedules".bold().underline()));
    if r.active_jobs.is_empty() {
        out.push_str(&format!(
            "  Active jobs: 0  (recent: {}, schedules: {})\n",
            r.recent_jobs.len(),
            r.schedules.len()
        ));
    } else {
        out.push_str(&format!(
            "  {:<24} {:<11} {:<22} {:<20} {}\n",
            "JOB ID", "STATUS", "QUEUE", "SCIENTIST", "AGE"
        ));
        for j in &r.active_jobs {
            let sci = match (&j.harness, &j.model) {
                (Some(h), Some(m)) => format!("{h}/{m}"),
                (Some(h), None) => h.clone(),
                (None, Some(m)) => m.clone(),
                (None, None) => "unattributed".to_string(),
            };
            out.push_str(&format!(
                "  {:<24} {:<11} {:<22} {:<20} {}\n",
                clip(&j.id, 24),
                clip(&j.status, 11),
                clip(&j.queue, 22),
                clip(&sci, 20),
                j.age.as_deref().unwrap_or("—"),
            ));
        }
    }
    if !r.schedules.is_empty() {
        for s in r.schedules.iter().take(5) {
            out.push_str(&format!(
                "  schedule {:<22} [{:<6}] {:<20} {}\n",
                clip(&s.id, 22),
                s.state,
                clip(&s.queue, 20),
                s.spec.as_deref().unwrap_or("—"),
            ));
        }
    }

    // 4. Attribution Health & Newest Runs
    out.push_str(&format!(
        "\n{}\n",
        "Attribution Health & Newest Runs".bold().underline()
    ));
    let health_badge = if r.attribution.total_runs == 0 {
        "no runs yet".dimmed().to_string()
    } else {
        let pct_str = format!("{:.1}%", r.attribution.health_pct);
        let colored_pct = if r.attribution.health_pct >= 80.0 {
            pct_str.green().to_string()
        } else if r.attribution.health_pct >= 40.0 {
            pct_str.yellow().to_string()
        } else {
            pct_str.red().to_string()
        };
        format!(
            "{colored_pct} attributed ({}/{} runs)",
            r.attribution.attributed_runs, r.attribution.total_runs
        )
    };
    out.push_str(&format!("  Health: {health_badge}\n"));
    for g in r.attribution.groups.iter().take(5) {
        out.push_str(&format!(
            "    {:<14} {:<22} {:>4} runs ({} complete)\n",
            clip(&g.harness, 14),
            clip(&g.model, 22),
            g.runs,
            g.complete,
        ));
    }
    if !r.newest_runs.is_empty() {
        out.push_str(&format!(
            "  {:<28} {:<18} {:<24} {}\n",
            "RUN ID", "BENCHMARK", "HARNESS / MODEL", "STATUS"
        ));
        for run in r.newest_runs.iter().take(5) {
            let who = format!("{}/{}", run.harness, run.model);
            out.push_str(&format!(
                "  {:<28} {:<18} {:<24} {}\n",
                clip(&run.id, 28),
                clip(&run.benchmark, 18),
                clip(&who, 24),
                run.completion,
            ));
        }
    }

    if !r.degraded.is_empty() {
        out.push_str(&format!("\n  {} {}\n", "note:".dimmed(), r.degraded.join(" | ").dimmed()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn computes_attribution_health_from_correlate_envelope() {
        let val = json!({
            "source": "/v1/research/correlate",
            "upstream": {
                "groups": [
                    { "agent_harness": "unattributed", "agent_model": "unattributed", "run_count": 20, "complete_count": 20 },
                    { "agent_harness": "claude-code", "agent_model": "claude-opus-4-6", "run_count": 15, "complete_count": 15 },
                    { "agent_harness": "codex", "agent_model": "gpt-6.2-astra", "run_count": 5, "complete_count": 5 }
                ]
            }
        });
        let health = compute_attribution_health(&val);
        assert_eq!(health.total_runs, 40);
        assert_eq!(health.attributed_runs, 20);
        assert_eq!(health.unattributed_runs, 20);
        assert!((health.health_pct - 50.0).abs() < 0.01);
        assert_eq!(health.groups.len(), 3);
    }

    #[test]
    fn parses_fleet_workers_collapses_legacy_and_enriches_local_models() {
        let now = DateTime::parse_from_rfc3339("2026-12-27T23:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let raw = json!({
            "workers": [
                {
                    "id": "dgx",
                    "hostname": "dgx",
                    "status": "online",
                    "busy": false,
                    "gpu_util": 12.0,
                    "gpus": [{ "name": "NVIDIA GB10", "memoryTotal": "124607 MiB" }],
                    "engine": { "models": ["zen7-35b-a3b-nvfp4"] },
                    "lastHeartbeat": "2026-12-27T23:29:45Z"
                },
                {
                    "id": "dgx-hanzod",
                    "hostname": "dgx-hanzod",
                    "status": "offline",
                    "gpus": [],
                    "lastHeartbeat": "2026-11-25T09:18:25Z"
                },
                {
                    "id": "ra",
                    "hostname": "ra",
                    "status": "offline",
                    "gpus": [{ "name": "Apple M1 Max", "memoryTotal": "65536 MiB" }],
                    "lastHeartbeat": "2026-12-27T20:00:00Z"
                }
            ]
        });
        let workers = parse_fleet_workers(
            &raw,
            "ra",
            &["mlx-community/Qwen3-4B-Instruct-2507-4bit".to_string()],
            false,
            now,
        );
        assert_eq!(workers.len(), 2, "legacy dgx-hanzod collapsed: {workers:?}");
        assert_eq!(workers[0].host, "dgx");
        assert_eq!(workers[0].vram_gib, Some(122));
        assert_eq!(workers[0].util_pct, Some(12.0));
        assert_eq!(workers[0].loaded_models, vec!["zen7-35b-a3b-nvfp4"]);
        assert_eq!(workers[0].heartbeat_age.as_deref(), Some("15s ago"));
        assert_eq!(workers[1].host, "ra");
        assert_eq!(
            workers[1].loaded_models,
            vec!["mlx-community/Qwen3-4B-Instruct-2507-4bit"]
        );
    }

    #[test]
    fn merges_cloud_and_local_scientists_without_duplicates_or_secret_leaks() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".codex")).unwrap();
        std::fs::write(
            tmp.path().join(".codex/config.toml"),
            "model = \"gpt-6.2-astra\"\n",
        )
        .unwrap();

        let ps = "\
89622 44:06 codex codex --dangerously-bypass-hook-trust DO_NOT_LEAK_PROMPT
89925 43:52 agy agy --model gemini-2.5-pro
";
        let local = parse_local_ps_agents(ps, "ra", 1, Some(tmp.path()));
        assert_eq!(local.len(), 2);
        assert!(!serde_json::to_string(&local)
            .unwrap()
            .contains("DO_NOT_LEAK_PROMPT"));

        let now = DateTime::parse_from_rfc3339("2026-12-27T23:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cloud_raw = json!({
            "scientists": [{
                "host": "ra",
                "agent_id": "codex:89622",
                "harness": "codex",
                "model": "gpt-6.2-astra",
                "cwd": "cli",
                "task_summary": "pid:89622 age:44m",
                "status": "active",
                "last_seen": "2026-12-27T23:29:50Z"
            }]
        });
        let cloud = parse_cloud_scientists(&cloud_raw, now);
        assert_eq!(cloud[0].pid, Some(89622));
        assert_eq!(cloud[0].task.as_deref(), Some("pid:89622 age:44m"));
        let merged = merge_scientists(cloud, local);
        // pid 89622 on ra deduplicated via agent_id; pid 89925 on ra kept!
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].harness, "antigravity");
        assert_eq!(merged[1].harness, "codex");
        assert_eq!(merged[1].source, "cloud");
    }
}
