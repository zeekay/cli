//! Execution target algebra, fail-closed resource parsers, placement resolver,
//! and unified local/cloud run receipts.

use anyhow::{anyhow, bail, Result};
use clap::{Args, Parser};
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use std::path::Path;
use std::time::Duration;

use crate::commands::product::Seam;
use crate::commands::watch::DEFAULT_FLOW_NAMESPACE;
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;
use crate::runtime::project::{discover_cwd_project, LoadedProject, ReproducibilityPin};

const MACHINES_PATH: &str = "/v1/devices";
const ONLINE_STATES: &[&str] = &["online", "ready", "idle", "busy", "running", "active"];

// ── Execution Target Algebra ─────────────────────────────────────────────────

/// Where a workload runs, parsed from `--on <TARGET>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ExecTarget {
    #[default]
    Auto,
    Local,
    Cloud,
    Node(String),
}

impl fmt::Display for ExecTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Local => f.write_str("local"),
            Self::Cloud => f.write_str("cloud"),
            Self::Node(name) => f.write_str(name),
        }
    }
}

/// Sanitize a human machine name, returning `None` for raw internal identifiers
/// (`dev_*`, `queue:*`, `gpu-jobs`, `hanzod.run`).
pub(crate) fn sanitize_human_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean = trimmed.strip_suffix("-hanzod").unwrap_or(trimmed);
    let lower = clean.to_ascii_lowercase();
    if clean.is_empty()
        || lower.starts_with("dev_")
        || lower.starts_with("queue:")
        || lower.contains("hanzod.run")
        || lower == "gpu-jobs"
    {
        return None;
    }
    Some(clean.to_string())
}

/// Parse `--on <TARGET>`: `auto`, `local`, `cloud`, or `<machine-name>`.
pub fn parse_exec_target(raw: &str) -> Result<ExecTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--on target must not be empty (expected auto, local, cloud, or <machine-name>)");
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "auto" => return Ok(ExecTarget::Auto),
        "local" => return Ok(ExecTarget::Local),
        "cloud" => return Ok(ExecTarget::Cloud),
        _ => {}
    }
    if lower.starts_with("dev_") {
        bail!("use the human machine name (e.g. dgx, evo) instead of an internal device ID");
    }
    if lower.starts_with("queue:") || lower.contains("hanzod.run") || lower == "gpu-jobs" {
        bail!("use a machine name, local, cloud, or auto instead of an internal queue name");
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid machine target {trimmed:?}; expected auto, local, cloud, or a machine name");
    }
    let clean = trimmed.strip_suffix("-hanzod").unwrap_or(trimmed);
    if clean.is_empty() {
        bail!("invalid machine target {trimmed:?}");
    }
    Ok(ExecTarget::Node(clean.to_string()))
}

fn parse_exec_target_arg(raw: &str) -> std::result::Result<ExecTarget, String> {
    parse_exec_target(raw).map_err(|e| e.to_string())
}

// ── Typed Resource Parsers (Pure, Fail-Closed) ───────────────────────────────

/// Parse VRAM requirement into whole GiB (`"64GB"`, `"64GiB"`, `"64G"`, `"65536MB"`, `"64"`).
/// Rejects `0`, negatives, decimals with invalid syntax, overflow, and unknown units.
pub fn parse_vram_gib(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("VRAM size must not be empty");
    }
    if trimmed.starts_with('-') || trimmed.starts_with('+') {
        bail!("VRAM size must be positive (got {raw:?})");
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if split == 0 {
        bail!("invalid VRAM size {raw:?}; expected e.g. 64GB, 64GiB, 65536MB, or 64");
    }
    let num: u64 = trimmed[..split]
        .parse()
        .map_err(|_| anyhow!("invalid VRAM size {raw:?}"))?;
    if num == 0 {
        bail!("VRAM size must be greater than 0 (got {raw:?})");
    }
    let unit = trimmed[split..].trim().to_ascii_lowercase();
    match unit.as_str() {
        "" | "g" | "gb" | "gib" => Ok(num),
        "m" | "mb" | "mib" => Ok(num.div_ceil(1024)),
        "t" | "tb" | "tib" => num
            .checked_mul(1024)
            .ok_or_else(|| anyhow!("VRAM size overflow: {raw:?}")),
        _ => bail!(
            "unknown VRAM unit {:?} in {raw:?}; expected GB, GiB, G, MB, MiB, M, TB, TiB, or GiB integer",
            trimmed[split..].trim()
        ),
    }
}

fn parse_vram_arg(raw: &str) -> std::result::Result<String, String> {
    parse_vram_gib(raw)
        .map(|_| raw.trim().to_string())
        .map_err(|e| e.to_string())
}

/// Parse USD budget cap (`"10"`, `"10.50"`, `"10 USD"`, `"10USD"`, `"$10"`).
/// Rejects NaN, infinity, `<= 0`, negatives, and unknown currencies.
pub fn parse_budget_usd(raw: &str) -> Result<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("budget must not be empty");
    }
    let rest = trimmed.strip_prefix('$').map(str::trim).unwrap_or(trimmed);
    let upper = rest.to_ascii_uppercase();
    let num_str = if upper.ends_with("USD") {
        rest[..rest.len() - 3].trim()
    } else {
        rest
    };
    if num_str.is_empty() || num_str.starts_with('$') || num_str.starts_with('-') {
        bail!(
            "invalid USD budget {raw:?}; expected positive amount like 10, 10.50, 10 USD, or $10"
        );
    }
    let val: f64 = num_str.parse().map_err(|_| {
        anyhow!(
            "invalid USD budget {raw:?}; expected positive amount like 10, 10.50, 10 USD, or $10"
        )
    })?;
    if !val.is_finite() || val <= 0.0 {
        bail!("budget must be a finite positive USD amount (got {raw:?})");
    }
    Ok(val)
}

fn parse_budget_arg(raw: &str) -> std::result::Result<String, String> {
    parse_budget_usd(raw)
        .map(|_| raw.trim().to_string())
        .map_err(|e| e.to_string())
}

/// Parse execution timeout (`"2h"`, `"30m"`, `"90s"`, `"1h30m"`, `"3600"`).
/// Rejects `0`, negatives, overflow, and malformed units.
pub fn parse_timeout(raw: &str) -> Result<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("timeout must not be empty");
    }
    if trimmed.starts_with('-') || trimmed.starts_with('+') {
        bail!("timeout must be positive (got {raw:?})");
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = trimmed
            .parse()
            .map_err(|_| anyhow!("invalid timeout {raw:?}"))?;
        if secs == 0 {
            bail!("timeout must be greater than 0 (got {raw:?})");
        }
        return Ok(Duration::from_secs(secs));
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut total_secs: u64 = 0;
    let mut saw_part = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            bail!("invalid timeout {raw:?}; expected e.g. 2h, 30m, 90s, 1h30m, or 3600");
        }
        let qty: u64 = trimmed[num_start..i]
            .parse()
            .map_err(|_| anyhow!("timeout overflow in {raw:?}"))?;
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == unit_start {
            bail!("missing unit in compound timeout {raw:?}; expected d, h, m, or s");
        }
        let mult: u64 = match trimmed[unit_start..i].to_ascii_lowercase().as_str() {
            "d" => 86_400,
            "h" => 3_600,
            "m" => 60,
            "s" => 1,
            other => bail!("unknown timeout unit {other:?} in {raw:?}; expected d, h, m, or s"),
        };
        let add = qty
            .checked_mul(mult)
            .ok_or_else(|| anyhow!("timeout overflow in {raw:?}"))?;
        total_secs = total_secs
            .checked_add(add)
            .ok_or_else(|| anyhow!("timeout overflow in {raw:?}"))?;
        saw_part = true;
    }

    if !saw_part || total_secs == 0 {
        bail!("timeout must be greater than 0 (got {raw:?})");
    }
    Ok(Duration::from_secs(total_secs))
}

fn parse_timeout_arg(raw: &str) -> std::result::Result<String, String> {
    parse_timeout(raw)
        .map(|_| raw.trim().to_string())
        .map_err(|e| e.to_string())
}

// ── Reusable Execution Flags ─────────────────────────────────────────────────

/// Reusable execution, resource, and placement flags flattened across all
/// execution commands (`model`, `science`, `memory`, `run`).
#[derive(Args, Debug, Clone, Default)]
pub struct ExecFlags {
    /// Execution target (`auto`, `local`, `cloud`, or `<machine-name>`)
    #[arg(
        long = "on",
        value_name = "TARGET",
        value_parser = parse_exec_target_arg
    )]
    pub on: Option<ExecTarget>,

    /// Model ID, alias, or checkpoint override
    #[arg(long = "model", value_name = "MODEL")]
    pub model: Option<String>,

    /// Project scope or identifier
    #[arg(long = "project", value_name = "PROJECT")]
    pub project: Option<String>,

    /// Required GPU count
    #[arg(
        long = "gpu",
        value_name = "COUNT",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub gpu: Option<u32>,

    /// Minimum VRAM requirement (e.g. `64GB`, `64GiB`, `65536MB`, `64`)
    #[arg(long = "vram", value_name = "SIZE", value_parser = parse_vram_arg)]
    pub vram: Option<String>,

    /// Budget cap in USD (e.g. `10`, `10.50`, `10 USD`, `$10`)
    #[arg(long = "budget", value_name = "USD", value_parser = parse_budget_arg)]
    pub budget: Option<String>,

    /// Execution timeout (e.g. `2h`, `30m`, `90s`, `1h30m`, `3600`)
    #[arg(long = "timeout", value_name = "DURATION", value_parser = parse_timeout_arg)]
    pub timeout: Option<String>,

    /// Submit and return immediately without watching live events
    #[arg(long = "detach", conflicts_with = "watch")]
    pub detach: bool,

    /// Stream live `/v1/flow/events` notifications until terminal completion
    #[arg(long = "watch", conflicts_with = "detach")]
    pub watch: bool,

    /// Emit structured JSON output
    #[arg(long = "json")]
    pub json: bool,

    /// Validate flags, resolve placement, and print the plan without executing
    #[arg(long = "dry-run")]
    pub dry_run: bool,
}

impl ExecFlags {
    pub fn vram_gib(&self) -> Result<Option<u64>> {
        self.vram.as_deref().map(parse_vram_gib).transpose()
    }

    pub fn budget_usd(&self) -> Result<Option<f64>> {
        self.budget.as_deref().map(parse_budget_usd).transpose()
    }

    pub fn budget_micro_usd(&self) -> Result<Option<u64>> {
        Ok(self
            .budget_usd()?
            .map(|usd| (usd * 1_000_000.0).round().max(1.0) as u64))
    }

    pub fn timeout_duration(&self) -> Result<Option<Duration>> {
        self.timeout.as_deref().map(parse_timeout).transpose()
    }

    pub fn timeout_secs(&self) -> Result<Option<u64>> {
        Ok(self.timeout_duration()?.map(|d| d.as_secs()))
    }

    pub fn effective_on(&self) -> ExecTarget {
        self.on.clone().unwrap_or(ExecTarget::Auto)
    }

    pub fn has_placement_override(&self) -> bool {
        self.on.is_some()
            || self.gpu.is_some()
            || self.vram.is_some()
            || self.budget.is_some()
            || self.timeout.is_some()
            || self.detach
            || self.watch
            || self.dry_run
    }

    pub fn to_request(
        &self,
        operation: impl Into<String>,
        model: Option<String>,
        prefer_local_when_auto: bool,
    ) -> Result<PlacementRequest> {
        let project = discover_cwd_project()?;
        self.to_request_with_project(
            operation,
            model,
            prefer_local_when_auto,
            project.as_ref(),
            None,
        )
    }

    pub fn to_request_with_project(
        &self,
        operation: impl Into<String>,
        model: Option<String>,
        prefer_local_when_auto: bool,
        project: Option<&LoadedProject>,
        dataset_path: Option<&Path>,
    ) -> Result<PlacementRequest> {
        if self.detach && self.watch {
            bail!("--detach and --watch cannot be used together");
        }
        if self.gpu == Some(0) {
            bail!("--gpu must be >= 1");
        }
        let eff_model = model
            .or_else(|| self.model.clone())
            .or_else(|| project.and_then(|p| p.config.model.name.clone()))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let eff_project = self
            .project
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                project.and_then(|p| {
                    p.config
                        .project
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
            });
        let target = match &self.on {
            Some(explicit) => explicit.clone(),
            None => match project {
                Some(p) => p.config.compute_target()?.unwrap_or(ExecTarget::Auto),
                None => ExecTarget::Auto,
            },
        };
        let prefer = if self.on.is_none() {
            project
                .map(|p| p.config.compute.prefer.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let vram_gib = match self.vram_gib()? {
            Some(v) => Some(v),
            None => match project {
                Some(p) => p.config.compute_vram_gib()?,
                None => None,
            },
        };
        let budget_usd = match self.budget_usd()? {
            Some(b) => Some(b),
            None => project.and_then(|p| p.config.budget.max_usd),
        };
        let reproducibility =
            project.and_then(|p| p.reproducibility_pin(eff_model.as_deref(), dataset_path));

        Ok(PlacementRequest {
            operation: operation.into(),
            model: eff_model,
            project: eff_project,
            target,
            prefer,
            gpu: self.gpu,
            vram_gib,
            budget_usd,
            timeout_secs: self.timeout_secs()?,
            detach: self.detach,
            watch: self.watch,
            dry_run: self.dry_run,
            prefer_local_when_auto,
            reproducibility,
        })
    }
}

const EXEC_VALUED_FLAGS: &[&str] = &[
    "--on",
    "--model",
    "--project",
    "--gpu",
    "--vram",
    "--budget",
    "--timeout",
];
const EXEC_BOOL_FLAGS: &[&str] = &["--detach", "--watch", "--dry-run"];

/// Returns true when forwarded args contain any explicit execution/placement flag.
pub fn has_exec_flags(args: &[String]) -> bool {
    args.iter().any(|a| {
        EXEC_BOOL_FLAGS.contains(&a.as_str())
            || EXEC_VALUED_FLAGS
                .iter()
                .any(|f| a == f || a.starts_with(&format!("{f}=")))
    })
}

#[derive(Parser, Debug)]
struct ExecFlagsWrapper {
    #[command(flatten)]
    exec: ExecFlags,
}

/// Partition forwarded args into parsed `ExecFlags` (using the single `ExecFlags`
/// clap definition) and the remaining forwarded arguments.
pub fn extract_exec_flags(args: &[String]) -> Result<(ExecFlags, Vec<String>)> {
    let mut exec_argv = vec!["exec".to_string()];
    let mut rest = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let cur = &args[i];
        if cur == "--" {
            rest.extend(args[i..].iter().cloned());
            break;
        }
        if EXEC_VALUED_FLAGS.contains(&cur.as_str()) {
            exec_argv.push(cur.clone());
            if let Some(val) = args.get(i + 1) {
                exec_argv.push(val.clone());
                i += 2;
            } else {
                bail!("missing value for {cur}");
            }
            continue;
        }
        if EXEC_VALUED_FLAGS
            .iter()
            .any(|f| cur.starts_with(&format!("{f}=")))
            || EXEC_BOOL_FLAGS.contains(&cur.as_str())
            || cur == "--json"
        {
            exec_argv.push(cur.clone());
            i += 1;
            continue;
        }
        rest.push(cur.clone());
        i += 1;
    }
    let parsed = ExecFlagsWrapper::try_parse_from(&exec_argv)
        .map_err(|e| anyhow!("{}", e.to_string().trim()))?;
    Ok((parsed.exec, rest))
}

// ── Fleet & Local Capability Models ──────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerNode {
    pub name: String,
    pub backend: String,
    pub gpu_count: u32,
    pub vram_gib: u64,
    pub online: bool,
    pub busy: bool,
    pub authorized: bool,
    pub load_pct: u32,
    pub(crate) internal_id: Option<String>,
    pub(crate) internal_queue: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCapabilities {
    pub available: bool,
    pub backend: String,
    pub gpu_count: u32,
    pub vram_gib: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlacementMode {
    Local,
    Node,
    Cloud,
}

impl fmt::Display for PlacementMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.write_str("local"),
            Self::Node => f.write_str("node"),
            Self::Cloud => f.write_str("cloud"),
        }
    }
}

/// Internal scheduling route — kept strictly private and skipped by serde so
/// internal identifiers never leak to human output or JSON plans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InternalRoute {
    Local,
    NodeQueue {
        node: String,
        queue: Option<String>,
        worker_id: Option<String>,
    },
    CloudQueue {
        namespace: String,
    },
}

#[derive(Debug, Clone)]
pub struct PlacementRequest {
    pub operation: String,
    pub model: Option<String>,
    pub project: Option<String>,
    pub target: ExecTarget,
    pub prefer: Vec<String>,
    pub gpu: Option<u32>,
    pub vram_gib: Option<u64>,
    pub budget_usd: Option<f64>,
    pub timeout_secs: Option<u64>,
    pub detach: bool,
    pub watch: bool,
    pub dry_run: bool,
    pub prefer_local_when_auto: bool,
    pub reproducibility: Option<ReproducibilityPin>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlacementPlan {
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub mode: PlacementMode,
    pub display_target: String,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vram_gib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    pub detach: bool,
    pub watch: bool,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reproducibility: Option<ReproducibilityPin>,
    #[serde(skip)]
    pub(crate) internal_route: InternalRoute,
}

impl PlacementPlan {
    /// Human target name passed into `/v1/flow` dispatch (None for cloud/auto pool).
    pub fn dispatch_target(&self) -> Option<String> {
        match &self.internal_route {
            InternalRoute::NodeQueue { node, .. } => Some(node.clone()),
            InternalRoute::CloudQueue { .. } | InternalRoute::Local => None,
        }
    }
}

/// Unified run receipt returned for both local and cloud/node execution.
#[derive(Debug, Clone, Serialize)]
pub struct RunReceipt {
    pub run_id: String,
    pub operation: String,
    pub status: String,
    pub mode: PlacementMode,
    pub display_target: String,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vram_gib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    pub detached: bool,
    pub namespace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reproducibility: Option<ReproducibilityPin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

/// Build a sanitized `RunReceipt` from a `/v1/flow` dispatch response without
/// leaking internal queue names or device IDs.
pub fn receipt_from_dispatch(plan: &PlacementPlan, raw: &Value) -> RunReceipt {
    let run_id = raw
        .get("id")
        .or_else(|| raw.get("activityId"))
        .or_else(|| raw.get("runId"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("queued")
        .to_string();
    let status = raw
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("queued")
        .to_string();
    let deduplicated = raw
        .get("deduplicated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let details = deduplicated.then(|| serde_json::json!({ "deduplicated": true }));
    RunReceipt {
        run_id,
        operation: plan.operation.clone(),
        status,
        mode: plan.mode,
        display_target: plan.display_target.clone(),
        backend: plan.backend.clone(),
        model: plan.model.clone(),
        project: plan.project.clone(),
        vram_gib: plan.vram_gib,
        gpu_count: plan.gpu_count,
        budget_usd: plan.budget_usd,
        timeout_secs: plan.timeout_secs,
        detached: plan.detach || !plan.watch,
        namespace: DEFAULT_FLOW_NAMESPACE.to_string(),
        reproducibility: plan.reproducibility.clone(),
        details,
    }
}

// ── Fleet JSON Normalization ─────────────────────────────────────────────────

fn parse_bytes_to_gib(val: &Value) -> u64 {
    match val {
        Value::Number(n) => n
            .as_u64()
            .map(|b| b / (1024 * 1024 * 1024))
            .or_else(|| {
                n.as_f64()
                    .filter(|f| *f > 0.0)
                    .map(|f| (f / 1024.0_f64.powi(3)).floor() as u64)
            })
            .unwrap_or(0),
        Value::String(s) => parse_vram_gib(s).unwrap_or(0),
        _ => 0,
    }
}

fn extract_gib_field(obj: &Map<String, Value>) -> u64 {
    for key in [
        "vram_gib",
        "vramGib",
        "vram_gb",
        "vramGb",
        "memory_gb",
        "memoryGb",
    ] {
        if let Some(v) = obj.get(key) {
            if let Some(n) = v.as_u64().filter(|&x| x > 0) {
                return n;
            }
            if let Some(f) = v.as_f64().filter(|f| f.is_finite() && *f > 0.0) {
                return f.floor() as u64;
            }
            if let Some(s) = v.as_str() {
                if let Ok(g) = parse_vram_gib(s) {
                    return g;
                }
            }
        }
    }
    for key in [
        "vram_bytes",
        "vramBytes",
        "memoryTotal",
        "memory_total",
        "memoryBytes",
        "memory_bytes",
        "memoryTotalBytes",
    ] {
        if let Some(v) = obj.get(key) {
            let gib = parse_bytes_to_gib(v);
            if gib > 0 {
                return gib;
            }
        }
    }
    0
}

fn infer_worker_backend(obj: &Map<String, Value>, gpus: &[Value]) -> String {
    if let Some(arr) = obj.get("backends").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return s.to_ascii_uppercase();
            }
        }
    }
    if let Some(s) = obj
        .get("backend")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return s.to_ascii_uppercase();
    }
    for g in gpus {
        let text = g
            .get("name")
            .or_else(|| g.get("model"))
            .or_else(|| g.get("vendor"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if text.contains("nvidia")
            || text.contains("gb10")
            || text.contains("h100")
            || text.contains("a100")
            || text.contains("rtx")
            || text.contains("cuda")
        {
            return "CUDA".to_string();
        }
        if text.contains("apple")
            || text.contains("metal")
            || text.contains("m1")
            || text.contains("m2")
            || text.contains("m3")
            || text.contains("m4")
        {
            return "METAL".to_string();
        }
        if text.contains("amd")
            || text.contains("radeon")
            || text.contains("strix")
            || text.contains("rocm")
            || text.contains("mi300")
        {
            return "ROCM".to_string();
        }
    }
    "CPU".to_string()
}

/// Parse `/v1/devices` JSON into sanitized `WorkerNode` entries.
pub fn workers_from_fleet_json(val: &Value) -> Vec<WorkerNode> {
    let rows: Vec<&Value> = if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else if let Some(obj) = val.as_object() {
        ["devices", "machines", "workers", "data"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_array))
            .map(|a| a.iter().collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut out = Vec::new();
    for raw in rows {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let human_name = ["hostname", "name", "label", "id"].iter().find_map(|k| {
            obj.get(*k)
                .and_then(Value::as_str)
                .and_then(sanitize_human_name)
        });
        let Some(name) = human_name else {
            continue;
        };
        let internal_id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let internal_queue = ["jobQueue", "taskQueue", "task_queue"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let status = obj
            .get("status")
            .or_else(|| obj.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("offline")
            .trim()
            .to_ascii_lowercase();
        let online = ONLINE_STATES.contains(&status.as_str());
        let busy = obj.get("busy").and_then(Value::as_bool).unwrap_or(false)
            || status == "busy"
            || obj
                .get("busyReason")
                .or_else(|| obj.get("busy_reason"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
        let authorized = obj
            .get("authorized")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                status != "unauthorized"
                    && obj
                        .get("access")
                        .and_then(Value::as_str)
                        .is_none_or(|a| !a.eq_ignore_ascii_case("denied"))
            });

        let spec = obj.get("spec").and_then(Value::as_object);
        let gpus: Vec<Value> = obj
            .get("gpus")
            .or_else(|| spec.and_then(|s| s.get("gpus")))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let backend = infer_worker_backend(obj, &gpus);
        let explicit_gpu_count = obj
            .get("gpu_count")
            .or_else(|| obj.get("gpuCount"))
            .or_else(|| spec.and_then(|s| s.get("gpu_count")))
            .and_then(Value::as_u64)
            .map(|c| c as u32);
        let gpu_count = explicit_gpu_count.unwrap_or_else(|| {
            if !gpus.is_empty() {
                gpus.len() as u32
            } else if backend != "CPU" {
                1
            } else {
                0
            }
        });

        let gpu_vram: u64 = gpus
            .iter()
            .filter_map(Value::as_object)
            .map(extract_gib_field)
            .sum();
        let direct_vram = extract_gib_field(obj);
        let spec_vram = spec.map(extract_gib_field).unwrap_or(0);
        let vram_gib = if gpu_vram > 0 {
            gpu_vram
        } else if direct_vram > 0 {
            direct_vram
        } else {
            spec_vram
        };

        let load_pct = obj
            .get("load_pct")
            .or_else(|| obj.get("load"))
            .or_else(|| obj.get("gpu_utilization"))
            .and_then(Value::as_u64)
            .map(|v| v.min(100) as u32)
            .or_else(|| {
                obj.get("active_jobs")
                    .and_then(Value::as_u64)
                    .map(|j| (j.saturating_mul(25)).min(100) as u32)
            })
            .unwrap_or(if busy { 100 } else { 0 });

        out.push(WorkerNode {
            name,
            backend,
            gpu_count,
            vram_gib,
            online,
            busy,
            authorized,
            load_pct,
            internal_id,
            internal_queue,
        });
    }
    out
}

// ── Local Hardware Probe ─────────────────────────────────────────────────────

fn read_linux_mem_total_gib() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                return kb / (1024 * 1024);
            }
        }
    }
    0
}

fn count_linux_nvidia_gpus() -> u32 {
    if let Ok(entries) = std::fs::read_dir("/proc/driver/nvidia/gpus") {
        let count = entries.flatten().count() as u32;
        if count > 0 {
            return count;
        }
    }
    (0u32..16)
        .filter(|idx| Path::new(&format!("/dev/nvidia{idx}")).exists())
        .count() as u32
}

/// Fast, non-blocking local capability probe (pure filesystem/platform checks).
pub fn probe_local_capabilities() -> LocalCapabilities {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        let mem_gib = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|b| b / (1024 * 1024 * 1024))
            .unwrap_or(16);
        return LocalCapabilities {
            available: true,
            backend: "METAL".to_string(),
            gpu_count: 1,
            vram_gib: mem_gib,
        };
    }

    if cfg!(target_os = "linux") {
        let mem_gib = read_linux_mem_total_gib();
        let nv_count = count_linux_nvidia_gpus();
        if nv_count > 0 {
            return LocalCapabilities {
                available: true,
                backend: "CUDA".to_string(),
                gpu_count: nv_count,
                vram_gib: mem_gib,
            };
        }
        if Path::new("/dev/kfd").exists() {
            return LocalCapabilities {
                available: true,
                backend: "ROCM".to_string(),
                gpu_count: 1,
                vram_gib: mem_gib,
            };
        }
    }

    LocalCapabilities {
        available: true,
        backend: "CPU".to_string(),
        gpu_count: 0,
        vram_gib: 0,
    }
}

// ── Pure Placement Resolver ──────────────────────────────────────────────────

fn local_fits(local: &LocalCapabilities, req: &PlacementRequest) -> bool {
    local.available
        && req.gpu.is_none_or(|need| local.gpu_count >= need)
        && req.vram_gib.is_none_or(|need| local.vram_gib >= need)
}

fn worker_fits(w: &WorkerNode, req: &PlacementRequest) -> bool {
    w.online
        && w.authorized
        && !w.busy
        && req.gpu.is_none_or(|need| w.gpu_count >= need)
        && req.vram_gib.is_none_or(|need| w.vram_gib >= need)
}

fn plan_for_local(req: &PlacementRequest, local: &LocalCapabilities) -> PlacementPlan {
    PlacementPlan {
        operation: req.operation.clone(),
        model: req.model.clone(),
        project: req.project.clone(),
        mode: PlacementMode::Local,
        display_target: "local".to_string(),
        backend: local.backend.clone(),
        vram_gib: req
            .vram_gib
            .or((local.vram_gib > 0).then_some(local.vram_gib)),
        gpu_count: req.gpu.or((local.gpu_count > 0).then_some(local.gpu_count)),
        budget_usd: req.budget_usd,
        timeout_secs: req.timeout_secs,
        detach: req.detach,
        watch: req.watch,
        dry_run: req.dry_run,
        reproducibility: req.reproducibility.clone(),
        internal_route: InternalRoute::Local,
    }
}

fn plan_for_node(req: &PlacementRequest, worker: &WorkerNode) -> PlacementPlan {
    PlacementPlan {
        operation: req.operation.clone(),
        model: req.model.clone(),
        project: req.project.clone(),
        mode: PlacementMode::Node,
        display_target: worker.name.clone(),
        backend: worker.backend.clone(),
        vram_gib: req
            .vram_gib
            .or((worker.vram_gib > 0).then_some(worker.vram_gib)),
        gpu_count: req
            .gpu
            .or((worker.gpu_count > 0).then_some(worker.gpu_count)),
        budget_usd: req.budget_usd,
        timeout_secs: req.timeout_secs,
        detach: req.detach,
        watch: req.watch,
        dry_run: req.dry_run,
        reproducibility: req.reproducibility.clone(),
        internal_route: InternalRoute::NodeQueue {
            node: worker.name.clone(),
            queue: worker.internal_queue.clone(),
            worker_id: worker.internal_id.clone(),
        },
    }
}

fn plan_for_cloud(req: &PlacementRequest) -> PlacementPlan {
    PlacementPlan {
        operation: req.operation.clone(),
        model: req.model.clone(),
        project: req.project.clone(),
        mode: PlacementMode::Cloud,
        display_target: "cloud".to_string(),
        backend: if req.gpu.is_some() || req.vram_gib.is_some() {
            "CUDA".to_string()
        } else {
            "CLOUD".to_string()
        },
        vram_gib: req.vram_gib,
        gpu_count: req.gpu,
        budget_usd: req.budget_usd,
        timeout_secs: req.timeout_secs,
        detach: req.detach,
        watch: req.watch,
        dry_run: req.dry_run,
        reproducibility: req.reproducibility.clone(),
        internal_route: InternalRoute::CloudQueue {
            namespace: DEFAULT_FLOW_NAMESPACE.to_string(),
        },
    }
}

/// Pure, deterministic placement resolver.
///
/// - `Local`: validates local GPU count & VRAM fail-closed.
/// - `Cloud`: requires authorization, plans managed cloud execution in `runs`.
/// - `Node(name)`: requires authorization, resolves human machine name cleanly,
///   and verifies online status, authorization, GPU count, and VRAM.
/// - `Auto`: prefers the lowest-load, tightest-fit online/authorized/idle worker
///   meeting `--gpu` and `--vram`, falling back to local (if sufficient) and then
///   cloud placement (if authorized).
pub fn resolve_placement(
    req: &PlacementRequest,
    workers: &[WorkerNode],
    local: &LocalCapabilities,
    authorized: bool,
) -> Result<PlacementPlan> {
    if req.detach && req.watch {
        bail!("--detach and --watch cannot be used together");
    }
    if req.gpu == Some(0) {
        bail!("--gpu must be >= 1");
    }
    if req.vram_gib == Some(0) {
        bail!("--vram must be > 0");
    }

    match &req.target {
        ExecTarget::Local => {
            if !local.available {
                bail!("local execution is unavailable on this machine");
            }
            if let Some(need) = req.gpu {
                if local.gpu_count < need {
                    bail!(
                        "local machine has {} GPU(s), but {need} requested",
                        local.gpu_count
                    );
                }
            }
            if let Some(need) = req.vram_gib {
                if local.vram_gib < need {
                    bail!(
                        "local machine has {} GiB VRAM, but {need} GiB requested",
                        local.vram_gib
                    );
                }
            }
            Ok(plan_for_local(req, local))
        }

        ExecTarget::Cloud => {
            if !authorized {
                bail!("cloud placement requires authentication — run `hanzo login`");
            }
            Ok(plan_for_cloud(req))
        }

        ExecTarget::Node(name) => {
            if !authorized {
                bail!("placement on machine `{name}` requires authentication — run `hanzo login`");
            }
            let Some(worker) = workers.iter().find(|w| w.name.eq_ignore_ascii_case(name)) else {
                let online_names: Vec<&str> = workers
                    .iter()
                    .filter(|w| w.online && w.authorized)
                    .map(|w| w.name.as_str())
                    .collect();
                if online_names.is_empty() {
                    bail!(
                        "machine `{name}` not found in linked fleet (no online machines available)"
                    );
                }
                bail!(
                    "machine `{name}` not found in linked fleet (online: {})",
                    online_names.join(", ")
                );
            };
            if !worker.authorized {
                bail!(
                    "not authorized to run workloads on machine `{}`",
                    worker.name
                );
            }
            if !worker.online {
                bail!("machine `{}` is offline", worker.name);
            }
            if let Some(need) = req.gpu {
                if worker.gpu_count < need {
                    bail!(
                        "machine `{}` has {} GPU(s), but {need} requested",
                        worker.name,
                        worker.gpu_count
                    );
                }
            }
            if let Some(need) = req.vram_gib {
                if worker.vram_gib < need {
                    bail!(
                        "machine `{}` has {} GiB VRAM, but {need} GiB requested",
                        worker.name,
                        worker.vram_gib
                    );
                }
            }
            Ok(plan_for_node(req, worker))
        }

        ExecTarget::Auto => {
            if !req.prefer.is_empty() {
                for pref in &req.prefer {
                    match parse_exec_target(pref) {
                        Ok(ExecTarget::Local) if local_fits(local, req) => {
                            return Ok(plan_for_local(req, local));
                        }
                        Ok(ExecTarget::Cloud) if authorized => {
                            return Ok(plan_for_cloud(req));
                        }
                        Ok(ExecTarget::Node(node_name)) if authorized => {
                            if let Some(worker) = workers.iter().find(|w| {
                                w.name.eq_ignore_ascii_case(&node_name) && worker_fits(w, req)
                            }) {
                                return Ok(plan_for_node(req, worker));
                            }
                        }
                        _ => {}
                    }
                }
            }

            if req.prefer_local_when_auto && local_fits(local, req) {
                return Ok(plan_for_local(req, local));
            }

            if authorized {
                let mut candidates: Vec<&WorkerNode> =
                    workers.iter().filter(|w| worker_fits(w, req)).collect();
                // Prefer lowest load, then tightest VRAM fit (smallest sufficient VRAM),
                // then smallest sufficient GPU count, then stable machine name.
                candidates.sort_by(|a, b| {
                    (a.load_pct, a.vram_gib, a.gpu_count, a.name.as_str()).cmp(&(
                        b.load_pct,
                        b.vram_gib,
                        b.gpu_count,
                        b.name.as_str(),
                    ))
                });
                if let Some(best) = candidates.first() {
                    return Ok(plan_for_node(req, best));
                }
            }

            if local_fits(local, req) {
                return Ok(plan_for_local(req, local));
            }

            if authorized {
                return Ok(plan_for_cloud(req));
            }

            bail!(
                "no local resources satisfy requirements (local: {} GPU(s), {} GiB VRAM) and cloud fallback requires authentication — run `hanzo login`",
                local.gpu_count,
                local.vram_gib
            )
        }
    }
}

/// Query `/v1/devices` through `seam` and return sanitized `WorkerNode`s.
pub async fn fetch_fleet_workers(seam: &Seam) -> Result<Vec<WorkerNode>> {
    let val = seam
        .send_json(
            Method::GET,
            MACHINES_PATH,
            &[],
            None,
            "discover compute machines",
        )
        .await?;
    Ok(workers_from_fleet_json(&val))
}

/// Resolve placement against live `/v1/fleet/workers` (when authorized and needed)
/// plus the local capability probe.
pub async fn resolve_placement_live(
    cfg: &mut Config,
    req: &PlacementRequest,
) -> Result<(PlacementPlan, Option<Seam>)> {
    let local = probe_local_capabilities();

    if matches!(req.target, ExecTarget::Local)
        || (matches!(req.target, ExecTarget::Auto)
            && req.prefer_local_when_auto
            && local_fits(&local, req))
    {
        let plan = resolve_placement(req, &[], &local, false)?;
        return Ok((plan, None));
    }

    let seam_opt = match Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await {
        Ok(seam) => {
            let has_tok = seam
                .current_token()
                .ok()
                .is_some_and(|t| !t.trim().is_empty());
            has_tok.then_some(seam)
        }
        Err(_) => None,
    };

    let Some(seam) = seam_opt else {
        let plan = resolve_placement(req, &[], &local, false)?;
        return Ok((plan, None));
    };

    let workers = match &req.target {
        ExecTarget::Cloud => Vec::new(),
        ExecTarget::Auto | ExecTarget::Node(_) => match fetch_fleet_workers(&seam).await {
            Ok(w) => w,
            Err(err) => {
                if let Some(http) = crate::commands::product::http_status_error(&err) {
                    if matches!(http.status, 401 | 403) {
                        bail!("unauthorized to query linked fleet — run `hanzo login`");
                    }
                }
                if matches!(req.target, ExecTarget::Node(_)) {
                    return Err(err);
                }
                Vec::new()
            }
        },
        ExecTarget::Local => Vec::new(),
    };

    let plan = resolve_placement(req, &workers, &local, true)?;
    let needs_seam = !matches!(plan.mode, PlacementMode::Local);
    Ok((plan, needs_seam.then_some(seam)))
}

// ── Output Helpers ───────────────────────────────────────────────────────────

pub fn emit_plan(plan: &PlacementPlan, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(plan)?);
    } else {
        let mut details = vec![
            format!("target={}", plan.display_target),
            format!("mode={}", plan.mode),
            format!("backend={}", plan.backend),
        ];
        if let Some(g) = plan.gpu_count {
            details.push(format!("gpu={g}"));
        }
        if let Some(v) = plan.vram_gib {
            details.push(format!("vram={v}GiB"));
        }
        if let Some(b) = plan.budget_usd {
            details.push(format!("budget=${b:.2}"));
        }
        if let Some(t) = plan.timeout_secs {
            details.push(format!("timeout={t}s"));
        }
        println!("Dry-run plan [{}]: {}", plan.operation, details.join(", "));
    }
    Ok(())
}

pub fn emit_receipt(receipt: &RunReceipt, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(receipt)?);
    } else {
        println!(
            "Run {} [{}] status={} target={} ({}, backend={})",
            receipt.run_id,
            receipt.operation,
            receipt.status,
            receipt.display_target,
            receipt.mode,
            receipt.backend,
        );
    }
    Ok(())
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_local(gpu_count: u32, vram_gib: u64) -> LocalCapabilities {
        LocalCapabilities {
            available: true,
            backend: if gpu_count > 0 { "CUDA" } else { "CPU" }.to_string(),
            gpu_count,
            vram_gib,
        }
    }

    fn sample_worker(
        name: &str,
        gpu_count: u32,
        vram_gib: u64,
        online: bool,
        busy: bool,
        authorized: bool,
        load_pct: u32,
    ) -> WorkerNode {
        WorkerNode {
            name: name.to_string(),
            backend: "CUDA".to_string(),
            gpu_count,
            vram_gib,
            online,
            busy,
            authorized,
            load_pct,
            internal_id: Some(format!("dev_{name}_001")),
            internal_queue: Some(format!("queue:{name}.hanzod.run")),
        }
    }

    fn base_req(target: ExecTarget) -> PlacementRequest {
        PlacementRequest {
            operation: "model.train".to_string(),
            model: Some("zen7".to_string()),
            project: None,
            target,
            prefer: Vec::new(),
            gpu: None,
            vram_gib: None,
            budget_usd: None,
            timeout_secs: None,
            detach: false,
            watch: false,
            dry_run: true,
            prefer_local_when_auto: false,
            reproducibility: None,
        }
    }

    fn assert_no_internal_leaks(text: &str) {
        for forbidden in ["dev_", "queue:", "gpu-jobs", "hanzod.run"] {
            assert!(
                !text.contains(forbidden),
                "user-facing output leaked forbidden internal token `{forbidden}`:\n{text}"
            );
        }
    }

    #[test]
    fn parse_exec_target_accepts_valid_and_rejects_internal_or_malformed() {
        assert_eq!(parse_exec_target("auto").unwrap(), ExecTarget::Auto);
        assert_eq!(parse_exec_target("AUTO").unwrap(), ExecTarget::Auto);
        assert_eq!(parse_exec_target("local").unwrap(), ExecTarget::Local);
        assert_eq!(parse_exec_target("cloud").unwrap(), ExecTarget::Cloud);
        assert_eq!(
            parse_exec_target("dgx").unwrap(),
            ExecTarget::Node("dgx".into())
        );
        assert_eq!(
            parse_exec_target("evo-hanzod").unwrap(),
            ExecTarget::Node("evo".into())
        );

        for bad in [
            "",
            "   ",
            "dev_dgx01",
            "DEV_123",
            "queue:any.hanzod.run",
            "gpu-jobs",
            "dgx.hanzod.run",
            "../etc",
            "a/b",
            "dgx evo",
        ] {
            let err = parse_exec_target(bad)
                .expect_err(&format!("expected refusal for {bad:?}"))
                .to_string();
            assert_no_internal_leaks(&err);
        }
    }

    #[test]
    fn parse_vram_gib_positive_and_fail_closed_negative_cases() {
        assert_eq!(parse_vram_gib("64").unwrap(), 64);
        assert_eq!(parse_vram_gib("64G").unwrap(), 64);
        assert_eq!(parse_vram_gib("64GB").unwrap(), 64);
        assert_eq!(parse_vram_gib("64GiB").unwrap(), 64);
        assert_eq!(parse_vram_gib("64 gb").unwrap(), 64);
        assert_eq!(parse_vram_gib("65536MB").unwrap(), 64);
        assert_eq!(parse_vram_gib("65536MiB").unwrap(), 64);
        assert_eq!(parse_vram_gib("65536M").unwrap(), 64);
        assert_eq!(parse_vram_gib("1TB").unwrap(), 1024);
        assert_eq!(parse_vram_gib("2TiB").unwrap(), 2048);

        for bad in [
            "",
            "0",
            "0GB",
            "0MB",
            "-64GB",
            "+64GB",
            "64KB",
            "64PB",
            "64foo",
            "abc",
            "64.5GB",
            "99999999999999999999TB",
        ] {
            assert!(
                parse_vram_gib(bad).is_err(),
                "expected parse_vram_gib({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn parse_budget_usd_positive_and_fail_closed_negative_cases() {
        assert!((parse_budget_usd("10").unwrap() - 10.0).abs() < 1e-9);
        assert!((parse_budget_usd("10.50").unwrap() - 10.5).abs() < 1e-9);
        assert!((parse_budget_usd("10 USD").unwrap() - 10.0).abs() < 1e-9);
        assert!((parse_budget_usd("10USD").unwrap() - 10.0).abs() < 1e-9);
        assert!((parse_budget_usd("$10").unwrap() - 10.0).abs() < 1e-9);
        assert!((parse_budget_usd("$10.25 USD").unwrap() - 10.25).abs() < 1e-9);

        for bad in [
            "", "0", "0.0", "-10", "-$10", "$-10", "$$10", "NaN", "inf", "-inf", "10 EUR", "free",
        ] {
            assert!(
                parse_budget_usd(bad).is_err(),
                "expected parse_budget_usd({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn parse_timeout_positive_and_fail_closed_negative_cases() {
        assert_eq!(parse_timeout("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_timeout("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_timeout("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_timeout("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(
            parse_timeout("1h30m15s").unwrap(),
            Duration::from_secs(5415)
        );
        assert_eq!(parse_timeout("3600").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse_timeout("1d").unwrap(), Duration::from_secs(86400));

        for bad in [
            "",
            "0",
            "0s",
            "0h",
            "0h0m",
            "-5m",
            "+10s",
            "10x",
            "1h30",
            "abc",
            "99999999999999999999h",
        ] {
            assert!(
                parse_timeout(bad).is_err(),
                "expected parse_timeout({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn exec_flags_conflict_and_validation() {
        assert!(ExecFlagsWrapper::try_parse_from(["exec", "--detach", "--watch"]).is_err());
        assert!(ExecFlagsWrapper::try_parse_from(["exec", "--gpu", "0"]).is_err());
        assert!(ExecFlagsWrapper::try_parse_from(["exec", "--vram", "0GB"]).is_err());
        assert!(ExecFlagsWrapper::try_parse_from(["exec", "--budget", "-5"]).is_err());
        assert!(ExecFlagsWrapper::try_parse_from(["exec", "--timeout", "0s"]).is_err());
        assert!(ExecFlagsWrapper::try_parse_from(["exec", "--on", "dev_abc"]).is_err());

        let parsed = ExecFlagsWrapper::try_parse_from([
            "exec",
            "--on",
            "dgx",
            "--model",
            "zen7",
            "--project",
            "chem",
            "--gpu",
            "1",
            "--vram",
            "64GB",
            "--budget",
            "10 USD",
            "--timeout",
            "2h",
            "--detach",
            "--json",
            "--dry-run",
        ])
        .unwrap();
        assert_eq!(parsed.exec.on, Some(ExecTarget::Node("dgx".into())));
        assert_eq!(parsed.exec.vram_gib().unwrap(), Some(64));
        assert_eq!(parsed.exec.budget_usd().unwrap(), Some(10.0));
        assert_eq!(parsed.exec.timeout_secs().unwrap(), Some(7200));
        assert!(
            parsed.exec.detach && !parsed.exec.watch && parsed.exec.json && parsed.exec.dry_run
        );
    }

    #[test]
    fn placement_resolver_auto_local_cloud_and_named_node_with_zero_leaks() {
        let workers = vec![
            sample_worker("dgx", 1, 128, true, false, true, 10),
            sample_worker("evo", 1, 96, true, false, true, 10),
            sample_worker("isis", 2, 192, true, false, true, 50),
            sample_worker("ra", 1, 64, false, false, true, 0),
            sample_worker("locked", 1, 128, true, false, false, 0),
        ];
        let local_small = sample_local(1, 16);
        let local_none = sample_local(0, 0);

        // Auto picks lowest load then tightest VRAM fit (evo 96 GiB beats dgx 128 GiB at load 10).
        let mut req = base_req(ExecTarget::Auto);
        req.gpu = Some(1);
        req.vram_gib = Some(64);
        let plan = resolve_placement(&req, &workers, &local_small, true).unwrap();
        assert_eq!(plan.mode, PlacementMode::Node);
        assert_eq!(plan.display_target, "evo");
        assert_no_internal_leaks(&serde_json::to_string_pretty(&plan).unwrap());

        // Auto falls back to cloud when no local or linked node meets 256 GiB VRAM.
        let mut big = base_req(ExecTarget::Auto);
        big.gpu = Some(1);
        big.vram_gib = Some(256);
        let cloud_plan = resolve_placement(&big, &workers, &local_small, true).unwrap();
        assert_eq!(cloud_plan.mode, PlacementMode::Cloud);
        assert_eq!(cloud_plan.display_target, "cloud");
        assert_no_internal_leaks(&serde_json::to_string_pretty(&cloud_plan).unwrap());

        // Auto uses local when fleet is empty/unauthenticated and local satisfies requirements.
        let local_auto =
            resolve_placement(&base_req(ExecTarget::Auto), &[], &local_small, false).unwrap();
        assert_eq!(local_auto.mode, PlacementMode::Local);
        assert_eq!(local_auto.display_target, "local");

        // Local insufficient VRAM refusal.
        let mut local_too_big = base_req(ExecTarget::Local);
        local_too_big.vram_gib = Some(64);
        let err = resolve_placement(&local_too_big, &workers, &local_small, true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("16 GiB VRAM") && err.contains("64 GiB"),
            "{err}"
        );
        assert_no_internal_leaks(&err);

        // Named node happy path + zero internal ID/queue leak in serialized JSON.
        let mut dgx_req = base_req(ExecTarget::Node("dgx".into()));
        dgx_req.gpu = Some(1);
        dgx_req.vram_gib = Some(64);
        dgx_req.budget_usd = Some(10.0);
        dgx_req.timeout_secs = Some(7200);
        let dgx_plan = resolve_placement(&dgx_req, &workers, &local_none, true).unwrap();
        assert_eq!(dgx_plan.mode, PlacementMode::Node);
        assert_eq!(dgx_plan.display_target, "dgx");
        assert_eq!(dgx_plan.vram_gib, Some(64));
        assert_eq!(dgx_plan.gpu_count, Some(1));
        let dgx_json = serde_json::to_string_pretty(&dgx_plan).unwrap();
        assert_no_internal_leaks(&dgx_json);

        // Offline node refusal.
        let offline_err = resolve_placement(
            &base_req(ExecTarget::Node("ra".into())),
            &workers,
            &local_none,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(offline_err.contains("offline"), "{offline_err}");
        assert_no_internal_leaks(&offline_err);

        // Unauthorized node refusal (both worker-level and session-level).
        let unauth_worker = resolve_placement(
            &base_req(ExecTarget::Node("locked".into())),
            &workers,
            &local_none,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(unauth_worker.contains("not authorized"), "{unauth_worker}");
        assert_no_internal_leaks(&unauth_worker);

        let unauth_session = resolve_placement(
            &base_req(ExecTarget::Node("dgx".into())),
            &workers,
            &local_none,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(
            unauth_session.contains("authentication"),
            "{unauth_session}"
        );
        assert_no_internal_leaks(&unauth_session);

        // Cloud unauthorized refusal.
        let unauth_cloud =
            resolve_placement(&base_req(ExecTarget::Cloud), &workers, &local_none, false)
                .unwrap_err()
                .to_string();
        assert!(unauth_cloud.contains("authentication"), "{unauth_cloud}");
        assert_no_internal_leaks(&unauth_cloud);

        // Insufficient VRAM on named node refusal.
        let mut dgx_vram = base_req(ExecTarget::Node("dgx".into()));
        dgx_vram.vram_gib = Some(256);
        let vram_err = resolve_placement(&dgx_vram, &workers, &local_none, true)
            .unwrap_err()
            .to_string();
        assert!(
            vram_err.contains("128 GiB VRAM") && vram_err.contains("256 GiB"),
            "{vram_err}"
        );
        assert_no_internal_leaks(&vram_err);
    }

    #[test]
    fn workers_from_fleet_json_strips_internal_ids_from_display_names() {
        let payload = json!({
            "workers": [
                {
                    "id": "dev_dgx_999",
                    "hostname": "dgx-hanzod",
                    "status": "online",
                    "busy": false,
                    "taskQueue": "queue:dgx.hanzod.run",
                    "gpus": [{"name": "NVIDIA GB10", "vram_gb": 128}]
                },
                {
                    "id": "dev_orphan_only",
                    "status": "online"
                }
            ]
        });
        let workers = workers_from_fleet_json(&payload);
        assert_eq!(workers.len(), 1);
        assert_eq!(workers[0].name, "dgx");
        assert_eq!(workers[0].backend, "CUDA");
        assert_eq!(workers[0].gpu_count, 1);
        assert_eq!(workers[0].vram_gib, 128);
        assert_eq!(workers[0].internal_id.as_deref(), Some("dev_dgx_999"));
        assert_eq!(
            workers[0].internal_queue.as_deref(),
            Some("queue:dgx.hanzod.run")
        );

        let plan = resolve_placement(
            &base_req(ExecTarget::Node("dgx".into())),
            &workers,
            &sample_local(0, 0),
            true,
        )
        .unwrap();
        let serialized = serde_json::to_string_pretty(&plan).unwrap();
        assert_no_internal_leaks(&serialized);
        let receipt = receipt_from_dispatch(
            &plan,
            &json!({
                "id": "run-123",
                "status": "queued",
                "taskQueue": "queue:dgx.hanzod.run",
                "worker_id": "dev_dgx_999"
            }),
        );
        assert_no_internal_leaks(&serde_json::to_string_pretty(&receipt).unwrap());
    }
}
