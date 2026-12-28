//! `hanzo gpu` — org GPU inventory, availability, queue inspection, and workload execution.
//!
//! Targets the canonical `/v1/gpus` API (`GET /v1/gpus`, `GET /v1/gpus/:id`,
//! `GET /v1/gpus/queue`, `POST /v1/gpus/run`, `POST /v1/gpus/:id/run`,
//! `DELETE /v1/gpus/queue/:id`) through [`Seam`] using the active Hanzo IAM
//! session (`store::active_token`, `HANZO_API_KEY`, or `HANZO_API_TOKEN`) and
//! `--as <ORG>` org context. Composes cleanly with `hanzo machines` (`/v1/devices`).

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use colored::*;
use hanzo_client::Method;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Map, Value};

use crate::commands::machines;
use crate::commands::product::{enc, Seam};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

mod cache;
#[cfg(test)]
pub(crate) use cache::fetch_gpus_cached;

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuBackend {
    Cuda,
    Metal,
    Rocm,
}

impl GpuBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cuda => "cuda",
            Self::Metal => "metal",
            Self::Rocm => "rocm",
        }
    }

    /// Canonical uppercase backend identifier expected by `hanzod`'s `tasks_worker`
    /// (`hardware.rs` / `claim.rs`) in `input.required_backend`.
    pub fn as_worker_str(self) -> &'static str {
        match self {
            Self::Cuda => "CUDA",
            Self::Metal => "METAL",
            Self::Rocm => "ROCM",
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuQueueStatus {
    Queued,
    Running,
}

impl GpuQueueStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
        }
    }
}

fn parse_positive_f64(raw: &str) -> std::result::Result<f64, String> {
    let parsed: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid number {raw:?}: expected a positive value in GiB"))?;
    if !parsed.is_finite() || parsed <= 0.0 {
        return Err(format!("value must be positive (got {raw:?})"));
    }
    Ok(parsed)
}

#[derive(Args, Debug, Clone)]
#[command(args_conflicts_with_subcommands = true)]
pub struct GpuArgs {
    #[command(subcommand)]
    pub command: Option<GpuCommand>,

    /// Filter GPUs by linked device ID (from `hanzo machines`)
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,

    /// Filter GPUs by compute backend (`cuda`, `metal`, `rocm`)
    #[arg(long, value_enum, ignore_case = true)]
    pub backend: Option<GpuBackend>,

    /// Show only idle GPUs
    #[arg(long)]
    pub idle: bool,

    /// Minimum GPU memory in GiB
    #[arg(long = "min-memory-gb", value_name = "GB", value_parser = parse_positive_f64)]
    pub min_memory_gb: Option<f64>,

    /// Return cached GPU inventory immediately when available (falls back to live API on miss)
    #[arg(long)]
    pub cached: bool,

    /// Emit raw JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone)]
pub enum GpuCommand {
    /// List available org GPUs (`GET /v1/gpus`)
    #[command(visible_alias = "ls")]
    List {
        /// Filter GPUs by linked device ID (from `hanzo machines`)
        #[arg(long, value_name = "ID")]
        device: Option<String>,
        /// Filter GPUs by compute backend (`cuda`, `metal`, `rocm`)
        #[arg(long, value_enum, ignore_case = true)]
        backend: Option<GpuBackend>,
        /// Show only idle GPUs
        #[arg(long)]
        idle: bool,
        /// Minimum GPU memory in GiB
        #[arg(long = "min-memory-gb", value_name = "GB", value_parser = parse_positive_f64)]
        min_memory_gb: Option<f64>,
        /// Return cached GPU inventory immediately when available (falls back to live API on miss)
        #[arg(long)]
        cached: bool,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Show details for a single GPU (`GET /v1/gpus/<id>`)
    #[command(visible_alias = "get")]
    Show {
        /// GPU ID (e.g. `dgx:0` or `gpu_...`)
        #[arg(value_name = "GPU_ID")]
        gpu_id: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect queued and running GPU workloads (`GET /v1/gpus/queue`)
    Queue {
        /// Filter queue entries by target GPU ID
        #[arg(long, value_name = "ID")]
        gpu: Option<String>,
        /// Filter queue entries by linked device ID
        #[arg(long, value_name = "ID")]
        device: Option<String>,
        /// Filter queue entries by status (`queued` or `running`)
        #[arg(long, value_enum, ignore_case = true)]
        status: Option<GpuQueueStatus>,
        /// Filter queue entries by canonical Zoo model family (e.g. `zen6`, `zen7`, `kai`)
        #[arg(long = "zoo-family", value_name = "FAMILY")]
        zoo_family: Option<String>,
        /// Filter queue entries by Hanzo Research study ID
        #[arg(long = "study-id", value_name = "ID")]
        study_id: Option<String>,
        /// Filter queue entries by Hanzo Research experiment ID
        #[arg(long = "experiment-id", value_name = "ID")]
        experiment_id: Option<String>,
        /// Filter queue entries by Zoo model lineage ID
        #[arg(long = "lineage-id", value_name = "ID")]
        lineage_id: Option<String>,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Submit a workload to a GPU or the org GPU pool (`POST /v1/gpus/run` or `POST /v1/gpus/<id>/run`)
    Run {
        /// Target a specific GPU ID (routes to `POST /v1/gpus/<id>/run`)
        #[arg(long, value_name = "ID")]
        gpu: Option<String>,
        /// Required compute backend (`cuda`, `metal`, `rocm`)
        #[arg(long, value_enum, ignore_case = true)]
        backend: Option<GpuBackend>,
        /// Required GPU memory in GiB
        #[arg(long = "memory-gb", value_name = "GB", value_parser = parse_positive_f64)]
        memory_gb: Option<f64>,
        /// Schedule execution only when a matching GPU is idle
        #[arg(long = "when-idle")]
        when_idle: bool,
        /// Optional activity/workload type (defaults to `hanzod.run`; e.g. `research.bench`, `fn.run`)
        #[arg(long = "type", value_name = "TYPE")]
        act_type: Option<String>,
        /// Canonical Zoo model family (e.g. `zen6`, `zen7`, `kai`, `satori`)
        #[arg(long = "zoo-family", value_name = "FAMILY")]
        zoo_family: Option<String>,
        /// Canonical Zoo top-level AI species (e.g. `zen`, `kai`, `satori`)
        #[arg(long, value_name = "SPECIES")]
        species: Option<String>,
        /// Hanzo Research study ID
        #[arg(long = "study-id", value_name = "ID")]
        study_id: Option<String>,
        /// Hanzo Research experiment ID
        #[arg(long = "experiment-id", value_name = "ID")]
        experiment_id: Option<String>,
        /// Preregistered Science hypothesis ID
        #[arg(long = "hypothesis-id", value_name = "ID")]
        hypothesis_id: Option<String>,
        /// Zoo model lineage or specimen ancestry ID
        #[arg(long = "lineage-id", value_name = "ID")]
        lineage_id: Option<String>,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
        /// Command and arguments to execute after `--`
        #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true, value_name = "CMD")]
        command: Vec<String>,
    },
    /// Cancel a queued or running GPU workload (`DELETE /v1/gpus/queue/<id>`)
    #[command(visible_alias = "rm")]
    Cancel {
        /// Queued or running job ID
        #[arg(value_name = "JOB_ID")]
        job_id: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
}

fn null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Gpu {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, alias = "model", deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(
        default,
        alias = "machine",
        alias = "machine_id",
        deserialize_with = "null_as_default"
    )]
    pub device_id: String,
    #[serde(default, alias = "hostname", deserialize_with = "null_as_default")]
    pub device_name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub backend: String,
    #[serde(default, alias = "state", deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gb: Option<f64>,
    #[serde(default, alias = "vram_mb", skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_used_gb: Option<f64>,
    #[serde(
        default,
        alias = "utilization",
        skip_serializing_if = "Option::is_none"
    )]
    pub utilization_pct: Option<f64>,
    #[serde(
        default,
        alias = "job_id",
        alias = "active_job_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub current_job: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_job: Option<GpuJob>,
    #[serde(default, alias = "seen", deserialize_with = "null_as_default")]
    pub last_seen: String,
}

impl Gpu {
    pub fn effective_memory_gb(&self) -> Option<f64> {
        self.memory_gb
            .filter(|gb| *gb > 0.0)
            .or_else(|| self.memory_mb.filter(|mb| *mb > 0.0).map(|mb| mb / 1024.0))
    }

    pub fn effective_status(&self) -> &str {
        if !self.status.trim().is_empty() {
            return self.status.trim();
        }
        match (self.idle, self.busy) {
            (Some(true), _) => "idle",
            (_, Some(true)) => "busy",
            (Some(false), _) => "busy",
            _ => "unknown",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GpuLineage {
    pub zoo_family: Option<String>,
    pub species: Option<String>,
    pub study_id: Option<String>,
    pub experiment_id: Option<String>,
    pub hypothesis_id: Option<String>,
    pub lineage_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GpuProgress {
    #[serde(
        default,
        alias = "progress_pct",
        alias = "percent",
        skip_serializing_if = "Option::is_none"
    )]
    pub pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    #[serde(
        default,
        alias = "totalSteps",
        alias = "max_steps",
        skip_serializing_if = "Option::is_none"
    )]
    pub total_steps: Option<u64>,
    #[serde(
        default,
        alias = "stage",
        deserialize_with = "null_as_default"
    )]
    pub phase: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub message: String,
}

impl GpuProgress {
    pub fn is_empty(&self) -> bool {
        self.pct.is_none()
            && self.step.is_none()
            && self.total_steps.is_none()
            && self.phase.trim().is_empty()
            && self.message.trim().is_empty()
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(pct) = self.pct {
            parts.push(format!("{pct:.1}%"));
        }
        match (self.step, self.total_steps) {
            (Some(s), Some(t)) if t > 0 => parts.push(format!("{s}/{t}")),
            (Some(s), _) => parts.push(format!("step {s}")),
            _ => {}
        }
        if !self.phase.trim().is_empty() {
            parts.push(self.phase.trim().to_string());
        }
        parts.join(" ")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GpuJob {
    #[serde(
        default,
        alias = "job_id",
        alias = "activityId",
        deserialize_with = "null_as_default"
    )]
    pub id: String,
    #[serde(default, alias = "state", deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(default, alias = "gpu_id", deserialize_with = "null_as_default")]
    pub gpu: String,
    #[serde(
        default,
        alias = "device_id",
        alias = "machine",
        deserialize_with = "null_as_default"
    )]
    pub device: String,
    #[serde(
        default,
        alias = "worker_node",
        alias = "workerNode",
        deserialize_with = "null_as_default"
    )]
    pub worker: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub label: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub backend: String,
    #[serde(
        default,
        rename = "type",
        alias = "activity_type",
        deserialize_with = "null_as_default"
    )]
    pub job_type: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub command: Vec<String>,
    #[serde(
        default,
        alias = "queued_at",
        alias = "submitted_at",
        deserialize_with = "null_as_default"
    )]
    pub created_at: String,
    #[serde(
        default,
        alias = "zooFamily",
        deserialize_with = "null_as_default"
    )]
    pub zoo_family: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub species: String,
    #[serde(
        default,
        alias = "studyId",
        deserialize_with = "null_as_default"
    )]
    pub study_id: String,
    #[serde(
        default,
        alias = "experimentId",
        deserialize_with = "null_as_default"
    )]
    pub experiment_id: String,
    #[serde(
        default,
        alias = "hypothesisId",
        deserialize_with = "null_as_default"
    )]
    pub hypothesis_id: String,
    #[serde(
        default,
        alias = "lineageId",
        deserialize_with = "null_as_default"
    )]
    pub lineage_id: String,
    #[serde(
        default,
        alias = "scienceRunId",
        deserialize_with = "null_as_default"
    )]
    pub science_run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<GpuProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    #[serde(default, alias = "totalSteps", skip_serializing_if = "Option::is_none")]
    pub total_steps: Option<u64>,
    #[serde(default, alias = "phase", deserialize_with = "null_as_default")]
    pub stage: String,
}

impl GpuJob {
    pub fn effective_progress(&self) -> Option<GpuProgress> {
        let mut merged = self.progress.clone().unwrap_or_default();
        if merged.pct.is_none() {
            merged.pct = self.progress_pct;
        }
        if merged.step.is_none() {
            merged.step = self.step;
        }
        if merged.total_steps.is_none() {
            merged.total_steps = self.total_steps;
        }
        if merged.phase.trim().is_empty() && !self.stage.trim().is_empty() {
            merged.phase = self.stage.trim().to_string();
        }
        if merged.is_empty() {
            None
        } else {
            Some(merged)
        }
    }
}

pub async fn run(cfg: &mut Config, args: GpuArgs) -> Result<()> {
    match args.command {
        None => {
            list(
                cfg,
                args.device.as_deref(),
                args.backend,
                args.idle,
                args.min_memory_gb,
                args.cached,
                args.json,
            )
            .await
        }
        Some(GpuCommand::List {
            device,
            backend,
            idle,
            min_memory_gb,
            cached,
            json,
        }) => {
            list(
                cfg,
                device.as_deref(),
                backend,
                idle,
                min_memory_gb,
                cached,
                json,
            )
            .await
        }
        Some(GpuCommand::Show { gpu_id, json }) => show(cfg, &gpu_id, json).await,
        Some(GpuCommand::Queue {
            gpu,
            device,
            status,
            zoo_family,
            study_id,
            experiment_id,
            lineage_id,
            json,
        }) => {
            let lineage = GpuLineage {
                zoo_family,
                study_id,
                experiment_id,
                lineage_id,
                ..Default::default()
            };
            queue(cfg, gpu.as_deref(), device.as_deref(), status, &lineage, json).await
        }
        Some(GpuCommand::Run {
            gpu,
            backend,
            memory_gb,
            when_idle,
            act_type,
            zoo_family,
            species,
            study_id,
            experiment_id,
            hypothesis_id,
            lineage_id,
            json,
            command,
        }) => {
            let lineage = GpuLineage {
                zoo_family,
                species,
                study_id,
                experiment_id,
                hypothesis_id,
                lineage_id,
            };
            run_job(
                cfg,
                gpu.as_deref(),
                backend,
                memory_gb,
                when_idle,
                act_type.as_deref(),
                &lineage,
                &command,
                json,
            )
            .await
        }
        Some(GpuCommand::Cancel { job_id, json }) => cancel(cfg, &job_id, json).await,
    }
}

pub(crate) async fn open(cfg: &mut Config) -> Result<Seam> {
    Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await
}

fn format_number(n: f64) -> String {
    if n.fract().abs() < f64::EPSILON {
        format!("{n:.0}")
    } else {
        format!("{n}")
    }
}

pub(crate) const DEFAULT_RUN_TYPE: &str = "hanzod.run";

/// Formats CLI command tokens into the single shell command string read by `hanzod`'s
/// `tasks_worker` (`claim.rs`: `input.get("command").and_then(Value::as_str)`), which
/// executes via `/bin/sh -lc`.
///
/// - A single argument (`hanzo gpu run -- nvidia-smi` or
///   `hanzo gpu run -- "python3 eval.py && echo done"`) is preserved verbatim after trimming.
/// - Multiple arguments (`hanzo gpu run -- python3 train.py --msg "hello world"`) are
///   POSIX single-quoted as needed and space-joined so argv boundaries survive `/bin/sh -lc`.
pub(crate) fn format_shell_command(command: &[String]) -> Result<String> {
    if command.is_empty() {
        bail!("a command is required after `--` (e.g. `hanzo gpu run -- nvidia-smi`)");
    }
    if command.len() == 1 {
        let trimmed = command[0].trim();
        if trimmed.is_empty() {
            bail!("a non-empty command is required after `--`");
        }
        return Ok(trimmed.to_string());
    }
    if command[0].trim().is_empty() {
        bail!("a non-empty command is required after `--`");
    }
    Ok(command
        .iter()
        .map(|arg| shell_quote_arg(arg))
        .collect::<Vec<_>>()
        .join(" "))
}

fn shell_quote_arg(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+:=,@%".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

pub(crate) fn list_query(
    device: Option<&str>,
    backend: Option<GpuBackend>,
    idle: bool,
    min_memory_gb: Option<f64>,
) -> Vec<String> {
    let mut query = Vec::new();
    if let Some(d) = device.map(str::trim).filter(|s| !s.is_empty()) {
        query.push(format!("device={d}"));
    }
    if let Some(b) = backend {
        query.push(format!("backend={}", b.as_str()));
    }
    if idle {
        query.push("idle=true".to_string());
    }
    if let Some(gb) = min_memory_gb {
        query.push(format!("min_memory_gb={}", format_number(gb)));
    }
    query
}

#[cfg(test)]
pub(crate) fn queue_query(
    gpu: Option<&str>,
    device: Option<&str>,
    status: Option<GpuQueueStatus>,
) -> Vec<String> {
    queue_query_with_lineage(gpu, device, status, &GpuLineage::default())
}

pub(crate) fn queue_query_with_lineage(
    gpu: Option<&str>,
    device: Option<&str>,
    status: Option<GpuQueueStatus>,
    lineage: &GpuLineage,
) -> Vec<String> {
    let mut query = Vec::new();
    if let Some(g) = gpu.map(str::trim).filter(|s| !s.is_empty()) {
        query.push(format!("gpu={g}"));
    }
    if let Some(d) = device.map(str::trim).filter(|s| !s.is_empty()) {
        query.push(format!("device={d}"));
    }
    if let Some(s) = status {
        query.push(format!("status={}", s.as_str()));
    }
    if let Some(f) = lineage.zoo_family.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        query.push(format!("zoo_family={}", f.to_ascii_lowercase()));
    }
    if let Some(st) = lineage.study_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        query.push(format!("study_id={st}"));
    }
    if let Some(exp) = lineage.experiment_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        query.push(format!("experiment_id={exp}"));
    }
    if let Some(lin) = lineage.lineage_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        query.push(format!("lineage_id={lin}"));
    }
    query
}

pub(crate) fn gpu_path(gpu_id: &str) -> Result<String> {
    let id = gpu_id.trim();
    if id.is_empty() {
        bail!("GPU ID cannot be empty");
    }
    Ok(format!("/v1/gpus/{}", enc(id)))
}

pub(crate) fn run_path(gpu: Option<&str>) -> String {
    match gpu.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => format!("/v1/gpus/{}/run", enc(id)),
        None => "/v1/gpus/run".to_string(),
    }
}

pub(crate) fn cancel_path(job_id: &str) -> Result<String> {
    let id = job_id.trim();
    if id.is_empty() {
        bail!("job ID cannot be empty");
    }
    Ok(format!("/v1/gpus/queue/{}", enc(id)))
}

#[cfg(test)]
pub(crate) fn build_run_body(
    gpu: Option<&str>,
    backend: Option<GpuBackend>,
    memory_gb: Option<f64>,
    when_idle: bool,
    act_type: Option<&str>,
    command: &[String],
) -> Result<Value> {
    build_run_body_with_lineage(
        gpu,
        backend,
        memory_gb,
        when_idle,
        act_type,
        &GpuLineage::default(),
        command,
    )
}

pub(crate) fn build_run_body_with_lineage(
    gpu: Option<&str>,
    backend: Option<GpuBackend>,
    memory_gb: Option<f64>,
    when_idle: bool,
    act_type: Option<&str>,
    lineage: &GpuLineage,
    command: &[String],
) -> Result<Value> {
    let cmd = format_shell_command(command)?;

    let mut input = Map::new();
    input.insert("command".to_string(), Value::String(cmd));
    if let Some(b) = backend {
        input.insert(
            "required_backend".to_string(),
            Value::String(b.as_worker_str().to_string()),
        );
    }
    if let Some(gb) = memory_gb {
        if !gb.is_finite() || gb <= 0.0 {
            bail!("--memory-gb must be positive");
        }
        // `hanzod` decodes `input.memory_gb` via `Value::as_u64()` (whole GiB).
        // Round fractional requests UP so memory admission never under-reserves.
        let whole_gb = gb.ceil() as u64;
        input.insert("memory_gb".to_string(), json!(whole_gb));
    }
    if when_idle {
        input.insert("when_idle_only".to_string(), Value::Bool(true));
    }

    let job_type = act_type
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_RUN_TYPE);

    let mut body = Map::new();
    body.insert("type".to_string(), Value::String(job_type.to_string()));
    if let Some(g) = gpu.map(str::trim).filter(|s| !s.is_empty()) {
        body.insert("gpu".to_string(), Value::String(g.to_string()));
    }
    if when_idle {
        body.insert("when_idle_only".to_string(), Value::Bool(true));
    }
    for (key, raw, lowercase) in [
        ("zoo_family", lineage.zoo_family.as_deref(), true),
        ("species", lineage.species.as_deref(), true),
        ("study_id", lineage.study_id.as_deref(), false),
        ("experiment_id", lineage.experiment_id.as_deref(), false),
        ("hypothesis_id", lineage.hypothesis_id.as_deref(), false),
        ("lineage_id", lineage.lineage_id.as_deref(), false),
    ] {
        if let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) {
            let val = if lowercase {
                v.to_ascii_lowercase()
            } else {
                v.to_string()
            };
            body.insert(key.to_string(), Value::String(val.clone()));
            input.insert(key.to_string(), Value::String(val));
        }
    }
    body.insert("input".to_string(), Value::Object(input));
    Ok(Value::Object(body))
}

pub(crate) fn format_json(val: &Value) -> Result<String> {
    serde_json::to_string_pretty(val).context("serializing JSON output")
}

fn fill_device_id_from_device(val: &mut Value) {
    match val {
        Value::Object(map) => {
            let missing = map
                .get("device_id")
                .and_then(|v| v.as_str())
                .map(|s| s.is_empty())
                .unwrap_or(true);
            if missing {
                if let Some(dev) = map.get("device") {
                    let id = match dev {
                        Value::String(s) => Some(s.clone()),
                        Value::Object(o) => o.get("id").and_then(|v| v.as_str()).map(str::to_owned),
                        _ => None,
                    };
                    if let Some(id) = id {
                        map.insert("device_id".to_string(), Value::String(id));
                    }
                }
            }
            if let Some(Value::String(s)) = map.get("active_job").cloned() {
                if map.get("current_job").is_none() {
                    map.insert("current_job".to_string(), Value::String(s));
                }
                map.remove("active_job");
            }
        }
        Value::Array(items) => {
            for item in items {
                fill_device_id_from_device(item);
            }
        }
        _ => {}
    }
}

fn normalized_one(mut v: Value) -> Value {
    fill_device_id_from_device(&mut v);
    v
}

fn normalized_list(arr: &Value) -> Value {
    match arr {
        Value::Array(items) => Value::Array(items.iter().cloned().map(normalized_one).collect()),
        other => other.clone(),
    }
}

pub(crate) fn decode_gpus(val: &Value) -> Result<Vec<Gpu>> {
    if let Some(arr) = val.get("gpus") {
        return serde_json::from_value::<Vec<Gpu>>(normalized_list(arr))
            .context("decoding GPUs list from response");
    }
    if let Some(data) = val.get("data") {
        if let Some(arr) = data.get("gpus") {
            return serde_json::from_value::<Vec<Gpu>>(normalized_list(arr))
                .context("decoding GPUs list from data envelope");
        }
        if data.is_array() {
            return serde_json::from_value::<Vec<Gpu>>(normalized_list(data))
                .context("decoding GPUs array from data envelope");
        }
    }
    if val.is_array() {
        return serde_json::from_value::<Vec<Gpu>>(normalized_list(val))
            .context("decoding GPUs array");
    }
    Ok(Vec::new())
}

pub(crate) fn decode_gpu(val: &Value) -> Result<Gpu> {
    if let Some(obj) = val.get("gpu").filter(|v| v.is_object()) {
        return serde_json::from_value::<Gpu>(normalized_one(obj.clone()))
            .context("decoding GPU record");
    }
    if let Some(data) = val.get("data") {
        if let Some(obj) = data.get("gpu").filter(|v| v.is_object()) {
            return serde_json::from_value::<Gpu>(normalized_one(obj.clone()))
                .context("decoding GPU record from data envelope");
        }
        if data.is_object() {
            return serde_json::from_value::<Gpu>(normalized_one(data.clone()))
                .context("decoding GPU record from data envelope");
        }
    }
    serde_json::from_value::<Gpu>(normalized_one(val.clone())).context("decoding GPU record")
}

pub(crate) fn decode_queue(val: &Value) -> Result<Vec<GpuJob>> {
    for key in ["queue", "jobs", "items"] {
        if let Some(arr) = val.get(key) {
            return serde_json::from_value::<Vec<GpuJob>>(arr.clone())
                .context("decoding GPU queue from response");
        }
    }
    if let Some(data) = val.get("data") {
        for key in ["queue", "jobs", "items"] {
            if let Some(arr) = data.get(key) {
                return serde_json::from_value::<Vec<GpuJob>>(arr.clone())
                    .context("decoding GPU queue from data envelope");
            }
        }
        if data.is_array() {
            return serde_json::from_value::<Vec<GpuJob>>(data.clone())
                .context("decoding GPU queue array from data envelope");
        }
    }
    if val.is_array() {
        return serde_json::from_value::<Vec<GpuJob>>(val.clone())
            .context("decoding GPU queue array");
    }
    Ok(Vec::new())
}

pub(crate) async fn fetch_gpus(
    seam: &Seam,
    device: Option<&str>,
    backend: Option<GpuBackend>,
    idle: bool,
    min_memory_gb: Option<f64>,
) -> Result<(Value, Vec<Gpu>)> {
    let query = list_query(device, backend, idle, min_memory_gb);
    let val = seam
        .send_json(Method::GET, "/v1/gpus", &query, None, "list GPUs")
        .await?;
    let gpus = decode_gpus(&val)?;
    Ok((val, gpus))
}

pub(crate) async fn fetch_gpu(seam: &Seam, gpu_id: &str) -> Result<(Value, Gpu)> {
    let path = gpu_path(gpu_id)?;
    let val = seam
        .send_json(Method::GET, &path, &[], None, "show GPU")
        .await?;
    let gpu = decode_gpu(&val)?;
    Ok((val, gpu))
}

#[cfg(test)]
pub(crate) async fn fetch_queue(
    seam: &Seam,
    gpu: Option<&str>,
    device: Option<&str>,
    status: Option<GpuQueueStatus>,
) -> Result<(Value, Vec<GpuJob>)> {
    fetch_queue_with_lineage(seam, gpu, device, status, &GpuLineage::default()).await
}

pub(crate) async fn fetch_queue_with_lineage(
    seam: &Seam,
    gpu: Option<&str>,
    device: Option<&str>,
    status: Option<GpuQueueStatus>,
    lineage: &GpuLineage,
) -> Result<(Value, Vec<GpuJob>)> {
    let query = queue_query_with_lineage(gpu, device, status, lineage);
    let val = seam
        .send_json(Method::GET, "/v1/gpus/queue", &query, None, "list GPU queue")
        .await?;
    let jobs = decode_queue(&val)?;
    Ok((val, jobs))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn submit_run(
    seam: &Seam,
    gpu: Option<&str>,
    backend: Option<GpuBackend>,
    memory_gb: Option<f64>,
    when_idle: bool,
    act_type: Option<&str>,
    command: &[String],
) -> Result<Value> {
    submit_run_with_lineage(
        seam,
        gpu,
        backend,
        memory_gb,
        when_idle,
        act_type,
        &GpuLineage::default(),
        command,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn submit_run_with_lineage(
    seam: &Seam,
    gpu: Option<&str>,
    backend: Option<GpuBackend>,
    memory_gb: Option<f64>,
    when_idle: bool,
    act_type: Option<&str>,
    lineage: &GpuLineage,
    command: &[String],
) -> Result<Value> {
    let path = run_path(gpu);
    let body = build_run_body_with_lineage(
        gpu,
        backend,
        memory_gb,
        when_idle,
        act_type,
        lineage,
        command,
    )?;
    seam.send_json(Method::POST, &path, &[], Some(body), "run GPU workload")
        .await
}

pub(crate) async fn cancel_job(seam: &Seam, job_id: &str) -> Result<Value> {
    let path = cancel_path(job_id)?;
    seam.send_json(Method::DELETE, &path, &[], None, "cancel GPU workload")
        .await
}

async fn list(
    cfg: &mut Config,
    device: Option<&str>,
    backend: Option<GpuBackend>,
    idle: bool,
    min_memory_gb: Option<f64>,
    prefer_cached: bool,
    as_json: bool,
) -> Result<()> {
    let query = list_query(device, backend, idle, min_memory_gb);
    let dx = crate::dx_cache::DxCache::default_dir();
    let key = cache::gpu_list_cache_key(cfg, &query);
    let res = match prefer_cached
        .then(|| cache::read_cached_gpus(&dx, &key))
        .flatten()
    {
        Some(hit) => hit,
        None => {
            let seam = open(cfg).await?;
            cache::fetch_gpus_cached(
                &seam, &dx, &key, device, backend, idle, min_memory_gb, false,
            )
            .await?
        }
    };
    if let (Some(reason), Some(age)) = (&res.fallback_reason, res.cached_age_secs) {
        crate::warn(&format!(
            "API temporarily unreachable ({reason}) — showing last-known GPU inventory (cached {} ago)",
            crate::dx_cache::format_age(age)
        ));
    }
    if as_json {
        println!("{}", format_json(&res.raw)?);
        return Ok(());
    }
    print!("{}", render_gpus_table(&res.gpus));
    if res.fallback_reason.is_none() {
        if let Some(age) = res.cached_age_secs {
            eprintln!(
                "{}",
                format!("(cached {} ago)", crate::dx_cache::format_age(age)).dimmed()
            );
        }
    }
    Ok(())
}

async fn show(cfg: &mut Config, gpu_id: &str, as_json: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let (val, gpu) = fetch_gpu(&seam, gpu_id).await?;
    if as_json {
        println!("{}", format_json(&val)?);
        return Ok(());
    }
    print!("{}", render_gpu_detail(&gpu));
    Ok(())
}

async fn queue(
    cfg: &mut Config,
    gpu: Option<&str>,
    device: Option<&str>,
    status: Option<GpuQueueStatus>,
    lineage: &GpuLineage,
    as_json: bool,
) -> Result<()> {
    let seam = open(cfg).await?;
    let (val, jobs) = fetch_queue_with_lineage(&seam, gpu, device, status, lineage).await?;
    if as_json {
        println!("{}", format_json(&val)?);
        return Ok(());
    }
    print!("{}", render_queue_table(&jobs));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_job(
    cfg: &mut Config,
    gpu: Option<&str>,
    backend: Option<GpuBackend>,
    memory_gb: Option<f64>,
    when_idle: bool,
    act_type: Option<&str>,
    lineage: &GpuLineage,
    command: &[String],
    as_json: bool,
) -> Result<()> {
    let seam = open(cfg).await?;
    let val = submit_run_with_lineage(
        &seam, gpu, backend, memory_gb, when_idle, act_type, lineage, command,
    )
    .await?;
    if as_json {
        println!("{}", format_json(&val)?);
        return Ok(());
    }
    print!("{}", render_run_result(&val));
    Ok(())
}

async fn cancel(cfg: &mut Config, job_id: &str, as_json: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let val = cancel_job(&seam, job_id).await?;
    if as_json {
        println!("{}", format_json(&val)?);
        return Ok(());
    }
    print!("{}", render_cancel_result(job_id, &val));
    Ok(())
}

pub(crate) fn render_gpus_table(gpus: &[Gpu]) -> String {
    if gpus.is_empty() {
        return "no GPUs found — run `hanzo link` on a GPU host or check `hanzo machines`\n"
            .to_string();
    }
    let mut out = String::new();
    for g in gpus {
        let status = g.effective_status();
        let dot = match status {
            "idle" | "online" | "available" => "●".green().to_string(),
            "busy" | "running" => "◐".yellow().to_string(),
            _ => "○".dimmed().to_string(),
        };
        let device = if !g.device_name.is_empty() {
            g.device_name.as_str()
        } else if !g.device_id.is_empty() {
            g.device_id.as_str()
        } else {
            "-"
        };
        let backend = if g.backend.is_empty() {
            "-"
        } else {
            g.backend.as_str()
        };
        let name = if g.name.is_empty() { "-" } else { g.name.as_str() };
        let mem = g
            .effective_memory_gb()
            .map(machines::memory)
            .unwrap_or_else(|| "-".to_string());
        let util = g
            .utilization_pct
            .map(|u| format!("{u:.0}%"))
            .unwrap_or_else(|| "-".to_string());
        let job = g
            .current_job
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|j| format!("  job={j}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "{dot} {:<16}  {:<14}  {:<8}  {:<6}  {:<8}  {:<5}  {}{}\n",
            g.id, device, status, backend, mem, util, name, job
        ));
    }
    out
}

pub(crate) fn render_gpu_detail(g: &Gpu) -> String {
    let mut out = String::new();
    out.push_str(&format!("GPU:         {}\n", g.id.bold()));
    if !g.name.is_empty() {
        out.push_str(&format!("Model:       {}\n", g.name));
    }
    if !g.device_id.is_empty() || !g.device_name.is_empty() {
        let label = match (g.device_name.as_str(), g.device_id.as_str()) {
            ("", id) => id.to_string(),
            (name, "") => name.to_string(),
            (name, id) if name == id => name.to_string(),
            (name, id) => format!("{name} ({id})"),
        };
        out.push_str(&format!("Device:      {label}\n"));
    }
    if !g.backend.is_empty() {
        out.push_str(&format!("Backend:     {}\n", g.backend));
    }
    out.push_str(&format!("Status:      {}\n", g.effective_status()));
    if let Some(mem) = g.effective_memory_gb() {
        let used = g
            .memory_used_gb
            .map(|u| format!(" ({} used)", machines::memory(u)))
            .unwrap_or_default();
        out.push_str(&format!("Memory:      {}{used}\n", machines::memory(mem)));
    }
    if let Some(util) = g.utilization_pct {
        out.push_str(&format!("Utilization: {util:.0}%\n"));
    }
    if let Some(job) = g
        .current_job
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("Current job: {job}\n"));
    }
    if let Some(ref active) = g.active_job {
        if !active.zoo_family.trim().is_empty() {
            out.push_str(&format!("Zoo family:  {}\n", active.zoo_family.trim()));
        }
        if !active.lineage_id.trim().is_empty() {
            out.push_str(&format!("Lineage:     {}\n", active.lineage_id.trim()));
        }
        if !active.experiment_id.trim().is_empty() {
            out.push_str(&format!("Experiment:  {}\n", active.experiment_id.trim()));
        }
        if !active.worker.trim().is_empty() {
            out.push_str(&format!("Worker:      {}\n", active.worker.trim()));
        }
        if let Some(prog) = active.effective_progress() {
            let summary = prog.summary();
            if !summary.is_empty() {
                out.push_str(&format!("Progress:    {summary}\n"));
            }
        }
    }
    if !g.last_seen.is_empty() {
        out.push_str(&format!("Last seen:   {}\n", g.last_seen));
    }
    out
}

pub(crate) fn render_queue_table(jobs: &[GpuJob]) -> String {
    if jobs.is_empty() {
        return "GPU queue is empty\n".to_string();
    }
    let mut out = String::new();
    for j in jobs {
        let status = if j.status.is_empty() {
            "queued"
        } else {
            j.status.as_str()
        };
        let dot = match status {
            "running" => "●".green().to_string(),
            "queued" | "pending" => "◐".yellow().to_string(),
            _ => "○".dimmed().to_string(),
        };
        let target = if !j.gpu.is_empty() {
            j.gpu.as_str()
        } else if !j.device.is_empty() {
            j.device.as_str()
        } else {
            "any"
        };
        let kind = if j.job_type.is_empty() {
            "-"
        } else {
            j.job_type.as_str()
        };
        let cmd = if !j.command.is_empty() {
            j.command.join(" ")
        } else if !j.label.trim().is_empty() {
            j.label.trim().to_string()
        } else {
            "-".to_string()
        };
        let mut meta = Vec::new();
        if !j.zoo_family.trim().is_empty() {
            meta.push(format!("family={}", j.zoo_family.trim()));
        }
        if !j.lineage_id.trim().is_empty() {
            meta.push(format!("lineage={}", j.lineage_id.trim()));
        }
        if !j.experiment_id.trim().is_empty() {
            meta.push(format!("exp={}", j.experiment_id.trim()));
        }
        if !j.worker.trim().is_empty() {
            meta.push(format!("worker={}", j.worker.trim()));
        }
        if let Some(prog) = j.effective_progress() {
            let summary = prog.summary();
            if !summary.is_empty() {
                meta.push(format!("progress={summary}"));
            }
        }
        let suffix = if meta.is_empty() {
            String::new()
        } else {
            format!("  [{}]", meta.join(" "))
        };
        out.push_str(&format!(
            "{dot} {:<18}  {:<9}  {:<14}  {:<14}  {}{suffix}\n",
            j.id, status, target, kind, cmd
        ));
    }
    out
}

pub(crate) fn render_run_result(val: &Value) -> String {
    let data = val.get("data").filter(|d| d.is_object()).unwrap_or(val);
    let id = data
        .get("id")
        .or_else(|| data.get("job_id"))
        .and_then(Value::as_str)
        .unwrap_or("submitted");
    let status = data
        .get("status")
        .or_else(|| data.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("queued");
    let gpu = data
        .get("gpu")
        .or_else(|| data.get("gpu_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let mut out = format!("{} GPU job {} ({})", "✓".green(), id.bold(), status);
    if let Some(g) = gpu {
        out.push_str(&format!(" on {g}"));
    }
    out.push('\n');
    out
}

pub(crate) fn render_cancel_result(job_id: &str, val: &Value) -> String {
    let data = val.get("data").filter(|d| d.is_object()).unwrap_or(val);
    let status = data
        .get("status")
        .or_else(|| data.get("state"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    match status {
        Some(st) => format!(
            "{} cancelled GPU job {} ({st})\n",
            "✓".green(),
            job_id.trim().bold()
        ),
        None => format!("{} cancelled GPU job {}\n", "✓".green(), job_id.trim().bold()),
    }
}

#[cfg(test)]
mod tests;
