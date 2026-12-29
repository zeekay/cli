//! `hanzo science` — unified Hanzo Science CLI backed by `/v1/science`
//! with graceful fallback to `/v1/research` and `/v1/benchmark`.
//!
//! Enforces epistemic discipline client-side and server-side:
//! - Distinct `study_id` and `benchmark_id` (never conflating both from study)
//! - Explicit `StudyMode` enum (`exploratory`, `confirmatory`, `replication`, `qualification`, `monitoring`)
//! - Pre-registration of expected runs before Factory dispatch
//! - Fail-closed qualification review and public publication gates

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use clap::{Args, Subcommand};
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

use crate::commands::product::{enc, HttpStatusError, Seam};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;
use crate::runtime::{self, ExecFlags, ExecTarget, PlacementMode};

pub const STUDY_MODES: &[&str] = &[
    "exploratory",
    "confirmatory",
    "replication",
    "qualification",
    "monitoring",
];

pub const DISPATCH_KINDS: &[&str] = &["build", "test", "train", "bench"];
pub const GPU_BACKENDS: &[&str] = &["CUDA", "METAL", "ROCM", "VULKAN", "CPU"];

fn parse_non_empty_idempotency_key(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("idempotency_key must not be empty".to_string());
    }
    Ok(trimmed.to_owned())
}

fn parse_positive_usize(raw: &str) -> std::result::Result<usize, String> {
    let n: usize = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid positive integer {raw:?}"))?;
    if n == 0 {
        return Err("limit must be >= 1".to_string());
    }
    Ok(n)
}

fn parse_backend_name(raw: &str) -> std::result::Result<String, String> {
    let upper = raw.trim().to_ascii_uppercase();
    if GPU_BACKENDS.contains(&upper.as_str()) {
        Ok(upper)
    } else {
        Err(format!(
            "invalid backend {raw:?}; must be one of: {}",
            GPU_BACKENDS.join(", ")
        ))
    }
}

fn parse_positive_f64(raw: &str) -> std::result::Result<f64, String> {
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid positive number {raw:?}"))?;
    if !v.is_finite() || v <= 0.0 {
        return Err("min_memory_gb must be > 0".to_string());
    }
    Ok(v)
}

#[derive(Args, Debug, Clone)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ScienceArgs {
    #[command(subcommand)]
    pub command: Option<ScienceCommand>,

    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

const DEFAULT_JOBS_NAMESPACE: &str = "runs";
const DEFAULT_ACTIVITY_TYPE: &str = "research.bench";
const DEFAULT_JOBS_LIMIT: usize = 20;
const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 600;
const MAX_IDEMPOTENT_SLOTS: usize = 64;
const MACHINES_PATH: &str = "/v1/devices";
const AGENT_TARGETS_PATH: &str = "/v1/agent/targets";
const FLOW_EVENTS_PATH: &str = "/v1/flow/events";
const ONLINE_MACHINE_STATES: &[&str] = &["online", "ready", "idle", "busy", "running", "active"];
const TERMINAL_ACTIVITY_STATES: &[&str] = &[
    "ACTIVITY_TASK_STATE_COMPLETED",
    "ACTIVITY_TASK_STATE_FAILED",
    "ACTIVITY_TASK_STATE_CANCELED",
    "ACTIVITY_TASK_STATE_TIMED_OUT",
];
const TERMINAL_SSE_EVENTS: &[&str] = &[
    "activity.completed",
    "activity.failed",
    "activity.canceled",
    "activity.timedout",
];
const VOLATILE_DEDUP_KEYS: &[&str] = &[
    "_attempt",
    "_dedup_key",
    "submitted_at",
    "created_at",
    "request_id",
    "requestId",
    "trace_id",
    "traceId",
    "client_wait_timeout_seconds",
    "nonce",
];
const GPU_BUSY_GATES: &[&str] = &["gpu_utilization_high", "local_gpu_lock_held"];

#[derive(Args, Debug, Clone, Default)]
pub struct ProgramListArgs {
    /// Maximum number of programs to return (must be > 0)
    #[arg(long, value_parser = parse_positive_usize)]
    pub limit: Option<usize>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct StudyListArgs {
    #[arg(long)]
    pub id: Option<String>,
    #[arg(long)]
    pub program: Option<String>,
    /// Maximum number of studies to return (must be > 0)
    #[arg(long, value_parser = parse_positive_usize)]
    pub limit: Option<usize>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct HypothesisListArgs {
    /// Maximum number of hypotheses to return (must be > 0)
    #[arg(long, value_parser = parse_positive_usize)]
    pub limit: Option<usize>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct RunListArgs {
    #[arg(long)]
    pub study: Option<String>,
    #[arg(long)]
    pub benchmark: Option<String>,
    #[arg(long)]
    pub candidate: Option<String>,
    #[arg(long = "agent-model")]
    pub agent_model: Option<String>,
    #[arg(long = "agent-harness")]
    pub agent_harness: Option<String>,
    #[arg(long = "mcp-client")]
    pub mcp_client: Option<String>,
    #[arg(long = "experiment-group")]
    pub experiment_group: Option<String>,
    /// Maximum number of runs to return (must be > 0)
    #[arg(long, value_parser = parse_positive_usize)]
    pub limit: Option<usize>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct JobsListArgs {
    /// Workflow namespace (defaults to `runs`)
    #[arg(long, default_value = DEFAULT_JOBS_NAMESPACE)]
    pub namespace: String,
    /// Show only non-terminal (queued/running) jobs
    #[arg(long)]
    pub active: bool,
    /// Filter by target machine ID (e.g. `dgx`)
    #[arg(long)]
    pub target: Option<String>,
    /// Maximum number of jobs to return (must be > 0)
    #[arg(long, value_parser = parse_positive_usize)]
    pub limit: Option<usize>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct MachinesArgs {
    /// Exclude machines currently reporting busy
    #[arg(long = "exclude-busy")]
    pub exclude_busy: bool,
    /// Include offline machines
    #[arg(long = "include-offline")]
    pub include_offline: bool,
    /// Filter by worker capability (e.g. `research.bench`, `research.train`)
    #[arg(long)]
    pub capability: Option<String>,
    /// Filter by execution backend (`CUDA`, `ROCM`, `METAL`, `VULKAN`, `CPU`)
    #[arg(long)]
    pub backend: Option<String>,
    /// Maximum number of machines to return (must be > 0)
    #[arg(long, value_parser = parse_positive_usize)]
    pub limit: Option<usize>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone, Default)]
#[command(args_conflicts_with_subcommands = true)]
pub struct JobsArgs {
    #[command(subcommand)]
    pub action: Option<JobsAction>,
    #[command(flatten)]
    pub list: JobsListArgs,
}

#[derive(Args, Debug, Clone)]
pub struct StatusArgs {
    /// Run, study, or workflow job ID (omit to show live fleet & scientist status)
    pub id: Option<String>,
    /// Optional workflow run ID when resolving a job
    #[arg(long = "run-id")]
    pub run_id: Option<String>,
    /// Workflow namespace when resolving a job (defaults to `runs`)
    #[arg(long, default_value = DEFAULT_JOBS_NAMESPACE)]
    pub namespace: String,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct LedgerArgs {
    /// Maximum number of records to return (must be > 0)
    #[arg(long, value_parser = parse_positive_usize)]
    pub limit: Option<usize>,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CancelArgs {
    /// Dispatched job ID to cancel
    pub id: String,
    /// Emit raw JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ScienceCommand {
    /// Live fleet GPU workers, active scientist agents, GPU queue, and attribution health
    Who(crate::commands::science_who::WhoArgs),
    /// List Hanzo Science research programs (`GET /v1/science/programs`)
    Programs(ProgramListArgs),
    /// List recorded studies (`GET /v1/science/studies`)
    Studies(StudyListArgs),
    /// List pre-registered falsifiable hypotheses (`GET /v1/science/hypotheses`)
    Hypotheses(HypothesisListArgs),
    /// Inspect or validate the HIP-1400/Science epistemic protocol contract
    Protocol {
        #[command(subcommand)]
        action: Option<ProtocolAction>,
        #[arg(long)]
        json: bool,
    },
    /// List recorded benchmark runs (`GET /v1/science/runs`)
    Runs(RunListArgs),
    /// Discover linked compute machines (`/v1/devices`)
    Machines(MachinesArgs),
    /// List queued or running Science jobs, or cancel one with `jobs cancel ID` (`/v1/workflow/namespaces/<ns>/activities`)
    Jobs(JobsArgs),
    /// What an ID is: a run, a study or a job, and its record (resolves run -> study -> job)
    Status(StatusArgs),
    /// The evidence ledger (`GET /v1/research/evidence`)
    Ledger(LedgerArgs),
    /// Start, pre-register, or dispatch a science run (`hanzo science run <target>`)
    Run(Box<RunCreateArgs>),
    /// Dispatch a managed Science job (`/v1/workflow/namespaces/<ns>/activities` or `/v1/research/dispatch`)
    Dispatch(Box<DispatchJobArgs>),
    /// Cancel a dispatched Science job (`POST /v1/research/dispatch/{id}/cancel`)
    Cancel(CancelArgs),
    /// Compare two models/runs with paired McNemar & Wilson 95% CI (`/v1/science/compare`)
    Compare {
        /// Baseline model or run ID
        a: Option<String>,
        /// Candidate model or run ID
        b: Option<String>,
        #[arg(long)]
        study: Option<String>,
        #[arg(long)]
        baseline: Option<String>,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        benchmark: Option<String>,
        #[arg(long = "model-a")]
        model_a: Option<String>,
        #[arg(long = "model-b")]
        model_b: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Render frontier gap vs SOTA across canonical benchmarks from `/v1/research/runs`
    Frontier(crate::commands::science_highlevel::FrontierArgs),
    /// Render N-dimensional capability radar breakdown and dataset coverage from `/v1/research/runs`
    Radar(crate::commands::science_highlevel::RadarArgs),
    /// Generate provenance-pinned scientific report with qualification tier, Wilson CI, and retracted exclusion
    Report(crate::commands::science_highlevel::ReportArgs),
    /// Fetch pinned provenance from `/v1/research/runs/{id}` and replay with exact verification
    Reproduce(Box<crate::commands::science_highlevel::ReproduceArgs>),
    /// Fail-closed candidate promotion gate (`qualified_verified`, provenance verified, zero protected regression)
    Promote(crate::commands::science_highlevel::PromoteArgs),
    /// Correlate and rank agent models & harnesses head-to-head (`GET /v1/science/correlate`, fallback `/v1/research/correlate`)
    Correlate {
        #[arg(long = "experiment-group")]
        experiment_group: Option<String>,
        #[arg(long)]
        benchmark: Option<String>,
        #[arg(long)]
        study: Option<String>,
        #[arg(long)]
        metric: Option<String>,
        #[arg(long = "agent-model")]
        agent_model: Option<String>,
        #[arg(long = "agent-harness")]
        agent_harness: Option<String>,
        #[arg(long = "mcp-client")]
        mcp_client: Option<String>,
        #[arg(long = "baseline-model")]
        baseline_model: Option<String>,
        #[arg(long = "baseline-harness")]
        baseline_harness: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Record an independent replication against a ResearchClaim (`POST /v1/research/claims/{id}/replicate`)
    Replicate {
        /// Claim ID (`sha256:...`) to replicate
        #[arg(long = "claim")]
        claim_id: String,
        /// Independent supporting run ID
        #[arg(long = "run")]
        run_id: String,
        /// Measured replication value
        #[arg(long)]
        value: f64,
        /// Whether the independent replication agrees with the claim
        #[arg(long, default_value_t = true)]
        agreed: bool,
        #[arg(long)]
        json: bool,
    },
    /// Fail-closed qualification review reconciling expected benchmarks (`POST /v1/science/review`)
    Review {
        #[arg(long)]
        study: String,
        #[arg(long)]
        candidate: String,
        /// Comma-separated required benchmark IDs (all must be complete and distinct from study_id)
        #[arg(long = "benchmarks", value_delimiter = ',')]
        benchmarks: Vec<String>,
        #[arg(long, default_value = "qualification")]
        mode: String,
        /// Optional action when review passes: `qualify` or `promote`
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Publish a verified complete run via `/v1/science/publish` (fallback `/v1/research/grants`)
    Publish {
        #[arg(long)]
        study: Option<String>,
        #[arg(long)]
        run: String,
        #[arg(long, default_value = "private")]
        visibility: String,
        #[arg(long)]
        publishable: bool,
        #[arg(long)]
        json: bool,
    },
    /// 6-checkpoint improvement curve, matched 4-suite evaluator, and native ZAP v2 orchestration
    Curve(crate::commands::science_curve::CurveArgs),
    /// Emit a live agent heartbeat (`POST /v1/zoo/agents/heartbeat`, `--done` -> `DELETE /v1/zoo/agents/<id>`)
    Heartbeat(Box<crate::commands::science_fleet::HeartbeatArgs>),
    /// Show the live Zoo Science agent fleet table and active collision/stale alerts (`GET /v1/zoo/fleet`)
    Fleet(crate::commands::science_fleet::FleetArgs),
    /// Recorded research artifacts (`artifacts get <sha256>`)
    Artifacts {
        #[command(subcommand)]
        command: ArtifactsCommand,
    },
    /// Run Hanzo Gen evals (`eval run|results|suites|wedge`), or verify a model locally (`eval zen7`)
    #[command(args_conflicts_with_subcommands = true)]
    Eval(Box<crate::commands::eval::EvalArgs>),
    /// Run a Pure-Rust Frontier Wedge evaluator (`omniscience`, `gdp-pdf-mirror`, `terminal-bench`)
    #[command(disable_help_flag = true)]
    Wedge {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// HIP-0311 HII v1.0, SEI v1.0, and RSI-I v1.0 scoring, ledger recording, verification, and leaderboard export
    #[command(disable_help_flag = true)]
    Index {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// 12-gate pure-Rust model qualification suite (`run-suite`, `run-gate`, `check-release`, `stamp-base`, `stamp-provenance`)
    #[command(disable_help_flag = true)]
    Gate {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run or queue an evolutionary optimization loop (`runs`)
    Evolve(Box<EvolveArgs>),
    #[command(external_subcommand)]
    Other(Vec<String>),
}

#[derive(Subcommand, Debug, Clone)]
pub enum ArtifactsCommand {
    /// Write one recorded artifact's bytes, exactly, to stdout or a file (`GET /v1/research/artifacts/{sha256}`)
    Get {
        /// Content hash, `sha256:<hex>` or bare hex
        sha256: String,
        /// Write to this file instead of stdout
        #[arg(long, value_name = "FILE")]
        out: Option<std::path::PathBuf>,
    },
}

// Each verb with fields is its own `Args`: clap builds the whole command tree in one call
// chain, and in a debug build every inline field of an enum lengthens that frame; the
// default 2 MiB test stack has room for little of it.

#[derive(Subcommand, Debug, Clone)]
pub enum ProtocolAction {
    /// Show the HIP-1400/Science conformance manifest
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Validate a (study_id, benchmark_id, mode) tuple locally
    Validate {
        #[arg(long)]
        study: String,
        #[arg(long)]
        benchmark: String,
        #[arg(long, default_value = "confirmatory")]
        mode: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum JobsAction {
    /// Cancel a queued or running job by ID
    Cancel {
        /// Job / activity ID
        id: String,
        /// Optional workflow run ID (resolved from the queue when omitted)
        #[arg(long = "run-id")]
        run_id: Option<String>,
        /// Audit reason recorded on cancellation
        #[arg(long)]
        reason: Option<String>,
        /// Workflow namespace (defaults to `runs`)
        #[arg(long, default_value = DEFAULT_JOBS_NAMESPACE)]
        namespace: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug, Clone, Default)]
pub struct EvolveArgs {
    /// Target model, checkpoint, or genome identifier (e.g. `zen7`)
    #[arg(id = "evolve_model", value_name = "MODEL")]
    pub target: Option<String>,
    /// Target optimization dimensions (comma-separated, e.g. `math,code`; required, fails closed if empty)
    #[arg(long = "target", value_delimiter = ',')]
    pub target_dims: Vec<String>,
    /// Protected dimensions enforced with zero-regression gate (comma-separated, e.g. `safety,reasoning`)
    #[arg(long = "protect", value_delimiter = ',')]
    pub protect_dims: Vec<String>,
    /// Science study ID to associate with the evolutionary loop
    #[arg(long)]
    pub study: Option<String>,
    /// Benchmark or fitness suite identifier
    #[arg(long)]
    pub benchmark: Option<String>,
    /// Maximum evolutionary generations
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..))]
    pub generations: u32,
    /// Population size per generation
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..))]
    pub population: u32,
    /// Unified execution, resource, and placement flags
    #[command(flatten)]
    pub exec: ExecFlags,
}

#[derive(Args, Debug, Clone)]
pub struct RunCreateArgs {
    /// Target experiment, benchmark, or program to run (e.g. `satori`, `zen7`)
    #[arg(id = "run_target", value_name = "TARGET")]
    pub target: Option<String>,
    #[arg(long)]
    pub id: Option<String>,
    #[arg(long)]
    pub study: Option<String>,
    #[arg(long)]
    pub benchmark: Option<String>,
    #[arg(long)]
    pub candidate: Option<String>,
    #[arg(long, default_value = "confirmatory")]
    pub mode: String,
    #[arg(long, default_value = "all")]
    pub split: String,
    #[arg(long = "questions", default_value_t = 0)]
    pub expected_questions: i64,
    #[arg(long, default_value_t = 0)]
    pub answered: i64,
    #[arg(long = "agent-model")]
    pub agent_model: Option<String>,
    #[arg(long = "agent-harness")]
    pub agent_harness: Option<String>,
    #[arg(long = "mcp-client")]
    pub mcp_client: Option<String>,
    #[arg(long = "experiment-group")]
    pub experiment_group: Option<String>,
    /// Retry a previously dispatched run with a fresh idempotency key
    #[arg(long)]
    pub retry: bool,
    /// Queue execution on Factory (/v1/task) or confined /v1/research/dispatch
    #[arg(long)]
    pub dispatch: bool,
    /// Managed dispatch job kind when dispatching under a confined credential (`build|test|train|bench`)
    #[arg(long, value_parser = ["build", "test", "train", "bench"])]
    pub kind: Option<String>,
    /// Repository for managed Science dispatch
    #[arg(long)]
    pub repo: Option<String>,
    /// Git ref/branch/commit for managed Science dispatch
    #[arg(long = "ref")]
    pub git_ref: Option<String>,
    /// Budget cap in micro-USD for managed Science dispatch (must be > 0)
    #[arg(long = "budget-micro-usd", value_parser = clap::value_parser!(u64).range(1..))]
    pub budget_micro_usd: Option<u64>,
    /// Execution timeout in seconds for managed Science dispatch (must be > 0)
    #[arg(long = "timeout-seconds", value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout_seconds: Option<u64>,
    /// Client-supplied idempotency key for managed Science dispatch
    #[arg(long = "idempotency-key", value_parser = parse_non_empty_idempotency_key)]
    pub idempotency_key: Option<String>,
    #[arg(long)]
    pub pool: Option<String>,
    #[arg(long)]
    pub command: Option<String>,
    #[arg(long)]
    pub notes: Option<String>,
    /// Unified execution, resource, and placement flags
    #[command(flatten)]
    pub exec: ExecFlags,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ResolvedAgentAttribution {
    agent_model: Option<String>,
    agent_harness: Option<String>,
    mcp_client: String,
    experiment_group: Option<String>,
}

fn first_non_empty_env(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

fn infer_agent_harness_from_env() -> Option<String> {
    if let Some(h) = first_non_empty_env(&["HANZO_AGENT_HARNESS", "AGENT_HARNESS"]) {
        return Some(h);
    }
    for (env_key, canonical) in [
        ("CLAUDECODE", "claude-code"),
        ("CLAUDE_CODE_ENTRYPOINT", "claude-code"),
        ("CODEX_CI", "codex"),
        ("CODEX_THREAD_ID", "codex"),
        ("ANTIGRAVITY_AGENT", "antigravity"),
        ("ANTIGRAVITY_SESSION_ID", "antigravity"),
        ("OPENCODE", "opencode"),
        ("CURSOR_TRACE_ID", "cursor"),
    ] {
        if first_non_empty_env(&[env_key]).is_some() {
            return Some(canonical.to_string());
        }
    }
    None
}

fn infer_agent_model_from_env() -> Option<String> {
    first_non_empty_env(&[
        "HANZO_AGENT_MODEL",
        "AGENT_MODEL",
        "ANTHROPIC_MODEL",
        "OPENAI_MODEL",
    ])
}

fn resolve_agent_attribution(
    agent_model: Option<String>,
    agent_harness: Option<String>,
    mcp_client: Option<String>,
    experiment_group: Option<String>,
) -> ResolvedAgentAttribution {
    let model = non_empty_opt(agent_model).or_else(infer_agent_model_from_env);
    let harness = non_empty_opt(agent_harness).or_else(infer_agent_harness_from_env);
    let mcp = non_empty_opt(mcp_client)
        .or_else(|| first_non_empty_env(&["HANZO_MCP_CLIENT"]))
        .unwrap_or_else(|| format!("hanzo-cli@{}", env!("CARGO_PKG_VERSION")));
    let group = non_empty_opt(experiment_group)
        .or_else(|| first_non_empty_env(&["HANZO_EXPERIMENT_GROUP"]));
    ResolvedAgentAttribution {
        agent_model: model,
        agent_harness: harness,
        mcp_client: mcp,
        experiment_group: group,
    }
}

fn build_scientist_v1_by(
    agent_model: Option<&str>,
    agent_harness: Option<&str>,
    mcp_client: Option<&str>,
    experiment_group: Option<&str>,
) -> Option<String> {
    let model = agent_model.map(str::trim).filter(|s| !s.is_empty());
    let harness = agent_harness.map(str::trim).filter(|s| !s.is_empty());
    if model.is_none() && harness.is_none() {
        return None;
    }
    let agent_id = match (harness, model) {
        (Some(h), Some(m)) => format!("{h}:{m}"),
        (Some(h), None) => h.to_string(),
        (None, Some(m)) => format!("agent:{m}"),
        (None, None) => return None,
    };
    let mut obj = Map::new();
    obj.insert("schema".into(), json!("scientist/v1"));
    obj.insert("agent_id".into(), json!(agent_id));
    if let Some(m) = model {
        obj.insert("model".into(), json!(m));
        obj.insert("agent_model".into(), json!(m));
    }
    if let Some(h) = harness {
        obj.insert("harness".into(), json!(h));
        obj.insert("agent_harness".into(), json!(h));
    }
    if let Some(c) = mcp_client.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("mcp_client".into(), json!(c));
    }
    if let Some(g) = experiment_group.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("experiment_group".into(), json!(g));
    }
    if let Some(host) = first_non_empty_env(&["HOSTNAME"]) {
        obj.insert("machine".into(), json!(host));
    }
    Some(Value::Object(obj).to_string())
}

struct ScienceOperationRecord<'a> {
    run_id: &'a str,
    study_id: Option<&'a str>,
    benchmark_id: Option<&'a str>,
    candidate_id: Option<&'a str>,
    attr: &'a ResolvedAgentAttribution,
    kind: &'a str,
    surface: &'a str,
    status: &'a str,
    summary: Option<String>,
}

async fn record_science_operation_best_effort(seam: &Seam, rec: ScienceOperationRecord<'_>) {
    let rid = rec.run_id.trim();
    if rid.is_empty() {
        return;
    }
    let mut run_ref = Map::new();
    run_ref.insert("runId".into(), json!(rid));
    if let Some(s) = rec.study_id.map(str::trim).filter(|s| !s.is_empty()) {
        run_ref.insert("studyId".into(), json!(s));
    }
    if let Some(b) = rec.benchmark_id.map(str::trim).filter(|s| !s.is_empty()) {
        run_ref.insert("benchmarkId".into(), json!(b));
    }
    if let Some(c) = rec.candidate_id.map(str::trim).filter(|s| !s.is_empty()) {
        run_ref.insert("candidateId".into(), json!(c));
    }
    if let Some(ref m) = rec.attr.agent_model {
        run_ref.insert("agentModel".into(), json!(m));
    }
    if let Some(ref h) = rec.attr.agent_harness {
        run_ref.insert("agentHarness".into(), json!(h));
    }
    if !rec.attr.mcp_client.trim().is_empty() {
        run_ref.insert("mcpClient".into(), json!(rec.attr.mcp_client));
    }
    if let Some(ref g) = rec.attr.experiment_group {
        run_ref.insert("experimentGroup".into(), json!(g));
    }
    let mut body = Map::new();
    body.insert("kind".into(), json!(rec.kind));
    body.insert("surface".into(), json!(rec.surface));
    body.insert(
        "upstreamRef".into(),
        json!(format!("/v1/research/runs?id={rid}")),
    );
    body.insert("runRef".into(), Value::Object(run_ref));
    body.insert("status".into(), json!(rec.status));
    if let Some(sum) = rec.summary.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        body.insert("summary".into(), json!(sum));
    }
    let _ = seam
        .send_json(
            Method::POST,
            "/v1/science/operations",
            &[],
            Some(Value::Object(body)),
            "record science operation pointer",
        )
        .await;
}

#[derive(Args, Debug, Clone, Default)]
pub struct DispatchJobArgs {
    /// Workload kind (`build`, `test`, `train`, or `bench`) for `/v1/research/dispatch`
    #[arg(long, value_parser = ["build", "test", "train", "bench"])]
    pub kind: Option<String>,
    /// Target repository (e.g. `hanzoai/cli`) for `/v1/research/dispatch`
    #[arg(long)]
    pub repo: Option<String>,
    /// Git ref, branch, or commit SHA for `/v1/research/dispatch`
    #[arg(long = "ref")]
    pub git_ref: Option<String>,
    /// Command to execute inside the managed job
    #[arg(long)]
    pub command: Option<String>,
    /// Study ID to associate with this dispatch
    #[arg(long = "study")]
    pub study_id: Option<String>,
    /// Experiment ID to associate with this dispatch
    #[arg(long = "experiment")]
    pub experiment_id: Option<String>,
    /// Canonical Zoo model family (e.g. `zen6`, `zen7`, `kai`, `satori`)
    #[arg(long = "zoo-family")]
    pub zoo_family: Option<String>,
    /// Canonical Zoo top-level AI species (e.g. `zen`, `kai`, `satori`)
    #[arg(long)]
    pub species: Option<String>,
    /// Zoo model lineage or specimen ancestry ID
    #[arg(long = "lineage-id")]
    pub lineage_id: Option<String>,
    /// Preregistered Science hypothesis ID
    #[arg(long = "hypothesis-id")]
    pub hypothesis_id: Option<String>,
    /// Maximum budget in micro-USD (must be > 0)
    #[arg(long = "budget-micro-usd", value_parser = clap::value_parser!(u64).range(1..))]
    pub budget_micro_usd: Option<u64>,
    /// Maximum execution or wait timeout in seconds (must be > 0)
    #[arg(long = "timeout-seconds", value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout_seconds: Option<u64>,
    /// Client-supplied idempotency key to prevent duplicate job launches
    #[arg(long = "idempotency-key", value_parser = parse_non_empty_idempotency_key)]
    pub idempotency_key: Option<String>,
    /// Target cluster machine (`dgx`, `evo`, `isis`, `ra`, `van`, `any`, or comma-separated list)
    #[arg(long)]
    pub target: Option<String>,
    /// Required execution backend (`CUDA`, `METAL`, `ROCM`, `VULKAN`, `CPU`)
    #[arg(long, value_parser = parse_backend_name)]
    pub backend: Option<String>,
    /// Minimum machine memory in GiB for busy-aware GPU selection
    #[arg(long = "min-memory-gb", value_parser = parse_positive_f64)]
    pub min_memory_gb: Option<f64>,
    /// Fan out across all matching online cluster machines
    #[arg(long)]
    pub fanout: bool,
    /// Allow dispatching to machines currently reporting busy
    #[arg(long = "allow-when-busy")]
    pub allow_when_busy: bool,
    /// Maximum worker compute budget in seconds (must be > 0)
    #[arg(long = "max-compute-seconds", value_parser = clap::value_parser!(u64).range(1..))]
    pub max_compute_seconds: Option<u64>,
    /// Workflow activity type for shared GPU queue dispatch (defaults to `research.bench`)
    #[arg(long = "type")]
    pub activity_type: Option<String>,
    /// Workflow namespace for shared GPU queue dispatch (defaults to `runs`)
    #[arg(long)]
    pub namespace: Option<String>,
    /// Bypass duplicate detection and launch a fresh job
    #[arg(long = "force-new")]
    pub force_new: bool,
    /// Autonomous agent model driving this dispatch (e.g. `claude-opus-4-6`, `gpt-5.2`)
    #[arg(long = "agent-model")]
    pub agent_model: Option<String>,
    /// Agent harness name (e.g. `claude-code`, `codex`, `antigravity`, `hanzo-dev`)
    #[arg(long = "agent-harness")]
    pub agent_harness: Option<String>,
    /// MCP client identifier
    #[arg(long = "mcp-client")]
    pub mcp_client: Option<String>,
    /// Experiment cohort identifier for cross-agent comparison
    #[arg(long = "experiment-group")]
    pub experiment_group: Option<String>,
    /// Subscribe to live native binary ZAP v2 stream (`/v1/ws`) until terminal completion
    #[arg(long)]
    pub wait: bool,
    /// Unified execution, resource, and placement flags
    #[command(flatten)]
    pub exec: ExecFlags,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpuQueueDispatchOptions {
    pub command: String,
    pub target: Option<String>,
    pub backend: Option<String>,
    pub min_memory_gb: Option<f64>,
    pub fanout: bool,
    pub allow_when_busy: bool,
    pub max_compute_seconds: Option<u64>,
    pub activity_type: Option<String>,
    pub namespace: Option<String>,
    pub study_id: Option<String>,
    pub experiment_id: Option<String>,
    pub zoo_family: Option<String>,
    pub species: Option<String>,
    pub lineage_id: Option<String>,
    pub hypothesis_id: Option<String>,
    pub agent_model: Option<String>,
    pub agent_harness: Option<String>,
    pub mcp_client: Option<String>,
    pub experiment_group: Option<String>,
    pub idempotency_key: Option<String>,
    pub force_new: bool,
    pub dry_run: bool,
    pub wait: bool,
    pub wait_timeout_seconds: Option<u64>,
    pub reproducibility: Option<runtime::ReproducibilityPin>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResearchDispatchRequest {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub study_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experiment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zoo_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub species: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experiment_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResearchDispatchReceipt {
    pub id: String,
    pub scheduler_id: String,
    pub ledger_receipt_id: String,
    #[serde(default)]
    pub ledger_receipt_sha256: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub deduplicated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zoo_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub species: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Value>,
}

fn non_empty_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

impl DispatchJobArgs {
    /// Returns true when this invocation targets the shared cloud GPU queue
    /// (`/v1/workflow/namespaces/<ns>/activities`) instead of `/v1/research/dispatch`.
    pub fn uses_gpu_queue(&self) -> bool {
        let has_queue_flags = self.target.is_some()
            || self.backend.is_some()
            || self.min_memory_gb.is_some()
            || self.fanout
            || self.allow_when_busy
            || self.max_compute_seconds.is_some()
            || self.activity_type.is_some()
            || self.namespace.is_some()
            || self.force_new
            || self.wait
            || self.exec.has_placement_override();
        if has_queue_flags {
            return true;
        }
        self.repo.is_none() && self.kind.is_none()
    }

    pub fn into_gpu_queue_options(self) -> Result<GpuQueueDispatchOptions> {
        let command = self
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("--command is required for science dispatch"))?
            .to_string();
        let min_memory_gb = match self.min_memory_gb {
            Some(gb) => Some(gb),
            None => self.exec.vram_gib()?.map(|v| v as f64),
        };
        if let Some(gb) = min_memory_gb {
            if !gb.is_finite() || gb <= 0.0 {
                bail!("min_memory_gb must be > 0");
            }
        }
        let exec_timeout = self.exec.timeout_secs()?;
        let max_compute_seconds = self.max_compute_seconds.or(exec_timeout);
        if max_compute_seconds == Some(0) {
            bail!("max_compute_seconds must be > 0");
        }
        let backend = match non_empty_opt(self.backend) {
            Some(b) => Some(parse_backend_name(&b).map_err(|e| anyhow::anyhow!(e))?),
            None => None,
        };
        let target = non_empty_opt(self.target).or_else(|| match self.exec.effective_on() {
            ExecTarget::Node(n) => Some(n),
            ExecTarget::Auto | ExecTarget::Local | ExecTarget::Cloud => None,
        });
        let reproducibility = runtime::discover_cwd_project()
            .ok()
            .flatten()
            .and_then(|p| p.reproducibility_pin(self.exec.model.as_deref(), None));
        let attr = resolve_agent_attribution(
            self.agent_model,
            self.agent_harness,
            self.mcp_client,
            self.experiment_group,
        );
        Ok(GpuQueueDispatchOptions {
            command,
            target,
            backend,
            min_memory_gb,
            fanout: self.fanout,
            allow_when_busy: self.allow_when_busy,
            max_compute_seconds,
            activity_type: non_empty_opt(self.activity_type),
            namespace: non_empty_opt(self.namespace),
            study_id: non_empty_opt(self.study_id),
            experiment_id: non_empty_opt(self.experiment_id),
            zoo_family: non_empty_opt(self.zoo_family).map(|s| s.to_ascii_lowercase()),
            species: non_empty_opt(self.species).map(|s| s.to_ascii_lowercase()),
            lineage_id: non_empty_opt(self.lineage_id),
            hypothesis_id: non_empty_opt(self.hypothesis_id),
            agent_model: attr.agent_model,
            agent_harness: attr.agent_harness,
            mcp_client: Some(attr.mcp_client),
            experiment_group: attr.experiment_group,
            idempotency_key: non_empty_opt(self.idempotency_key),
            force_new: self.force_new,
            dry_run: self.exec.dry_run,
            wait: (self.wait || self.exec.watch) && !self.exec.detach,
            wait_timeout_seconds: self.timeout_seconds.or(exec_timeout),
            reproducibility,
        })
    }

    pub fn into_request(self) -> Result<ResearchDispatchRequest> {
        let kind = self
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("--kind is required (one of: {})", DISPATCH_KINDS.join(", "))
            })?
            .to_string();
        let command = self
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("--command is required for science dispatch"))?
            .to_string();
        let attr = resolve_agent_attribution(
            self.agent_model,
            self.agent_harness,
            self.mcp_client,
            self.experiment_group,
        );
        let by = build_scientist_v1_by(
            attr.agent_model.as_deref(),
            attr.agent_harness.as_deref(),
            Some(attr.mcp_client.as_str()),
            attr.experiment_group.as_deref(),
        );
        let req = ResearchDispatchRequest {
            kind,
            repo: non_empty_opt(self.repo),
            git_ref: non_empty_opt(self.git_ref),
            command,
            study_id: non_empty_opt(self.study_id),
            experiment_id: non_empty_opt(self.experiment_id),
            zoo_family: non_empty_opt(self.zoo_family).map(|s| s.to_ascii_lowercase()),
            species: non_empty_opt(self.species).map(|s| s.to_ascii_lowercase()),
            lineage_id: non_empty_opt(self.lineage_id),
            hypothesis_id: non_empty_opt(self.hypothesis_id),
            budget_micro_usd: self.budget_micro_usd.or(self.exec.budget_micro_usd()?),
            timeout_seconds: self.timeout_seconds.or(self.exec.timeout_secs()?),
            idempotency_key: non_empty_opt(self.idempotency_key),
            agent_model: attr.agent_model,
            agent_harness: attr.agent_harness,
            mcp_client: Some(attr.mcp_client),
            experiment_group: attr.experiment_group,
            by,
        };
        validate_dispatch_request(&req)?;
        Ok(req)
    }
}

pub fn validate_dispatch_request(req: &ResearchDispatchRequest) -> Result<()> {
    let kind = req.kind.trim();
    if !DISPATCH_KINDS.contains(&kind) {
        bail!(
            "invalid dispatch kind {kind:?}; must be one of: {}",
            DISPATCH_KINDS.join(", ")
        );
    }
    if req.command.trim().is_empty() {
        bail!("dispatch command must not be empty");
    }
    if req.budget_micro_usd == Some(0) {
        bail!("budget_micro_usd must be > 0");
    }
    if req.timeout_seconds == Some(0) {
        bail!("timeout_seconds must be > 0");
    }
    if let Some(key) = &req.idempotency_key {
        if key.trim().is_empty() {
            bail!("idempotency_key must not be empty");
        }
    }
    Ok(())
}

pub fn validate_dispatch_id(id: &str) -> Result<&str> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        bail!("invalid dispatch id {id:?}");
    }
    Ok(trimmed)
}

pub fn parse_dispatch_receipt(val: &Value) -> Result<ResearchDispatchReceipt> {
    let payload = val.get("data").filter(|v| v.is_object()).unwrap_or(val);
    let receipt: ResearchDispatchReceipt = serde_json::from_value(payload.clone())
        .context("invalid /v1/research/dispatch response")?;
    if receipt.id.trim().is_empty() {
        bail!("research dispatch failed closed: response missing dispatch id");
    }
    if receipt.scheduler_id.trim().is_empty() {
        bail!("research dispatch failed closed: response missing scheduler_id (job was not scheduled)");
    }
    if receipt.ledger_receipt_id.trim().is_empty() {
        bail!("research dispatch failed closed: response missing ledger_receipt_id (no Science Ledger receipt recorded)");
    }
    Ok(receipt)
}

/// Dispatch a narrowly authorized managed Science job through `POST /v1/research/dispatch`.
/// Always re-reads `HANZO_API_KEY_FILE` via `Seam::current_token()` (failing closed if
/// missing/empty) and never claims success without both `scheduler_id` and `ledger_receipt_id`.
pub(crate) async fn dispatch_research_job(
    seam: &Seam,
    req: &ResearchDispatchRequest,
) -> Result<ResearchDispatchReceipt> {
    validate_dispatch_request(req)?;
    let body = serde_json::to_value(req).context("serializing research dispatch request")?;
    let val = seam
        .send_json(
            Method::POST,
            "/v1/research/dispatch",
            &[],
            Some(body),
            "dispatch managed science job",
        )
        .await?;
    parse_dispatch_receipt(&val)
}

/// Cancel a dispatched Science job via `POST /v1/research/dispatch/{id}/cancel`.
pub(crate) async fn cancel_research_dispatch(seam: &Seam, id: &str) -> Result<Value> {
    let id = validate_dispatch_id(id)?;
    let path = format!("/v1/research/dispatch/{}/cancel", enc(id));
    seam.send_json(
        Method::POST,
        &path,
        &[],
        None,
        "cancel managed science dispatch",
    )
    .await
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalReviewIssue {
    pub benchmark_id: String,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalReviewVerdict {
    pub study_id: String,
    pub candidate_id: String,
    pub required_mode: String,
    pub passed: bool,
    pub matched_runs: Vec<String>,
    pub issues: Vec<LocalReviewIssue>,
}

/// Validates that `study_id` and `benchmark_id` are non-empty and strictly distinct,
/// and that `mode` is one of the five canonical StudyMode values.
pub fn validate_run_identity(study_id: &str, benchmark_id: &str, mode: &str) -> Result<()> {
    let s = study_id.trim();
    let b = benchmark_id.trim();
    let m = mode.trim();
    if s.is_empty() {
        bail!("study_id is required");
    }
    if b.is_empty() {
        bail!("benchmark_id is required and must not fall back to study_id");
    }
    if s == b {
        bail!(
            "benchmark_id ({b:?}) must be distinct from study_id ({s:?}); do not conflate study and benchmark identities"
        );
    }
    if !STUDY_MODES.contains(&m) {
        bail!(
            "invalid study mode {m:?}; must be one of: {}",
            STUDY_MODES.join(", ")
        );
    }
    Ok(())
}

pub fn mode_satisfies_confirmatory(mode: &str) -> bool {
    matches!(
        mode.trim(),
        "confirmatory" | "replication" | "qualification"
    )
}

pub fn is_science_unavailable_error(err: &anyhow::Error) -> bool {
    crate::commands::product::http_status_error(err)
        .is_some_and(|e| matches!(e.status, 404 | 405 | 501))
}

/// True when the `/v1/science/*` composition endpoint failed with HTTP 401
/// specifically because its server-side proxy to upstream `/v1/research/*`
/// dropped caller credentials (e.g. `"science: upstream /v1/research/...
/// returned HTTP 401: ..."`).
///
/// Falling back to direct `/v1/research/*` with the exact same bearer token
/// (never switching identities) succeeds for authenticated callers and still
/// fails closed with 401 when the credential itself is invalid.
pub(crate) fn is_science_upstream_proxy_auth_error(err: &anyhow::Error) -> bool {
    crate::commands::product::http_status_error(err).is_some_and(|e| {
        if e.status != 401 || !e.path.starts_with("/v1/science") {
            return false;
        }
        let lower = e.detail.to_ascii_lowercase();
        lower.contains("upstream /v1/research") && lower.contains("401")
    })
}

pub(crate) fn should_fallback_science_error(token: &str, err: &anyhow::Error) -> bool {
    is_science_unavailable_error(err)
        || (!token.trim().is_empty() && is_science_upstream_proxy_auth_error(err))
}

/// Fail-closed local reconciliation used when falling back from `/v1/science/review`
/// to raw `GET /v1/research/runs`.
pub fn reconcile_runs_locally(
    study_id: &str,
    candidate_id: &str,
    required_mode: &str,
    expected_benchmarks: &[String],
    runs: &[Value],
) -> Result<LocalReviewVerdict> {
    if expected_benchmarks.is_empty() {
        bail!("expected_benchmarks must be non-empty (fail-closed reconciliation)");
    }
    if !STUDY_MODES.contains(&required_mode.trim()) {
        bail!("invalid required_mode {required_mode:?}");
    }
    let mut matched = Vec::new();
    let mut issues = Vec::new();
    for raw_b in expected_benchmarks {
        let b = raw_b.trim();
        if b.is_empty() || b == study_id.trim() {
            issues.push(LocalReviewIssue {
                benchmark_id: b.to_string(),
                code: "invalid_benchmark_identity".to_string(),
                detail: format!("benchmark_id {b:?} must be non-empty and distinct from study_id"),
            });
            continue;
        }
        let found = runs.iter().find(|r| {
            r.get("study").and_then(Value::as_str) == Some(study_id)
                && r.get("benchmark").and_then(Value::as_str) == Some(b)
                && r.get("candidate").and_then(Value::as_str) == Some(candidate_id)
        });
        let Some(run) = found else {
            issues.push(LocalReviewIssue {
                benchmark_id: b.to_string(),
                code: "missing_run".to_string(),
                detail: format!(
                    "expected run for benchmark {b:?} and candidate {candidate_id:?} not found"
                ),
            });
            continue;
        };
        let run_id = run
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mode_str = run
            .get("mode")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let notes = run
                    .get("notes")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                for m in STUDY_MODES {
                    if notes.contains(&format!("mode={m}")) {
                        return (*m).to_string();
                    }
                }
                String::new()
            });
        if mode_satisfies_confirmatory(required_mode) && !mode_satisfies_confirmatory(&mode_str) {
            issues.push(LocalReviewIssue {
                benchmark_id: b.to_string(),
                code: "mode_violation".to_string(),
                detail: format!(
                    "run {run_id:?} has mode {mode_str:?} which cannot satisfy {required_mode:?}"
                ),
            });
            continue;
        }
        let completion = run.get("completion").and_then(Value::as_str).unwrap_or("");
        let questions = run.get("questions").and_then(Value::as_i64).unwrap_or(0);
        let answered = run.get("answered").and_then(Value::as_i64).unwrap_or(0);
        if completion != "complete" || questions <= 0 || answered < questions {
            issues.push(LocalReviewIssue {
                benchmark_id: b.to_string(),
                code: "incomplete_run".to_string(),
                detail: format!(
                    "run {run_id:?} is incomplete (completion={completion:?} answered={answered}/{questions})"
                ),
            });
            continue;
        }
        matched.push(run_id);
    }
    let passed = issues.is_empty() && matched.len() == expected_benchmarks.len();
    Ok(LocalReviewVerdict {
        study_id: study_id.to_string(),
        candidate_id: candidate_id.to_string(),
        required_mode: required_mode.to_string(),
        passed,
        matched_runs: matched,
        issues,
    })
}

fn canonical_programs_json() -> Value {
    json!({
        "data": [
            {"id": "zen", "name": "Zen", "canonical": true},
            {"id": "kai", "name": "Kai", "canonical": true},
            {"id": "enso", "name": "Enso", "canonical": true},
            {"id": "hanzo-engine", "name": "Hanzo Engine", "canonical": true},
            {"id": "hanzo-agents", "name": "Hanzo Agents", "canonical": true},
            {"id": "infrastructure", "name": "Infrastructure", "canonical": true},
            {"id": "product-science", "name": "Product Science", "canonical": true},
            {"id": "research-methods", "name": "Research Methods", "canonical": true}
        ]
    })
}

fn emit(val: &Value, _as_json: bool) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).context("serializing science response")?
    );
    Ok(())
}

fn encode_query(pairs: &[(String, String)]) -> Vec<String> {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect()
}

// The claim is an unverified routing hint only. Cloud verifies the actual bearer
// and enforces the canonical route. Never retry a 401/403 with another identity.
fn confined_science_route(token: &str, path: &str) -> bool {
    if path != "/v1/research" && !path.starts_with("/v1/research/") {
        return false;
    }
    token
        .split('.')
        .nth(1)
        .and_then(|p| URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|p| serde_json::from_slice::<Value>(&p).ok())
        .and_then(|p| p.get("scope").and_then(Value::as_str).map(str::to_owned))
        .is_some_and(|s| s.split_whitespace().any(|v| v == "ai:inference"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_with_fallback(
    seam: &Seam,
    method: Method,
    science_path: &str,
    science_query: &[(String, String)],
    science_body: Option<Value>,
    fallback_path: &str,
    fallback_query: &[(String, String)],
    fallback_body: Option<Value>,
    label: &str,
) -> Result<Value> {
    // A confined caller must go straight to the existing bounded research
    // surface. The composition route is not permitted by the boundary.
    // Re-read the live token first so missing/empty HANZO_API_KEY_FILE fails closed.
    let live_token = seam.current_token()?;
    if confined_science_route(&live_token, fallback_path) {
        return seam
            .send_json(
                method,
                fallback_path,
                &encode_query(fallback_query),
                fallback_body,
                label,
            )
            .await;
    }
    let sq = encode_query(science_query);
    match seam
        .send_json(method.clone(), science_path, &sq, science_body, label)
        .await
    {
        Ok(val) => Ok(val),
        Err(err) if should_fallback_science_error(&live_token, &err) => {
            let fq = encode_query(fallback_query);
            seam.send_json(
                method,
                fallback_path,
                &fq,
                fallback_body,
                &format!("{label} (fallback {fallback_path})"),
            )
            .await
        }
        Err(err) => Err(err),
    }
}

fn apply_limit(mut val: Value, limit: Option<usize>) -> Value {
    let Some(n) = limit else {
        return val;
    };
    if let Some(arr) = val.as_array_mut() {
        arr.truncate(n);
        return val;
    }
    if let Some(obj) = val.as_object_mut() {
        for key in [
            "data",
            "studies",
            "runs",
            "programs",
            "hypotheses",
            "items",
            "activities",
            "jobs",
            "workers",
            "machines",
        ] {
            if let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut) {
                arr.truncate(n);
                return val;
            }
        }
    }
    val
}

fn item_matches_id(item: &Value, id: &str) -> bool {
    ["id", "run_id", "study_id", "activityId", "activity_id"]
        .iter()
        .filter_map(|k| item.get(*k).and_then(Value::as_str))
        .any(|v| v == id)
}

fn extract_matching_item(val: &Value, id: &str, keys: &[&str]) -> Option<Value> {
    if let Some(arr) = val.as_array() {
        return arr.iter().find(|item| item_matches_id(item, id)).cloned();
    }
    if let Some(obj) = val.as_object() {
        if let Some(upstream) = obj.get("upstream") {
            if let Some(found) = extract_matching_item(upstream, id, keys) {
                return Some(found);
            }
        }
        for key in keys {
            if let Some(arr) = obj.get(*key).and_then(Value::as_array) {
                return arr.iter().find(|item| item_matches_id(item, id)).cloned();
            }
        }
        if item_matches_id(val, id) {
            return Some(val.clone());
        }
    }
    None
}

fn extract_busy(obj: &serde_json::Map<String, Value>) -> (bool, String) {
    let reason = ["busyReason", "busy_reason", "lastBusyReason"]
        .iter()
        .filter_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    if let Some(busy) = obj.get("busy").and_then(Value::as_bool) {
        return (busy, reason);
    }
    if let Some(running) = obj.get("running").and_then(Value::as_i64) {
        if running > 0 {
            let r = if reason.is_empty() {
                format!("active_sessions:{running}")
            } else {
                reason
            };
            return (true, r);
        }
    }
    let status = obj
        .get("status")
        .or_else(|| obj.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if status == "busy" {
        let r = if reason.is_empty() {
            "busy".to_string()
        } else {
            reason
        };
        return (true, r);
    }
    if !reason.is_empty() {
        return (true, reason);
    }
    (false, String::new())
}

fn infer_backends(obj: &serde_json::Map<String, Value>) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    found.insert("CPU".to_string());
    if let Some(arr) = obj.get("backends").and_then(Value::as_array) {
        for b in arr.iter().filter_map(Value::as_str) {
            let clean = b.trim().to_ascii_uppercase();
            if !clean.is_empty() {
                found.insert(clean);
            }
        }
    }
    let spec = obj.get("spec").and_then(Value::as_object);
    let os_name = obj
        .get("os")
        .or_else(|| spec.and_then(|s| s.get("os")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let caps_blob = obj
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let hint_blob = format!(
        "{} {} {} {}",
        caps_blob,
        obj.get("capacity").and_then(Value::as_str).unwrap_or(""),
        obj.get("label").and_then(Value::as_str).unwrap_or(""),
        obj.get("cpuModel").and_then(Value::as_str).unwrap_or("")
    )
    .to_ascii_lowercase();
    if [
        "cuda", "nvidia", "gb10", "gh200", "h100", "h200", "a100", "b200", "rtx",
    ]
    .iter()
    .any(|k| hint_blob.contains(k))
    {
        found.insert("CUDA".to_string());
    }
    if hint_blob.contains("metal")
        || matches!(os_name.as_str(), "darwin" | "macos" | "ios")
        || ["apple m1", "apple m2", "apple m3", "apple m4"]
            .iter()
            .any(|k| hint_blob.contains(k))
    {
        found.insert("METAL".to_string());
    }
    if [
        "rocm",
        "hip",
        "strix",
        "gfx11",
        "radeon",
        "instinct",
        "ryzen ai max",
    ]
    .iter()
    .any(|k| hint_blob.contains(k))
    {
        found.insert("ROCM".to_string());
    }
    if ["vulkan", "strix", "gfx11", "radeon", "ryzen ai max"]
        .iter()
        .any(|k| hint_blob.contains(k))
    {
        found.insert("VULKAN".to_string());
    }
    let gpus = obj
        .get("gpus")
        .or_else(|| spec.and_then(|s| s.get("gpus")))
        .and_then(Value::as_array);
    if let Some(gpus) = gpus {
        for g in gpus.iter().filter_map(Value::as_object) {
            let blob = format!(
                "{} {} {}",
                g.get("name").and_then(Value::as_str).unwrap_or(""),
                g.get("arch").and_then(Value::as_str).unwrap_or(""),
                g.get("vendor").and_then(Value::as_str).unwrap_or("")
            )
            .to_ascii_lowercase();
            if [
                "nvidia", "cuda", "gb10", "gh200", "h100", "h200", "a100", "b200", "rtx",
                "geforce", "tesla", "sm_",
            ]
            .iter()
            .any(|k| blob.contains(k))
            {
                found.insert("CUDA".to_string());
            }
            if ["apple", "metal", "m1", "m2", "m3", "m4"]
                .iter()
                .any(|k| blob.contains(k))
            {
                found.insert("METAL".to_string());
            }
            if [
                "amd", "radeon", "instinct", "rocm", "gfx", "mi2", "mi3", "strix",
            ]
            .iter()
            .any(|k| blob.contains(k))
            {
                found.insert("ROCM".to_string());
            }
            if ["vulkan", "radeon", "gfx", "strix"]
                .iter()
                .any(|k| blob.contains(k))
            {
                found.insert("VULKAN".to_string());
            }
        }
    }
    let order = ["CUDA", "ROCM", "METAL", "VULKAN", "CPU"];
    let mut out: Vec<String> = order
        .iter()
        .filter(|b| found.contains(**b))
        .map(|b| (*b).to_string())
        .collect();
    for b in found {
        if !order.contains(&b.as_str()) {
            out.push(b);
        }
    }
    out
}

fn parse_mem_bytes(val: &Value) -> u64 {
    match val {
        Value::Null | Value::Bool(_) => 0,
        Value::Number(n) => n
            .as_u64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f > 0.0)
                    .map(|f| f as u64)
            })
            .unwrap_or(0),
        Value::String(s) => {
            let text = s.trim();
            if text.is_empty() {
                return 0;
            }
            let num_end = text
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(text.len());
            if num_end == 0 {
                return 0;
            }
            let Ok(num) = text[..num_end].parse::<f64>() else {
                return 0;
            };
            if !num.is_finite() || num <= 0.0 {
                return 0;
            }
            let unit = text[num_end..].trim().to_ascii_lowercase();
            let mult = match unit.as_str() {
                "tib" | "tb" => 1024.0_f64.powi(4),
                "gib" | "gb" | "g" => 1024.0_f64.powi(3),
                "mib" | "mb" | "m" => 1024.0_f64.powi(2),
                "kib" | "kb" | "k" => 1024.0,
                "" | "b" | "bytes" => 1.0,
                _ => return 0,
            };
            (num * mult) as u64
        }
        _ => 0,
    }
}

fn parse_capacity_hint(capacity: &str) -> (u64, u64) {
    let mut cpus: u64 = 0;
    let mut mem_bytes: u64 = 0;
    let tokens: Vec<&str> = capacity
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '/' | '·' | '|'))
        .filter(|t| !t.is_empty())
        .collect();
    for (idx, tok) in tokens.iter().enumerate() {
        let lower = tok.to_ascii_lowercase();
        let num_end = lower
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(lower.len());
        if num_end > 0 && num_end < lower.len() {
            let num_part = &lower[..num_end];
            let unit_part = &lower[num_end..];
            if cpus == 0
                && matches!(
                    unit_part,
                    "vcpu" | "vcpus" | "cpu" | "cpus" | "core" | "cores"
                )
            {
                if let Ok(n) = num_part.parse::<u64>() {
                    cpus = n;
                }
            } else if mem_bytes == 0
                && matches!(unit_part, "tib" | "tb" | "gib" | "gb" | "mib" | "mb")
            {
                mem_bytes = parse_mem_bytes(&Value::String(lower.clone()));
            }
        } else if num_end == lower.len() && idx + 1 < tokens.len() {
            let next = tokens[idx + 1].to_ascii_lowercase();
            if cpus == 0
                && matches!(
                    next.as_str(),
                    "vcpu" | "vcpus" | "cpu" | "cpus" | "core" | "cores"
                )
            {
                if let Ok(n) = lower.parse::<u64>() {
                    cpus = n;
                }
            } else if mem_bytes == 0
                && matches!(next.as_str(), "tib" | "tb" | "gib" | "gb" | "mib" | "mb")
            {
                mem_bytes = parse_mem_bytes(&Value::String(format!("{lower} {next}")));
            }
        }
    }
    (cpus, mem_bytes)
}

fn gpu_entry_memory_bytes(gpu: &Map<String, Value>) -> u64 {
    for key in [
        "memoryTotal",
        "memory_total",
        "memoryBytes",
        "memory_bytes",
        "memoryTotalBytes",
    ] {
        if let Some(val) = gpu.get(key) {
            let bytes = parse_mem_bytes(val);
            if bytes > 0 {
                return bytes;
            }
        }
    }
    for key in ["memory_gb", "memoryGb", "vram_gb", "vramGb"] {
        if let Some(gb) = gpu
            .get(key)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
        {
            return (gb * 1024.0_f64.powi(3)) as u64;
        }
    }
    0
}

fn extract_machine_memory(obj: &Map<String, Value>) -> (u64, f64) {
    let spec = obj.get("spec").and_then(Value::as_object);
    for source in [Some(obj), spec].into_iter().flatten() {
        for key in ["memory_gb", "memoryGb"] {
            if let Some(gb) = source
                .get(key)
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v > 0.0)
            {
                let bytes = (gb * 1024.0_f64.powi(3)) as u64;
                let rounded = (gb * 100.0).round() / 100.0;
                return (bytes, rounded);
            }
        }
    }
    let mut mem_bytes: u64 = 0;
    for source in [Some(obj), spec].into_iter().flatten() {
        for key in ["memory_bytes", "memoryBytes", "memory"] {
            if let Some(val) = source.get(key) {
                let bytes = parse_mem_bytes(val);
                if bytes > 0 {
                    mem_bytes = bytes;
                    break;
                }
            }
        }
        if mem_bytes > 0 {
            break;
        }
    }
    if mem_bytes == 0 {
        if let Some(cap) = obj.get("capacity").and_then(Value::as_str) {
            mem_bytes = parse_capacity_hint(cap).1;
        }
    }
    if mem_bytes == 0 {
        let gpus = obj
            .get("gpus")
            .or_else(|| spec.and_then(|s| s.get("gpus")))
            .and_then(Value::as_array);
        if let Some(gpus) = gpus {
            mem_bytes = gpus
                .iter()
                .filter_map(Value::as_object)
                .map(gpu_entry_memory_bytes)
                .max()
                .unwrap_or(0);
        }
    }
    let mem_gb = if mem_bytes > 0 {
        ((mem_bytes as f64) / 1024.0_f64.powi(3) * 100.0).round() / 100.0
    } else {
        0.0
    };
    (mem_bytes, mem_gb)
}

fn extract_machine_cpus(obj: &Map<String, Value>) -> u64 {
    let spec = obj.get("spec").and_then(Value::as_object);
    if let Some(c) = obj
        .get("cpus")
        .or_else(|| spec.and_then(|s| s.get("cpus")))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
    {
        return c;
    }
    obj.get("capacity")
        .and_then(Value::as_str)
        .map(|cap| parse_capacity_hint(cap).0)
        .unwrap_or(0)
}

fn machine_memory_gb(row: &Value) -> f64 {
    row.get("memory_gb")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(0.0)
}

fn extract_rows<'a>(val: &'a Value, keys: &[&str]) -> Vec<&'a Value> {
    if let Some(arr) = val.as_array() {
        return arr.iter().collect();
    }
    if let Some(obj) = val.as_object() {
        for key in keys {
            if let Some(arr) = obj.get(*key).and_then(Value::as_array) {
                return arr.iter().collect();
            }
        }
    }
    Vec::new()
}

fn normalize_machines(
    fleet_resp: Option<&Value>,
    targets_resp: Option<&Value>,
    exclude_busy: bool,
    include_offline: bool,
    capability: Option<&str>,
    backend: Option<&str>,
    limit: Option<usize>,
) -> Vec<Value> {
    let mut ordered_keys: Vec<String> = Vec::new();
    let mut by_key: std::collections::HashMap<String, serde_json::Map<String, Value>> =
        std::collections::HashMap::new();
    let mut alias_to_key: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    if let Some(resp) = fleet_resp {
        for raw in extract_rows(resp, &["devices", "machines", "workers", "data"]) {
            let Some(obj) = raw.as_object() else {
                continue;
            };
            let id = obj
                .get("id")
                .or_else(|| obj.get("hostname"))
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("");
            if id.is_empty() {
                continue;
            }
            let hostname = obj
                .get("hostname")
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(id);
            let status = obj
                .get("status")
                .or_else(|| obj.get("state"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let (busy, busy_reason) = extract_busy(obj);
            let backends = infer_backends(obj);
            let (mem_bytes, mem_gb) = extract_machine_memory(obj);
            let cpus = extract_machine_cpus(obj);
            let queue = obj
                .get("jobQueue")
                .or_else(|| obj.get("taskQueue"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("gpu:{id}"));

            let mut row = obj.clone();
            row.insert("id".into(), json!(id));
            row.insert("hostname".into(), json!(hostname));
            row.insert("status".into(), json!(status));
            row.insert("busy".into(), json!(busy));
            if !busy_reason.is_empty() {
                row.insert("busy_reason".into(), json!(busy_reason));
            }
            if cpus > 0 {
                row.insert("cpus".into(), json!(cpus));
            }
            if mem_bytes > 0 {
                row.insert("memory_bytes".into(), json!(mem_bytes));
            }
            if mem_gb > 0.0 {
                row.insert("memory_gb".into(), json!(mem_gb));
            }
            row.insert("backends".into(), json!(backends));
            row.entry("task_queue".to_string())
                .or_insert_with(|| json!(queue));

            let key = id.to_ascii_lowercase();
            if !by_key.contains_key(&key) {
                ordered_keys.push(key.clone());
            }
            by_key.insert(key.clone(), row);
            alias_to_key.insert(key.clone(), key.clone());
            alias_to_key.insert(hostname.to_ascii_lowercase(), key.clone());
            if let Some(stripped) = key.strip_suffix("-hanzod") {
                alias_to_key.insert(stripped.to_string(), key);
            }
        }
    }

    if let Some(resp) = targets_resp {
        for raw in extract_rows(resp, &["targets", "data", "devices", "machines"]) {
            let Some(obj) = raw.as_object() else {
                continue;
            };
            let label = obj
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let host = obj
                .get("host")
                .or_else(|| obj.get("hostname"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let raw_id = obj
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let handle = if !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                label
            } else if !host.is_empty() {
                host
            } else if !raw_id.is_empty() {
                raw_id
            } else {
                label
            };
            if handle.is_empty() {
                continue;
            }
            let (t_busy, t_reason) = extract_busy(obj);
            let t_backends = infer_backends(obj);
            let (t_mem_bytes, t_mem_gb) = extract_machine_memory(obj);
            let t_cpus = extract_machine_cpus(obj);
            let t_gpus = obj
                .get("spec")
                .and_then(Value::as_object)
                .and_then(|s| s.get("gpus"))
                .or_else(|| obj.get("gpus"))
                .and_then(Value::as_array)
                .cloned();
            let existing = alias_to_key
                .get(&handle.to_ascii_lowercase())
                .or_else(|| alias_to_key.get(&host.to_ascii_lowercase()))
                .or_else(|| {
                    (!raw_id.is_empty())
                        .then(|| alias_to_key.get(&raw_id.to_ascii_lowercase()))
                        .flatten()
                })
                .cloned();
            if let Some(ek) = existing {
                if let Some(m) = by_key.get_mut(&ek) {
                    if !m.get("busy").and_then(Value::as_bool).unwrap_or(false) && t_busy {
                        m.insert("busy".into(), json!(true));
                        if !t_reason.is_empty() {
                            m.insert("busy_reason".into(), json!(t_reason));
                        }
                    }
                    if m.get("cpus").and_then(Value::as_u64).unwrap_or(0) == 0 && t_cpus > 0 {
                        m.insert("cpus".into(), json!(t_cpus));
                    }
                    if m.get("memory_gb").and_then(Value::as_f64).unwrap_or(0.0) <= 0.0
                        && t_mem_gb > 0.0
                    {
                        m.insert("memory_bytes".into(), json!(t_mem_bytes));
                        m.insert("memory_gb".into(), json!(t_mem_gb));
                    }
                    if m.get("gpus")
                        .and_then(Value::as_array)
                        .is_none_or(Vec::is_empty)
                    {
                        if let Some(gpus) = t_gpus {
                            if !gpus.is_empty() {
                                m.insert("gpus".into(), Value::Array(gpus));
                            }
                        }
                    }
                    if let Some(arr) = m.get_mut("backends").and_then(Value::as_array_mut) {
                        for b in t_backends {
                            if !arr.iter().any(|v| v.as_str() == Some(b.as_str())) {
                                arr.push(json!(b));
                            }
                        }
                    }
                }
                continue;
            }
            let status = obj
                .get("status")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("offline");
            let mut row = obj.clone();
            row.insert("id".into(), json!(handle));
            row.insert(
                "hostname".into(),
                json!(if host.is_empty() { handle } else { host }),
            );
            row.insert("status".into(), json!(status));
            row.insert("busy".into(), json!(t_busy));
            if !t_reason.is_empty() {
                row.insert("busy_reason".into(), json!(t_reason));
            }
            if t_cpus > 0 {
                row.insert("cpus".into(), json!(t_cpus));
            }
            if t_mem_bytes > 0 {
                row.insert("memory_bytes".into(), json!(t_mem_bytes));
            }
            if t_mem_gb > 0.0 {
                row.insert("memory_gb".into(), json!(t_mem_gb));
            }
            if let Some(gpus) = t_gpus {
                if !gpus.is_empty() {
                    row.entry("gpus".to_string())
                        .or_insert_with(|| Value::Array(gpus));
                }
            }
            row.insert("backends".into(), json!(t_backends));
            row.entry("task_queue".to_string())
                .or_insert_with(|| json!(format!("gpu:{handle}")));
            let key = handle.to_ascii_lowercase();
            ordered_keys.push(key.clone());
            by_key.insert(key.clone(), row);
            alias_to_key.insert(key.clone(), key.clone());
            if !host.is_empty() {
                alias_to_key.insert(host.to_ascii_lowercase(), key.clone());
            }
            if !raw_id.is_empty() {
                alias_to_key.insert(raw_id.to_ascii_lowercase(), key);
            }
        }
    }

    let want_cap = capability
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let want_backend = backend
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let mut out = Vec::new();
    for key in ordered_keys {
        let Some(row) = by_key.remove(&key) else {
            continue;
        };
        let status = row
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if !include_offline && !ONLINE_MACHINE_STATES.contains(&status.as_str()) {
            continue;
        }
        if exclude_busy && row.get("busy").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        if let Some(ref cap) = want_cap {
            let has_cap = row
                .get("capabilities")
                .and_then(Value::as_array)
                .is_some_and(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .any(|c| c.trim().eq_ignore_ascii_case(cap))
                });
            if !has_cap {
                continue;
            }
        }
        if let Some(ref be) = want_backend {
            let has_be = row
                .get("backends")
                .and_then(Value::as_array)
                .is_some_and(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .any(|b| b.trim().eq_ignore_ascii_case(be))
                });
            if !has_be {
                continue;
            }
        }
        out.push(Value::Object(row));
        if let Some(max) = limit {
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

async fn fetch_machines(
    seam: &Seam,
    exclude_busy: bool,
    include_offline: bool,
    capability: Option<&str>,
    backend: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<Value>> {
    let fleet = seam
        .send_json(
            Method::GET,
            MACHINES_PATH,
            &[],
            None,
            "list linked compute machines",
        )
        .await;
    let targets = seam
        .send_json(
            Method::GET,
            AGENT_TARGETS_PATH,
            &[],
            None,
            "list linked agent targets",
        )
        .await
        .ok();
    let fleet_ok = match fleet {
        Ok(v) => Some(v),
        Err(_) if targets.is_some() => None,
        Err(e) => return Err(e),
    };
    Ok(normalize_machines(
        fleet_ok.as_ref(),
        targets.as_ref(),
        exclude_busy,
        include_offline,
        capability,
        backend,
        limit,
    ))
}

fn is_scheduled_job(row: &Value) -> bool {
    row.get("status")
        .or_else(|| row.get("state"))
        .and_then(Value::as_str)
        .is_some_and(|s| s.ends_with("SCHEDULED"))
}

fn why_job_waiting(row: &Value, machines: &[Value]) -> Option<String> {
    let spec = row.get("input").and_then(Value::as_object);
    let backend = spec
        .and_then(|s| s.get("required_backend"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let cpu_only = backend.as_deref() == Some("CPU")
        || spec
            .and_then(|s| s.get("cpu_only"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let queue = row
        .get("taskQueue")
        .or_else(|| row.get("task_queue"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let held = |m: &Value| -> Option<String> {
        let id = m.get("id").and_then(Value::as_str).unwrap_or("machine");
        let status = m.get("status").and_then(Value::as_str).unwrap_or("offline");
        if !ONLINE_MACHINE_STATES.contains(&status.to_ascii_lowercase().as_str()) {
            return Some(format!(
                "{id} is {status}; it claims nothing until it is back online"
            ));
        }
        if let Some(ref be) = backend {
            let has_be = m
                .get("backends")
                .and_then(Value::as_array)
                .is_some_and(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .any(|b| b.eq_ignore_ascii_case(be))
                });
            if !has_be {
                let avail: Vec<&str> = m
                    .get("backends")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let list = if avail.is_empty() {
                    "none".to_string()
                } else {
                    avail.join(", ")
                };
                return Some(format!("{id} has no {be} backend (it has {list})"));
            }
        }
        let busy = m.get("busy").and_then(Value::as_bool).unwrap_or(false);
        let reason = m
            .get("busy_reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if busy
            && !reason.is_empty()
            && !(cpu_only && GPU_BUSY_GATES.iter().any(|g| reason.starts_with(g)))
        {
            return Some(format!("{id} is busy: {reason}"));
        }
        None
    };

    let defer_count = row.get("deferCount").and_then(Value::as_i64).unwrap_or(0);
    let last_busy = row
        .get("lastBusyReason")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let seen = if defer_count > 0 && !last_busy.is_empty() {
        Some(format!(
            "released {defer_count} times by its machine, last: {last_busy}"
        ))
    } else {
        None
    };

    let why = if let Some(target) = queue.strip_prefix("gpu:") {
        let lower = target.to_ascii_lowercase();
        let found = machines.iter().find(|m| {
            m.get("id")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case(&lower))
                || m.get("hostname")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case(&lower))
        });
        match found {
            Some(m) => held(m),
            None => Some(format!("no linked machine is named {lower}")),
        }
    } else {
        let online: Vec<&Value> = machines
            .iter()
            .filter(|m| {
                let st = m
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                ONLINE_MACHINE_STATES.contains(&st.as_str())
                    && backend.as_ref().is_none_or(|be| {
                        m.get("backends")
                            .and_then(Value::as_array)
                            .is_some_and(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .any(|b| b.eq_ignore_ascii_case(be))
                            })
                    })
            })
            .collect();
        if online.is_empty() {
            let suffix = backend
                .as_ref()
                .map(|b| format!(" with the {b} backend"))
                .unwrap_or_default();
            Some(format!("no machine is online{suffix}"))
        } else {
            let reasons: Vec<Option<String>> = online.iter().map(|m| held(m)).collect();
            if reasons.iter().all(Option::is_some) {
                Some(reasons.into_iter().flatten().collect::<Vec<_>>().join("; "))
            } else {
                None
            }
        }
    };

    let parts: Vec<String> = [why, seen].into_iter().flatten().collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

async fn annotate_waiting_jobs(seam: &Seam, jobs: &mut [Value]) {
    if !jobs.iter().any(is_scheduled_job) {
        return;
    }
    let Ok(machines) = fetch_machines(seam, false, true, None, None, None).await else {
        return;
    };
    for job in jobs.iter_mut() {
        if is_scheduled_job(job) {
            if let Some(why) = why_job_waiting(job, &machines) {
                if let Some(obj) = job.as_object_mut() {
                    obj.insert("waiting_on".into(), json!(why));
                }
            }
        }
    }
}

fn job_matches_target(task_queue: &str, target: &str) -> bool {
    let clean = target.trim();
    if clean.is_empty() || clean.eq_ignore_ascii_case("any") {
        return true;
    }
    task_queue == clean
        || task_queue == format!("gpu:{clean}")
        || task_queue.starts_with(&format!("queue:{clean}."))
}

fn normalize_job_row(raw: &Value) -> Option<Value> {
    let mut obj = raw.as_object()?.clone();
    let exec_ref = obj.get("execution").and_then(Value::as_object);
    let aid = exec_ref
        .and_then(|e| e.get("workflowId"))
        .or_else(|| obj.get("activityId"))
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let rid = exec_ref
        .and_then(|e| e.get("runId"))
        .or_else(|| obj.get("runId"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| aid.clone());
    let status = obj
        .get("status")
        .or_else(|| obj.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    obj.entry("id".to_string()).or_insert_with(|| json!(aid));
    obj.entry("activityId".to_string())
        .or_insert_with(|| json!(aid));
    obj.entry("runId".to_string()).or_insert_with(|| json!(rid));
    if !status.is_empty() {
        obj.entry("status".to_string())
            .or_insert_with(|| json!(status));
    }
    Some(Value::Object(obj))
}

async fn list_jobs(seam: &Seam, args: &JobsListArgs) -> Result<Value> {
    let ns = args.namespace.trim();
    let ns = if ns.is_empty() {
        DEFAULT_JOBS_NAMESPACE
    } else {
        ns
    };
    let cap = args.limit.unwrap_or(DEFAULT_JOBS_LIMIT).max(1);
    let path = crate::runtime::jobs::workflow_activities_path(ns);
    let mut results: Vec<Value> = Vec::new();
    let mut cursor = String::new();
    let mut seen_cursors = std::collections::HashSet::new();

    for _ in 0..50 {
        let mut q = vec![("pageSize".to_string(), "100".to_string())];
        if !cursor.is_empty() {
            q.push(("cursor".to_string(), cursor.clone()));
        }
        let resp = seam
            .send_json(
                Method::GET,
                &path,
                &encode_query(&q),
                None,
                "list science jobs",
            )
            .await?;
        for raw in extract_rows(&resp, &["activities", "data", "jobs"]) {
            let Some(row) = normalize_job_row(raw) else {
                continue;
            };
            let st = row.get("status").and_then(Value::as_str).unwrap_or("");
            if args.active && TERMINAL_ACTIVITY_STATES.contains(&st) {
                continue;
            }
            if let Some(ref target) = args.target {
                let tq = row
                    .get("taskQueue")
                    .or_else(|| row.get("task_queue"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !job_matches_target(tq, target) {
                    continue;
                }
            }
            results.push(row);
            if results.len() >= cap {
                break;
            }
        }
        if results.len() >= cap {
            break;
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

    annotate_waiting_jobs(seam, &mut results).await;
    Ok(json!({
        "namespace": ns,
        "count": results.len(),
        "data": results,
    }))
}

async fn resolve_job_run_id(seam: &Seam, ns: &str, job_id: &str, explicit: Option<&str>) -> String {
    crate::runtime::jobs::resolve_workflow_run_id(seam, ns, job_id, explicit).await
}

async fn get_job(
    seam: &Seam,
    namespace: &str,
    job_id: &str,
    run_id: Option<&str>,
) -> Result<Value> {
    let job_id = validate_dispatch_id(job_id)?;
    let ns = namespace.trim();
    let ns = if ns.is_empty() {
        DEFAULT_JOBS_NAMESPACE
    } else {
        ns
    };
    let rid = resolve_job_run_id(seam, ns, job_id, run_id).await;
    let path = crate::runtime::jobs::workflow_activity_path(ns, job_id, &rid);
    let mut val = seam
        .send_json(Method::GET, &path, &[], None, "inspect science job")
        .await?;
    if is_scheduled_job(&val) {
        let mut slice = [val];
        annotate_waiting_jobs(seam, &mut slice).await;
        val = slice.into_iter().next().unwrap();
    }
    Ok(val)
}

async fn cancel_job(
    seam: &Seam,
    namespace: &str,
    job_id: &str,
    run_id: Option<&str>,
    reason: Option<&str>,
) -> Result<Value> {
    let job_id = validate_dispatch_id(job_id)?;
    let ns = namespace.trim();
    let ns = if ns.is_empty() {
        DEFAULT_JOBS_NAMESPACE
    } else {
        ns
    };
    let rid = resolve_job_run_id(seam, ns, job_id, run_id).await;
    let path = crate::runtime::jobs::workflow_activity_cancel_path(ns, job_id, &rid);
    let reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cancelled via hanzo cli");
    seam.send_json(
        Method::POST,
        &path,
        &[],
        Some(json!({ "reason": reason })),
        "cancel science job",
    )
    .await
}

/// Parse single or comma-separated target names (e.g. `"evo,dgx"` -> `["evo", "dgx"]`).
pub fn parse_targets(target: Option<&str>) -> Vec<String> {
    let Some(raw) = target else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Map `None`, `"any"`, or `"runs"` to shared `"runs"`, and `<machine>` to `"gpu:<machine>"`.
pub fn resolve_task_queue(target: Option<&str>) -> String {
    let cleaned = target.map(str::trim).unwrap_or("");
    if cleaned.is_empty()
        || cleaned.eq_ignore_ascii_case("any")
        || cleaned == DEFAULT_JOBS_NAMESPACE
    {
        return DEFAULT_JOBS_NAMESPACE.to_string();
    }
    if cleaned.starts_with("gpu:") {
        return cleaned.to_string();
    }
    format!("gpu:{cleaned}")
}

fn write_canonical_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    out.push('0');
                } else if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_992.0 {
                    out.push_str(&(f as i64).to_string());
                } else {
                    out.push_str(&serde_json::to_string(n).unwrap_or_else(|_| f.to_string()));
                }
            }
        }
        Value::String(s) => write_canonical_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

/// RFC 8785 (JCS) canonical JSON serialization matching `hanzo_research.canonical.canonicalize`.
pub fn canonicalize_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

fn normalize_command_for_dedup(val: &Value) -> Value {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            let lines: Vec<&str> = trimmed.lines().map(str::trim_end).collect();
            if lines.len() <= 1 {
                let collapsed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
                Value::String(collapsed)
            } else {
                Value::String(lines.join("\n").trim().to_string())
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| match item {
                    Value::String(s) => Value::String(s.trim().to_string()),
                    other => other.clone(),
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn normalize_input_for_dedup(payload: &Map<String, Value>) -> Value {
    let mut out = Map::new();
    for (k, v) in payload {
        if VOLATILE_DEDUP_KEYS.contains(&k.as_str()) {
            continue;
        }
        if k == "command" {
            out.insert(k.clone(), normalize_command_for_dedup(v));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

/// Compute a deterministic SHA-256 deduplication key matching `hanzo_research.tasks.compute_dedup_key`.
pub fn compute_dedup_key(
    namespace: &str,
    task_queue: &str,
    activity_type: &str,
    payload: &Map<String, Value>,
    idempotency_key: Option<&str>,
) -> String {
    let explicit = idempotency_key.map(str::trim).filter(|s| !s.is_empty());
    let seed = if let Some(key) = explicit {
        json!({
            "namespace": namespace,
            "taskQueue": task_queue,
            "activityType": activity_type,
            "idempotencyKey": key,
        })
    } else {
        json!({
            "namespace": namespace,
            "taskQueue": task_queue,
            "activityType": activity_type,
            "input": normalize_input_for_dedup(payload),
        })
    };
    let canonical = canonicalize_json(&seed);
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn activity_state(val: &Value) -> &str {
    val.get("status")
        .or_else(|| val.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn is_terminal_activity(val: &Value) -> bool {
    TERMINAL_ACTIVITY_STATES.contains(&activity_state(val))
}

async fn describe_activity(seam: &Seam, ns: &str, job_id: &str, run_id: &str) -> Result<Value> {
    let path = crate::runtime::jobs::workflow_activity_path(ns, job_id, run_id);
    let mut val = seam
        .send_json(Method::GET, &path, &[], None, "describe gpu queue activity")
        .await?;
    if let Some(obj) = val.as_object_mut() {
        obj.entry("id".to_string()).or_insert_with(|| json!(job_id));
        let st = obj
            .get("status")
            .or_else(|| obj.get("state"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_default();
        if !st.is_empty() {
            obj.entry("status".to_string()).or_insert_with(|| json!(st));
            obj.entry("state".to_string()).or_insert_with(|| json!(st));
        }
    }
    Ok(val)
}

async fn probe_activity_if_exists(
    seam: &Seam,
    ns: &str,
    job_id: &str,
    run_id: &str,
) -> Result<Option<Value>> {
    match describe_activity(seam, ns, job_id, run_id).await {
        Ok(val) => Ok(Some(val)),
        Err(err) if is_science_unavailable_error(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

async fn resolve_idempotent_slot(
    seam: &Seam,
    ns: &str,
    base_id: &str,
    strict_idempotent: bool,
    suffix_prefix: &str,
) -> Result<(String, Option<Value>, &'static str)> {
    for slot_num in 1..=MAX_IDEMPOTENT_SLOTS {
        let slot = if slot_num == 1 {
            base_id.to_string()
        } else {
            format!("{base_id}-{suffix_prefix}{slot_num}")
        };
        let Some(existing) = probe_activity_if_exists(seam, ns, &slot, &slot).await? else {
            return Ok((slot, None, ""));
        };
        let st = activity_state(&existing);
        if !TERMINAL_ACTIVITY_STATES.contains(&st) {
            return Ok((slot, Some(existing), "attached_to_inflight_activity"));
        }
        if strict_idempotent && st == "ACTIVITY_TASK_STATE_COMPLETED" {
            return Ok((slot, Some(existing), "reused_completed_idempotent_result"));
        }
    }
    Ok((
        format!("{base_id}-{}", Utc::now().timestamp_millis()),
        None,
        "",
    ))
}

async fn find_active_duplicate_in_namespace(
    seam: &Seam,
    ns: &str,
    queue: &str,
    act_type: &str,
    dedup_key: &str,
    explicit_idem: Option<&str>,
) -> Result<Option<Value>> {
    let path = crate::runtime::jobs::workflow_activities_path(ns);
    let resp = match seam
        .send_json(
            Method::GET,
            &path,
            &["pageSize=100".to_string()],
            None,
            "scan active gpu queue jobs for duplicates",
        )
        .await
    {
        Ok(v) => v,
        Err(err) if is_science_unavailable_error(&err) => return Ok(None),
        Err(err) => return Err(err),
    };
    for raw in extract_rows(&resp, &["activities", "data", "jobs"]) {
        let Some(row) = normalize_job_row(raw) else {
            continue;
        };
        if is_terminal_activity(&row) {
            continue;
        }
        let row_queue = row
            .get("taskQueue")
            .or_else(|| row.get("task_queue"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let row_type = row
            .get("type")
            .and_then(|t| t.as_str().or_else(|| t.get("name").and_then(Value::as_str)))
            .or_else(|| row.pointer("/activityType/name").and_then(Value::as_str))
            .unwrap_or("");
        let row_input = row.get("input").and_then(Value::as_object);

        if let Some(inp) = row_input {
            if inp.get("_dedup_key").and_then(Value::as_str) == Some(dedup_key) {
                return Ok(Some(row));
            }
            if let Some(idem) = explicit_idem {
                if row_queue == queue
                    && (row_type.is_empty() || row_type == act_type)
                    && inp.get("idempotency_key").and_then(Value::as_str) == Some(idem)
                {
                    return Ok(Some(row));
                }
            }
            if row_queue == queue
                && (row_type.is_empty() || row_type == act_type)
                && compute_dedup_key(ns, row_queue, act_type, inp, None) == dedup_key
            {
                return Ok(Some(row));
            }
        }
    }
    Ok(None)
}

struct DedupAttachmentMeta<'a> {
    queue: &'a str,
    machine_name: &'a str,
    machine_status: &'a str,
    sched_to_close: &'a str,
    dedup_key: &'a str,
    dedup_reason: &'a str,
    worker_budget_secs: Option<u64>,
    client_wait_timeout_seconds: Option<f64>,
}

fn format_dedup_attachment(existing: Value, meta: &DedupAttachmentMeta<'_>) -> Value {
    let mut obj = match existing {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let exec_ref = obj.get("execution").and_then(Value::as_object);
    let resolved_id = exec_ref
        .and_then(|e| e.get("workflowId"))
        .or_else(|| obj.get("activityId"))
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let resolved_run = exec_ref
        .and_then(|e| e.get("runId"))
        .or_else(|| obj.get("runId"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| resolved_id.clone());

    obj.insert("id".into(), json!(resolved_id));
    obj.insert("activityId".into(), json!(resolved_id));
    obj.insert("activity_id".into(), json!(resolved_id));
    obj.insert("runId".into(), json!(resolved_run));
    obj.insert("run_id".into(), json!(resolved_run));
    obj.entry("taskQueue".to_string())
        .or_insert_with(|| json!(meta.queue));
    obj.entry("task_queue".to_string())
        .or_insert_with(|| json!(meta.queue));
    obj.entry("machine".to_string())
        .or_insert_with(|| json!(meta.machine_name));
    obj.entry("machine_status".to_string())
        .or_insert_with(|| json!(meta.machine_status));
    obj.entry("scheduleToCloseTimeout".to_string())
        .or_insert_with(|| json!(meta.sched_to_close));
    obj.insert("deduplicated".into(), json!(true));
    obj.insert("existing".into(), json!(true));
    obj.insert("dedup_key".into(), json!(meta.dedup_key));
    obj.insert("dedup_reason".into(), json!(meta.dedup_reason));
    obj.insert(
        "worker_budget_seconds".into(),
        match meta.worker_budget_secs {
            Some(s) => json!(s),
            None => Value::Null,
        },
    );
    obj.insert(
        "client_wait_timeout_seconds".into(),
        match meta.client_wait_timeout_seconds {
            Some(s) => json!(s),
            None => Value::Null,
        },
    );
    let next_action = if meta.dedup_reason == "reused_completed_idempotent_result" {
        "idempotency key already completed — reusing cached result (pass --force-new to intentionally rerun)"
    } else {
        "identical job is already in flight — attached to existing job (pass --wait to await completion, or --force-new to spawn a parallel copy)"
    };
    obj.insert("next_action".into(), json!(next_action));
    Value::Object(obj)
}

async fn dispatch_single_gpu_activity(
    seam: &Seam,
    opts: &GpuQueueDispatchOptions,
    ns: &str,
    act_type: &str,
    target: &str,
    machine_status: &str,
) -> Result<Value> {
    let raw_target = target.trim();
    let is_targeted = !raw_target.is_empty()
        && !raw_target.eq_ignore_ascii_case("any")
        && raw_target != DEFAULT_JOBS_NAMESPACE;
    let machine_name = if is_targeted {
        raw_target.strip_prefix("gpu:").unwrap_or(raw_target)
    } else {
        "any"
    };
    let queue = resolve_task_queue(Some(raw_target));
    let sched_to_close = if is_targeted { "72h" } else { "24h" };
    let when_idle_only = !opts.allow_when_busy;

    let mut enriched_input = Map::new();
    enriched_input.insert("command".into(), json!(opts.command));
    enriched_input.insert("when_idle_only".into(), json!(when_idle_only));
    enriched_input.insert("allow_when_busy".into(), json!(opts.allow_when_busy));
    if is_targeted {
        enriched_input.insert("target_machine".into(), json!(machine_name));
    }
    if let Some(ref backend) = opts.backend {
        let upper = backend.trim().to_ascii_uppercase();
        if !upper.is_empty() {
            enriched_input.insert("required_backend".into(), json!(upper));
        }
    }
    if let Some(min_gb) = opts.min_memory_gb {
        enriched_input.insert("min_memory_gb".into(), json!(min_gb));
    }
    if let Some(ref study) = opts.study_id {
        if !study.trim().is_empty() {
            enriched_input.insert("study_id".into(), json!(study.trim()));
        }
    }
    if let Some(ref exp) = opts.experiment_id {
        if !exp.trim().is_empty() {
            enriched_input.insert("experiment_id".into(), json!(exp.trim()));
        }
    }
    if let Some(ref fam) = opts.zoo_family {
        if !fam.trim().is_empty() {
            enriched_input.insert("zoo_family".into(), json!(fam.trim().to_ascii_lowercase()));
        }
    }
    if let Some(ref sp) = opts.species {
        if !sp.trim().is_empty() {
            enriched_input.insert("species".into(), json!(sp.trim().to_ascii_lowercase()));
        }
    }
    if let Some(ref lin) = opts.lineage_id {
        if !lin.trim().is_empty() {
            enriched_input.insert("lineage_id".into(), json!(lin.trim()));
        }
    }
    if let Some(ref hyp) = opts.hypothesis_id {
        if !hyp.trim().is_empty() {
            enriched_input.insert("hypothesis_id".into(), json!(hyp.trim()));
        }
    }
    if let Some(ref model) = opts.agent_model {
        if !model.trim().is_empty() {
            enriched_input.insert("agent_model".into(), json!(model.trim()));
        }
    }
    if let Some(ref harness) = opts.agent_harness {
        if !harness.trim().is_empty() {
            enriched_input.insert("agent_harness".into(), json!(harness.trim()));
        }
    }
    if let Some(ref mcp) = opts.mcp_client {
        if !mcp.trim().is_empty() {
            enriched_input.insert("mcp_client".into(), json!(mcp.trim()));
        }
    }
    if let Some(ref group) = opts.experiment_group {
        if !group.trim().is_empty() {
            enriched_input.insert("experiment_group".into(), json!(group.trim()));
        }
    }
    if let Some(by) = build_scientist_v1_by(
        opts.agent_model.as_deref(),
        opts.agent_harness.as_deref(),
        opts.mcp_client.as_deref(),
        opts.experiment_group.as_deref(),
    ) {
        enriched_input.insert("by".into(), json!(by));
    }
    if let Some(ref pin) = opts.reproducibility {
        enriched_input.insert("reproducibility".into(), json!(pin));
    }
    if let Some(secs) = opts.max_compute_seconds {
        if secs == 0 {
            bail!("max_compute_seconds must be > 0");
        }
        enriched_input.insert("max_compute_seconds".into(), json!(secs));
    }
    let resolved_start_to_close = match opts.max_compute_seconds {
        Some(secs) => format!("{}s", secs.max(60)),
        None => "1800s".to_string(),
    };
    let client_wait_timeout_seconds = opts.wait.then(|| {
        opts.wait_timeout_seconds
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS) as f64
    });

    let explicit_idem = opts
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let dedup_key = compute_dedup_key(ns, &queue, act_type, &enriched_input, explicit_idem);
    enriched_input.insert("_dedup_key".into(), json!(dedup_key));

    let (jid, rid, req_id) = if opts.force_new {
        let jid = format!("job-{}-{}", Utc::now().timestamp_millis(), &dedup_key[..12]);
        let rid = jid.clone();
        let req_id = format!("req-{jid}");
        if opts.dry_run {
            return Ok(json!({
                "dry_run": true,
                "would_dispatch": true,
                "deduplicated": false,
                "existing": false,
                "id": jid,
                "activityId": jid,
                "runId": rid,
                "taskQueue": queue,
                "machine": machine_name,
                "machine_status": machine_status,
                "dedup_key": dedup_key,
                "worker_budget_seconds": opts.max_compute_seconds,
                "input": Value::Object(enriched_input),
            }));
        }
        (jid, rid, req_id)
    } else {
        let strict = explicit_idem.is_some();
        let base_id = if strict {
            format!("idem-{}", &dedup_key[..16])
        } else {
            format!("job-{}", &dedup_key[..16])
        };
        let suffix_prefix = if strict { "r" } else { "g" };

        let (resolved_slot, mut existing, mut reason) =
            resolve_idempotent_slot(seam, ns, &base_id, strict, suffix_prefix).await?;
        if existing.is_none() {
            if let Some(found) = find_active_duplicate_in_namespace(
                seam,
                ns,
                &queue,
                act_type,
                &dedup_key,
                explicit_idem,
            )
            .await?
            {
                existing = Some(found);
                reason = "attached_to_inflight_activity";
            }
        }
        if let Some(existing_job) = existing {
            let attached = format_dedup_attachment(
                existing_job,
                &DedupAttachmentMeta {
                    queue: &queue,
                    machine_name,
                    machine_status,
                    sched_to_close,
                    dedup_key: &dedup_key,
                    dedup_reason: reason,
                    worker_budget_secs: opts.max_compute_seconds,
                    client_wait_timeout_seconds,
                },
            );
            if opts.dry_run {
                return Ok(json!({
                    "dry_run": true,
                    "would_dispatch": false,
                    "deduplicated": true,
                    "existing": true,
                    "dedup_key": dedup_key,
                    "dedup_reason": reason,
                    "id": attached.get("id").cloned().unwrap_or(Value::Null),
                    "runId": attached.get("runId").cloned().unwrap_or(Value::Null),
                    "status": attached.get("status").cloned().unwrap_or(Value::Null),
                    "taskQueue": queue,
                    "machine": machine_name,
                    "existing_job": attached,
                }));
            }
            return Ok(attached);
        }

        let jid = resolved_slot;
        let rid = jid.clone();
        let req_id = format!("req-{jid}");
        if opts.dry_run {
            return Ok(json!({
                "dry_run": true,
                "would_dispatch": true,
                "deduplicated": false,
                "existing": false,
                "id": jid,
                "activityId": jid,
                "runId": rid,
                "taskQueue": queue,
                "machine": machine_name,
                "machine_status": machine_status,
                "dedup_key": dedup_key,
                "worker_budget_seconds": opts.max_compute_seconds,
                "input": Value::Object(enriched_input),
            }));
        }
        (jid, rid, req_id)
    };

    let body = json!({
        "id": jid,
        "activityId": jid,
        "runId": rid,
        "type": act_type,
        "activityType": { "name": act_type },
        "taskQueue": queue,
        "input": Value::Object(enriched_input.clone()),
        "retryPolicy": {
            "initialInterval": "5s",
            "backoffCoefficient": 2.0,
            "maximumInterval": "60s",
            "maximumAttempts": 8,
        },
        "heartbeatTimeout": "60s",
        "startToCloseTimeout": resolved_start_to_close,
        "scheduleToCloseTimeout": sched_to_close,
        "requestId": req_id,
    });

    let path = crate::runtime::jobs::workflow_activities_path(ns);
    let resp = seam
        .send_json(
            Method::POST,
            &path,
            &[],
            Some(body),
            "dispatch shared gpu queue activity",
        )
        .await?;

    let mut out = match resp {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let exec_ref = out.get("execution").and_then(Value::as_object);
    let resolved_id = exec_ref
        .and_then(|e| e.get("workflowId"))
        .or_else(|| out.get("activityId"))
        .or_else(|| out.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| jid.clone());
    let resolved_run = exec_ref
        .and_then(|e| e.get("runId"))
        .or_else(|| out.get("runId"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| rid.clone());

    out.entry("id".to_string())
        .or_insert_with(|| json!(resolved_id));
    out.entry("activityId".to_string())
        .or_insert_with(|| json!(resolved_id));
    out.entry("activity_id".to_string())
        .or_insert_with(|| json!(resolved_id));
    out.entry("runId".to_string())
        .or_insert_with(|| json!(resolved_run));
    out.entry("run_id".to_string())
        .or_insert_with(|| json!(resolved_run));
    out.entry("taskQueue".to_string())
        .or_insert_with(|| json!(queue));
    out.entry("task_queue".to_string())
        .or_insert_with(|| json!(queue));
    out.entry("machine".to_string())
        .or_insert_with(|| json!(machine_name));
    out.entry("machine_status".to_string())
        .or_insert_with(|| json!(machine_status));
    out.entry("scheduleToCloseTimeout".to_string())
        .or_insert_with(|| json!(sched_to_close));
    out.entry("requestId".to_string())
        .or_insert_with(|| json!(req_id));
    out.entry("input".to_string())
        .or_insert_with(|| Value::Object(enriched_input));
    out.entry("deduplicated".to_string())
        .or_insert_with(|| json!(false));
    out.entry("existing".to_string())
        .or_insert_with(|| json!(false));
    out.insert("dedup_key".into(), json!(dedup_key));
    out.insert(
        "worker_budget_seconds".into(),
        match opts.max_compute_seconds {
            Some(s) => json!(s),
            None => Value::Null,
        },
    );
    out.insert(
        "client_wait_timeout_seconds".into(),
        match client_wait_timeout_seconds {
            Some(s) => json!(s),
            None => Value::Null,
        },
    );
    let _ = runtime::jobs::record_last_run(
        &resolved_id,
        ns,
        Some(machine_name),
        opts.activity_type
            .as_deref()
            .unwrap_or(DEFAULT_ACTIVITY_TYPE),
    );
    let has_science_tracking = opts.study_id.is_some()
        || opts.experiment_id.is_some()
        || opts.agent_model.is_some()
        || opts.agent_harness.is_some()
        || opts.experiment_group.is_some();
    if has_science_tracking {
        let track_attr = ResolvedAgentAttribution {
            agent_model: opts.agent_model.clone(),
            agent_harness: opts.agent_harness.clone(),
            mcp_client: opts
                .mcp_client
                .clone()
                .unwrap_or_else(|| format!("hanzo-cli@{}", env!("CARGO_PKG_VERSION"))),
            experiment_group: opts.experiment_group.clone(),
        };
        record_science_operation_best_effort(
            seam,
            ScienceOperationRecord {
                run_id: &resolved_run,
                study_id: opts.study_id.as_deref(),
                benchmark_id: Some(act_type),
                candidate_id: None,
                attr: &track_attr,
                kind: "execute",
                surface: "/v1/eval",
                status: "running",
                summary: Some(format!("dispatched {act_type} to {queue}")),
            },
        )
        .await;
    }
    Ok(Value::Object(out))
}

struct SseWaitState<'a> {
    ns: &'a str,
    job_id: &'a str,
    run_id: &'a str,
    event_kind: String,
    data_lines: Vec<String>,
    seen_defers: i64,
    deadline: Instant,
    hard_deadline: Instant,
    base_budget: Duration,
}

impl<'a> SseWaitState<'a> {
    fn note_defer(&mut self, defer_count: i64) {
        if defer_count > self.seen_defers {
            let delta = (defer_count - self.seen_defers) as u32;
            let per_defer = (self.base_budget / 4)
                .max(Duration::from_millis(50))
                .min(Duration::from_secs(30));
            let next = self.deadline + per_defer.saturating_mul(delta);
            self.deadline = next.min(self.hard_deadline);
            self.seen_defers = defer_count;
        }
    }

    fn feed_line(&mut self, line: &str) -> Option<String> {
        if line.starts_with(':') {
            return None;
        }
        if line.is_empty() {
            let result = if !self.data_lines.is_empty() {
                let payload = self.data_lines.join("\n");
                self.data_lines.clear();
                self.handle_event(&payload)
            } else {
                None
            };
            self.event_kind.clear();
            return result;
        }
        if let Some(ev) = line.strip_prefix("event:") {
            self.event_kind = ev.trim().to_string();
        } else if let Some(data) = line.strip_prefix("data:") {
            self.data_lines.push(data.trim_start().to_string());
        }
        None
    }

    fn handle_event(&mut self, payload: &str) -> Option<String> {
        let ev: Value = serde_json::from_str(payload).ok()?;
        let obj = ev.as_object()?;
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.event_kind);
        let ev_ns = obj.get("namespace").and_then(Value::as_str).unwrap_or("");
        let ev_wf = obj
            .get("workflow_id")
            .or_else(|| obj.get("activityId"))
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let ev_run = obj
            .get("run_id")
            .or_else(|| obj.get("runId"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let ns_ok = ev_ns.is_empty() || ev_ns == self.ns;
        let run_ok = ev_run.is_empty() || ev_run == self.run_id;
        if !(ns_ok && ev_wf == self.job_id && run_ok) {
            return None;
        }
        if kind == "activity.deferred" {
            let dc = obj
                .get("data")
                .and_then(Value::as_object)
                .and_then(|d| d.get("deferCount"))
                .and_then(Value::as_i64)
                .unwrap_or(1);
            self.note_defer(dc);
            return None;
        }
        if TERMINAL_SSE_EVENTS.contains(&kind) {
            return Some(kind.to_string());
        }
        None
    }
}

/// Wait for a GPU queue activity via immediate status pre-check + live native
/// binary ZAP v2 stream (`/v1/ws`), with loopback-only local dev fallback to
/// `GET /v1/flow/events?namespace=<ns>`, then fetch final activity details.
async fn wait_gpu_job(
    seam: &Seam,
    ns: &str,
    job_id: &str,
    run_id: &str,
    timeout: Duration,
) -> Result<Value> {
    let base_budget = timeout.max(Duration::from_millis(50));
    let start = Instant::now();
    let mut state = SseWaitState {
        ns,
        job_id,
        run_id,
        event_kind: String::new(),
        data_lines: Vec::new(),
        seen_defers: 0,
        deadline: start + base_budget,
        hard_deadline: start
            + std::cmp::max(
                base_budget.saturating_mul(3),
                base_budget + Duration::from_secs(120),
            ),
        base_budget,
    };
    let mut reconnect_attempt: u32 = 0;
    let mut zap_cursor: u64 = 0;

    loop {
        let snap0 = describe_activity(seam, ns, job_id, run_id).await?;
        if is_terminal_activity(&snap0) {
            return Ok(snap0);
        }
        if let Some(dc) = snap0.get("deferCount").and_then(Value::as_i64) {
            state.note_defer(dc);
        }

        let remaining = state.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let mut slice = [snap0];
            annotate_waiting_jobs(seam, &mut slice).await;
            let last = &slice[0];
            let st = activity_state(last);
            let dc = last
                .get("deferCount")
                .and_then(Value::as_i64)
                .unwrap_or(state.seen_defers);
            let busy = last
                .get("lastBusyReason")
                .and_then(Value::as_str)
                .unwrap_or("");
            let why = last.get("waiting_on").and_then(Value::as_str).unwrap_or("");
            let mut suffix = String::new();
            if dc > 0 || !busy.is_empty() {
                suffix.push_str(&format!(", deferCount={dc}, lastBusyReason={busy:?}"));
            }
            if !why.is_empty() {
                suffix.push_str(&format!(", waiting_on={why:?}"));
            }
            bail!("timed out waiting for gpu job {job_id:?} (last state: {st:?}{suffix})");
        }

        let base = seam.http_base_url();
        let token_str = seam.current_token()?;
        let token = (!token_str.trim().is_empty()).then_some(token_str.as_str());
        let org = seam.org.as_deref();
        let topic = hanzo_client::zap_stream::topic_for_namespace(org, ns);
        let connect_timeout = remaining.min(Duration::from_secs(30));

        let mut terminal_event: Option<String> = None;
        let mut use_local_sse_fallback = false;

        match hanzo_client::zap_stream::ZapStream::connect(
            &base,
            token,
            org,
            &topic,
            zap_cursor,
            connect_timeout,
        )
        .await
        {
            Ok(mut stream) => loop {
                let rem = state.deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    let _ = stream.close().await;
                    break;
                }
                match tokio::time::timeout(rem, stream.next_event()).await {
                    Ok(Ok(Some(raw))) => {
                        zap_cursor = zap_cursor.max(raw.seq);
                        if let Some(ev) = state.handle_event(&raw.payload_str()) {
                            terminal_event = Some(ev);
                            let _ = stream.close().await;
                            break;
                        }
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(_)) => {
                        reconnect_attempt = reconnect_attempt.saturating_add(1);
                        break;
                    }
                    Err(_) => {
                        let _ = stream.close().await;
                        break;
                    }
                }
            },
            Err(err) if crate::runtime::flow_stream::is_local_ws_unsupported(&base, &err) => {
                use_local_sse_fallback = true;
            }
            Err(hanzo_client::Error::Api { status, body })
                if matches!(status, 401 | 403 | 404 | 405 | 501) =>
            {
                return Err(HttpStatusError {
                    path: hanzo_client::zap_stream::CANONICAL_WS_PATH.to_string(),
                    status,
                    hint: None,
                    detail: body.to_string(),
                }
                .into());
            }
            Err(_) => {
                reconnect_attempt = reconnect_attempt.saturating_add(1);
                let rem = state.deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    continue;
                }
                let backoff = Duration::from_millis(250 * (1_u64 << reconnect_attempt.min(5)))
                    .min(Duration::from_secs(5))
                    .min(rem);
                tokio::time::sleep(backoff).await;
                continue;
            }
        }

        if use_local_sse_fallback {
            let query = vec![format!("namespace={ns}")];
            let mut resp = match seam
                .open_sse(FLOW_EVENTS_PATH, &query, connect_timeout)
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    if let Some(http) = err.downcast_ref::<HttpStatusError>() {
                        if matches!(http.status, 401 | 403 | 404 | 405 | 501) {
                            return Err(err);
                        }
                    }
                    reconnect_attempt = reconnect_attempt.saturating_add(1);
                    let rem = state.deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        continue;
                    }
                    let backoff = Duration::from_millis(250 * (1_u64 << reconnect_attempt.min(5)))
                        .min(Duration::from_secs(5))
                        .min(rem);
                    tokio::time::sleep(backoff).await;
                    continue;
                }
            };

            let mut buf = String::new();
            loop {
                let rem = state.deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, resp.chunk()).await {
                    Ok(Ok(Some(bytes))) => {
                        buf.push_str(&String::from_utf8_lossy(&bytes));
                        while let Some(nl) = buf.find('\n') {
                            let line = buf[..nl].trim_end_matches('\r').to_string();
                            buf.drain(..=nl);
                            if let Some(ev) = state.feed_line(&line) {
                                terminal_event = Some(ev);
                                break;
                            }
                        }
                        if terminal_event.is_some() {
                            break;
                        }
                    }
                    Ok(Ok(None)) => {
                        if !buf.is_empty() {
                            let line = buf.trim_end_matches('\r').to_string();
                            buf.clear();
                            if let Some(ev) = state.feed_line(&line) {
                                terminal_event = Some(ev);
                            }
                        }
                        if terminal_event.is_none() && !state.data_lines.is_empty() {
                            if let Some(ev) = state.feed_line("") {
                                terminal_event = Some(ev);
                            }
                        }
                        break;
                    }
                    Ok(Err(_)) => {
                        reconnect_attempt = reconnect_attempt.saturating_add(1);
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        if let Some(ev_kind) = terminal_event {
            let mut final_snap = describe_activity(seam, ns, job_id, run_id).await?;
            if let Some(obj) = final_snap.as_object_mut() {
                obj.insert("terminal_event".into(), json!(ev_kind));
            }
            return Ok(final_snap);
        }

        let snap = describe_activity(seam, ns, job_id, run_id).await?;
        if is_terminal_activity(&snap) {
            return Ok(snap);
        }

        let rem = state.deadline.saturating_duration_since(Instant::now());
        if !rem.is_zero() {
            reconnect_attempt = reconnect_attempt.saturating_add(1);
            let backoff = Duration::from_millis(250 * (1_u64 << reconnect_attempt.min(5)))
                .min(Duration::from_secs(5))
                .min(rem);
            tokio::time::sleep(backoff).await;
        }
    }
}

/// Orchestrate busy-aware shared cloud GPU queue dispatch through `/v1/workflow/namespaces/<ns>/activities`.
pub(crate) async fn dispatch_gpu_queue(
    seam: &Seam,
    opts: &GpuQueueDispatchOptions,
) -> Result<Value> {
    if opts.command.trim().is_empty() {
        bail!("--command is required for science dispatch");
    }
    let ns = opts
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_JOBS_NAMESPACE);
    let act_type = opts
        .activity_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ACTIVITY_TYPE);

    let explicit_targets: Vec<String> = parse_targets(opts.target.as_deref())
        .into_iter()
        .filter(|t| !t.eq_ignore_ascii_case("any") && t != DEFAULT_JOBS_NAMESPACE)
        .collect();

    let mut dispatched: Vec<Value> = Vec::new();
    let multi_mode = opts.fanout || explicit_targets.len() > 1;

    if !explicit_targets.is_empty() {
        let mut status_map: std::collections::HashMap<String, &'static str> =
            std::collections::HashMap::new();
        if let Ok(machines) = fetch_machines(seam, false, true, None, None, None).await {
            for m in machines {
                let st = m
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let label = if ONLINE_MACHINE_STATES.contains(&st.as_str()) {
                    "online"
                } else {
                    "queued_until_online"
                };
                for key in ["id", "hostname"] {
                    if let Some(v) = m.get(key).and_then(Value::as_str) {
                        let lower = v.to_ascii_lowercase();
                        status_map.insert(lower.clone(), label);
                        if let Some(stripped) = lower.strip_suffix("-hanzod") {
                            status_map.insert(stripped.to_string(), label);
                        }
                    }
                }
            }
        }
        for raw_t in &explicit_targets {
            let clean_t = raw_t.strip_prefix("gpu:").unwrap_or(raw_t);
            let m_status = status_map
                .get(&clean_t.to_ascii_lowercase())
                .copied()
                .unwrap_or("queued_until_online");
            dispatched.push(
                dispatch_single_gpu_activity(seam, opts, ns, act_type, clean_t, m_status).await?,
            );
        }
    } else {
        let mut machines = match fetch_machines(
            seam,
            !opts.allow_when_busy,
            false,
            None,
            opts.backend.as_deref(),
            None,
        )
        .await
        {
            Ok(list) => list,
            Err(err) if is_science_unavailable_error(&err) => Vec::new(),
            Err(err) => return Err(err),
        };
        if let Some(min_gb) = opts.min_memory_gb {
            machines.retain(|m| {
                let mem = machine_memory_gb(m);
                mem <= 0.0 || mem >= min_gb
            });
        }
        fn machine_sort_key(m: &Value) -> (bool, bool, u64, u64, &str) {
            let idle = !m.get("busy").and_then(Value::as_bool).unwrap_or(false);
            let has_gpu = m
                .get("gpus")
                .and_then(Value::as_array)
                .is_some_and(|g| !g.is_empty());
            let mem_centi = (machine_memory_gb(m) * 100.0).round() as u64;
            let cpus = m.get("cpus").and_then(Value::as_u64).unwrap_or(0);
            let id = m.get("id").and_then(Value::as_str).unwrap_or("");
            (idle, has_gpu, mem_centi, cpus, id)
        }
        machines.sort_by(|a, b| machine_sort_key(b).cmp(&machine_sort_key(a)));

        if opts.fanout {
            let targets: Vec<String> = if machines.is_empty() {
                vec!["any".to_string()]
            } else {
                machines
                    .iter()
                    .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_string))
                    .collect()
            };
            for t in &targets {
                let m_status = if t == "any" {
                    "queued_until_online"
                } else {
                    "online"
                };
                dispatched.push(
                    dispatch_single_gpu_activity(seam, opts, ns, act_type, t, m_status).await?,
                );
            }
        } else {
            let chosen = machines
                .first()
                .and_then(|m| m.get("id").and_then(Value::as_str))
                .unwrap_or("any");
            let m_status = if chosen != "any" {
                "online"
            } else {
                "queued_until_online"
            };
            dispatched.push(
                dispatch_single_gpu_activity(seam, opts, ns, act_type, chosen, m_status).await?,
            );
        }
    }

    if opts.wait && !opts.dry_run {
        let wait_secs = opts
            .wait_timeout_seconds
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
        let timeout = Duration::from_secs(wait_secs.max(1));
        let mut completed = Vec::with_capacity(dispatched.len());
        for d in dispatched {
            if d.get("deduplicated")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && is_terminal_activity(&d)
            {
                completed.push(d);
                continue;
            }
            let job_id = d
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let run_id = d
                .get("runId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&job_id)
                .to_string();
            let mut res = wait_gpu_job(seam, ns, &job_id, &run_id, timeout).await?;
            if let Some(obj) = res.as_object_mut() {
                for key in [
                    "taskQueue",
                    "task_queue",
                    "machine",
                    "machine_status",
                    "worker_budget_seconds",
                    "deduplicated",
                    "existing",
                    "dedup_key",
                    "dedup_reason",
                ] {
                    if let Some(v) = d.get(key) {
                        obj.entry(key.to_string()).or_insert_with(|| v.clone());
                    }
                }
                obj.insert(
                    "client_wait_timeout_seconds".into(),
                    json!(wait_secs as f64),
                );
            }
            completed.push(res);
        }
        dispatched = completed;
    }

    if !multi_mode && dispatched.len() == 1 {
        Ok(dispatched.into_iter().next().unwrap())
    } else {
        Ok(json!({
            "namespace": ns,
            "count": dispatched.len(),
            "data": dispatched,
        }))
    }
}

async fn dispatch_science_command(
    cfg: &mut Config,
    seam: &Seam,
    args: DispatchJobArgs,
    default_json: bool,
) -> Result<()> {
    let as_json = args.exec.json || default_json;
    if args.exec.dry_run && args.target.is_none() && args.command.is_none() {
        let req = args.exec.to_request("science.dispatch", None, false)?;
        let (plan, _) = runtime::resolve_placement_live(cfg, &req).await?;
        return runtime::emit_plan(&plan, as_json);
    }
    if args.exec.dry_run
        && (args.exec.on.is_some()
            || args.exec.gpu.is_some()
            || args.exec.vram.is_some()
            || args.exec.budget.is_some()
            || args.exec.timeout.is_some())
    {
        let req = args.exec.to_request("science.dispatch", None, false)?;
        let (plan, _) = runtime::resolve_placement_live(cfg, &req).await?;
        return runtime::emit_plan(&plan, as_json);
    }
    if args.uses_gpu_queue() {
        let opts = args.into_gpu_queue_options()?;
        let val = dispatch_gpu_queue(seam, &opts).await?;
        emit(&val, as_json)
    } else {
        let req = args.into_request()?;
        let receipt = dispatch_research_job(seam, &req).await?;
        emit(&serde_json::to_value(receipt)?, as_json)
    }
}

async fn lookup_item_with_research_fallback(
    seam: &Seam,
    science_path: &str,
    research_path: &str,
    id: &str,
    keys: &[&str],
    label: &str,
) -> Result<Option<Value>> {
    let q = vec![("id".to_string(), id.to_string())];
    let confined = seam
        .current_token()
        .map(|tok| confined_science_route(&tok, research_path))
        .unwrap_or(false);

    match send_with_fallback(
        seam,
        Method::GET,
        science_path,
        &q,
        None,
        research_path,
        &q,
        None,
        label,
    )
    .await
    {
        Ok(val) => {
            if let Some(found) = extract_matching_item(&val, id, keys) {
                return Ok(Some(found));
            }
            // `/v1/science/*` may return HTTP 200 for a separate store (e.g.
            // science studies vs research studies) or omit query filtering;
            // query `/v1/research/*` directly when not already confined to it.
            if !confined {
                let fq = encode_query(&q);
                match seam
                    .send_json(
                        Method::GET,
                        research_path,
                        &fq,
                        None,
                        &format!("{label} (research {research_path})"),
                    )
                    .await
                {
                    Ok(rval) => {
                        if let Some(found) = extract_matching_item(&rval, id, keys) {
                            return Ok(Some(found));
                        }
                    }
                    Err(err) if is_science_unavailable_error(&err) => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(None)
        }
        Err(err) if is_science_unavailable_error(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Resolve status by ID across `run` -> `study` -> `job` in order.
pub(crate) async fn lookup_status(
    seam: &Seam,
    id: &str,
    run_id: Option<&str>,
    namespace: &str,
) -> Result<Value> {
    let id = id.trim();
    if id.is_empty() {
        bail!("status requires a non-empty id");
    }

    if let Some(found) = lookup_item_with_research_fallback(
        seam,
        "/v1/science/runs",
        "/v1/research/runs",
        id,
        &["data", "runs"],
        "lookup science run status",
    )
    .await?
    {
        return Ok(json!({ "kind": "run", "id": id, "data": found }));
    }

    if let Some(found) = lookup_item_with_research_fallback(
        seam,
        "/v1/science/studies",
        "/v1/research/studies",
        id,
        &["data", "studies"],
        "lookup science study status",
    )
    .await?
    {
        return Ok(json!({ "kind": "study", "id": id, "data": found }));
    }

    match get_job(seam, namespace, id, run_id).await {
        Ok(val) => Ok(json!({ "kind": "job", "id": id, "data": val })),
        Err(err) if is_science_unavailable_error(&err) => {
            bail!("no run, study, or job found with id {id:?}")
        }
        Err(err) => Err(err),
    }
}

/// The 64 lowercase hex digits of a `sha256:<hex>` or bare hash.
fn artifact_digest_of(raw: &str) -> Result<String> {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("expected a sha256 as 64 hex digits, optionally prefixed `sha256:` (got {raw:?})");
    }
    Ok(hex.to_ascii_lowercase())
}

const ARTIFACT_ERR_CLIP: usize = 300;

fn clip_artifact_error(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.len() <= ARTIFACT_ERR_CLIP {
        return text.to_string();
    }
    let mut end = ARTIFACT_ERR_CLIP;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... ({} bytes)", &text[..end], text.len())
}

fn write_artifact_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to write through the symlink {}", path.display());
        }
        if meta.is_dir() {
            bail!("{} is a directory", path.display());
        }
    }
    let name = path
        .file_name()
        .with_context(|| format!("{} names no file", path.display()))?;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => std::path::Path::new("."),
    };
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);
    let result = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("failed to write {}", path.display()));
    }
    Ok(())
}

/// Fetch one recorded research artifact and verify its bytes against its SHA-256 digest.
pub async fn fetch_artifact(seam: &Seam, sha256: &str) -> Result<Vec<u8>> {
    let want = artifact_digest_of(sha256)?;
    let (status, bytes) = seam
        .fetch_bytes(&format!("/v1/research/artifacts/{}", enc(&want)))
        .await?;
    if status == 401 {
        bail!(
            "artifact {want}: {}",
            crate::commands::product::SIGNED_OUT_HINT
        );
    }
    if !(200..300).contains(&status) {
        bail!(
            "artifact {want} failed ({status}): {}",
            clip_artifact_error(&bytes)
        );
    }
    let got: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if got != want {
        bail!("artifact bytes hash to {got}, not the {want} that was asked for");
    }
    Ok(bytes)
}

pub async fn run(cfg: &mut Config, args: ScienceArgs) -> Result<()> {
    let default_json = args.json;
    match args.command {
        Some(ScienceCommand::Who(who_args)) => {
            return crate::commands::science_who::run(cfg, who_args, default_json).await;
        }
        Some(ScienceCommand::Status(StatusArgs { id: None, json, .. })) => {
            return crate::commands::science_who::run(
                cfg,
                crate::commands::science_who::WhoArgs {
                    json,
                    ..Default::default()
                },
                default_json,
            )
            .await;
        }
        Some(ScienceCommand::Eval(eval_args)) => {
            return crate::commands::eval::run(cfg, *eval_args).await;
        }
        Some(ScienceCommand::Wedge { args }) => {
            return crate::commands::eval::run_gen_subcommand("wedge", args).await;
        }
        Some(ScienceCommand::Index { args }) => {
            return crate::commands::native_tools::science_index(args);
        }
        Some(ScienceCommand::Gate { args }) => {
            return crate::commands::native_tools::science_gate(args);
        }
        Some(ScienceCommand::Evolve(evolve_args)) => {
            let EvolveArgs {
                target,
                target_dims,
                protect_dims,
                study,
                benchmark,
                generations,
                population,
                exec,
            } = *evolve_args;
            let as_json = exec.json || default_json;
            let project = runtime::discover_cwd_project()?;
            let effective_protect = if protect_dims.is_empty() {
                let target_lower: std::collections::BTreeSet<String> = target_dims
                    .iter()
                    .map(|d| d.trim().to_ascii_lowercase())
                    .collect();
                project
                    .as_ref()
                    .map(|p| {
                        p.config
                            .science
                            .protect
                            .iter()
                            .filter(|d| !target_lower.contains(&d.trim().to_ascii_lowercase()))
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            } else {
                protect_dims
            };
            let (clean_targets, clean_protects) =
                crate::commands::science_highlevel::validate_evolve_dimensions(
                    &target_dims,
                    &effective_protect,
                )?;
            let model_name = target
                .or_else(|| exec.model.clone())
                .or_else(|| project.as_ref().and_then(|p| p.config.model.name.clone()));
            let req = exec.to_request_with_project(
                "science.evolve",
                model_name.clone(),
                false,
                project.as_ref(),
                None,
            )?;
            let (plan, seam) = runtime::resolve_placement_live(cfg, &req).await?;
            if exec.dry_run {
                if as_json {
                    let mut v = serde_json::to_value(&plan)?;
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("target_dimensions".to_string(), json!(clean_targets));
                        obj.insert("protected_dimensions".to_string(), json!(clean_protects));
                        obj.insert("generations".to_string(), json!(generations));
                        obj.insert("population".to_string(), json!(population));
                    }
                    println!("{}", serde_json::to_string_pretty(&v)?);
                    return Ok(());
                }
                return runtime::emit_plan(&plan, false);
            }
            if matches!(plan.mode, PlacementMode::Local) {
                bail!(
                    "local evolutionary runner requires a task suite; use `hanzo agent rsi run` or specify `--on <machine>` / `--on cloud`"
                );
            }
            let seam = match seam {
                Some(s) => s,
                None => Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?,
            };
            let mut cmd = format!(
                "hanzo science evolve --target {} --generations {generations} --population {population}",
                clean_targets.join(",")
            );
            if !clean_protects.is_empty() {
                cmd.push_str(&format!(" --protect {}", clean_protects.join(",")));
            }
            if let Some(m) = model_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cmd.push_str(&format!(" {m}"));
            }
            if let Some(s) = study.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cmd.push_str(&format!(" --study {s}"));
            }
            if let Some(b) = benchmark
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cmd.push_str(&format!(" --benchmark {b}"));
            }
            let out = dispatch_gpu_queue(
                &seam,
                &GpuQueueDispatchOptions {
                    command: cmd,
                    target: plan.dispatch_target(),
                    min_memory_gb: plan.vram_gib.map(|v| v as f64),
                    max_compute_seconds: plan.timeout_secs,
                    activity_type: Some("research.evolve".to_string()),
                    namespace: Some(DEFAULT_JOBS_NAMESPACE.to_string()),
                    study_id: study,
                    wait: plan.watch && !plan.detach,
                    wait_timeout_seconds: plan.timeout_secs,
                    reproducibility: plan.reproducibility.clone(),
                    ..Default::default()
                },
            )
            .await?;
            let receipt = runtime::receipt_from_dispatch(&plan, &out);
            return runtime::emit_receipt(&receipt, as_json);
        }
        _ => {}
    }
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;

    match args.command {
        None => {
            let val = send_with_fallback(
                &seam,
                Method::GET,
                "/v1/science",
                &[],
                None,
                "/v1/research",
                &[],
                None,
                "fetch Hanzo Science manifest",
            )
            .await?;
            emit(&val, default_json)
        }
        Some(ScienceCommand::Programs(opts)) => {
            let mut q = Vec::new();
            if let Some(limit) = opts.limit {
                q.push(("limit".to_string(), limit.to_string()));
            }
            let val = match seam
                .send_json(
                    Method::GET,
                    "/v1/science/programs",
                    &encode_query(&q),
                    None,
                    "list Hanzo Science programs",
                )
                .await
            {
                Ok(v) => v,
                Err(e) if is_science_unavailable_error(&e) => canonical_programs_json(),
                Err(e) => return Err(e),
            };
            emit(&apply_limit(val, opts.limit), opts.json || default_json)
        }
        Some(ScienceCommand::Studies(opts)) => {
            let mut q = Vec::new();
            if let Some(id) = opts.id {
                q.push(("id".to_string(), id));
            }
            if let Some(p) = opts.program {
                q.push(("program".to_string(), p));
            }
            if let Some(limit) = opts.limit {
                q.push(("limit".to_string(), limit.to_string()));
            }
            let val = send_with_fallback(
                &seam,
                Method::GET,
                "/v1/science/studies",
                &q,
                None,
                "/v1/research/studies",
                &q,
                None,
                "list science studies",
            )
            .await?;
            emit(&apply_limit(val, opts.limit), opts.json || default_json)
        }
        Some(ScienceCommand::Hypotheses(opts)) => {
            let mut q = Vec::new();
            if let Some(limit) = opts.limit {
                q.push(("limit".to_string(), limit.to_string()));
            }
            let val = send_with_fallback(
                &seam,
                Method::GET,
                "/v1/science/hypotheses",
                &q,
                None,
                "/v1/research/hypotheses",
                &q,
                None,
                "list science hypotheses",
            )
            .await?;
            emit(&apply_limit(val, opts.limit), opts.json || default_json)
        }
        Some(ScienceCommand::Protocol { action, json }) => {
            let as_json = json || default_json;
            match action {
                None | Some(ProtocolAction::Show { .. }) => {
                    let val = seam
                        .send_json(
                            Method::GET,
                            "/v1/research/standard",
                            &[],
                            None,
                            "fetch HIP-1400 science protocol conformance manifest",
                        )
                        .await?;
                    emit(&val, as_json)
                }
                Some(ProtocolAction::Validate {
                    study,
                    benchmark,
                    mode,
                    json: j,
                }) => {
                    validate_run_identity(&study, &benchmark, &mode)?;
                    let out = json!({
                        "valid": true,
                        "study_id": study,
                        "benchmark_id": benchmark,
                        "mode": mode,
                        "satisfies_confirmatory_gate": mode_satisfies_confirmatory(&mode),
                    });
                    emit(&out, as_json || j)
                }
            }
        }
        Some(ScienceCommand::Runs(opts)) => {
            let mut q = Vec::new();
            if let Some(s) = opts.study {
                q.push(("study".to_string(), s));
            }
            if let Some(b) = opts.benchmark {
                q.push(("benchmark".to_string(), b));
            }
            if let Some(c) = opts.candidate {
                q.push(("candidate".to_string(), c));
            }
            if let Some(v) = opts.agent_model {
                q.push(("agent_model".to_string(), v));
            }
            if let Some(v) = opts.agent_harness {
                q.push(("agent_harness".to_string(), v));
            }
            if let Some(v) = opts.mcp_client {
                q.push(("mcp_client".to_string(), v));
            }
            if let Some(v) = opts.experiment_group {
                q.push(("experiment_group".to_string(), v));
            }
            if let Some(limit) = opts.limit {
                q.push(("limit".to_string(), limit.to_string()));
            }
            let val = send_with_fallback(
                &seam,
                Method::GET,
                "/v1/science/runs",
                &q,
                None,
                "/v1/research/runs",
                &q,
                None,
                "list science runs",
            )
            .await?;
            emit(&apply_limit(val, opts.limit), opts.json || default_json)
        }
        Some(ScienceCommand::Run(create_args)) => {
            let as_json = default_json;
            let RunCreateArgs {
                target,
                id,
                study,
                benchmark,
                candidate,
                mode,
                split,
                expected_questions,
                answered,
                agent_model,
                agent_harness,
                mcp_client,
                experiment_group,
                retry,
                dispatch,
                kind,
                repo,
                git_ref,
                budget_micro_usd,
                timeout_seconds,
                idempotency_key,
                pool,
                command,
                notes,
                exec,
            } = *create_args;
            let j = exec.json;
            let target_opt = target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let study_opt = study
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let bench_opt = benchmark
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let attr = resolve_agent_attribution(
                agent_model,
                agent_harness,
                mcp_client,
                experiment_group,
            );
            let scientist_by = build_scientist_v1_by(
                attr.agent_model.as_deref(),
                attr.agent_harness.as_deref(),
                Some(attr.mcp_client.as_str()),
                attr.experiment_group.as_deref(),
            );

            // High-level ergonomic `hanzo science run <target>` (e.g. `hanzo science run satori`)
            if let (Some(tgt), None, None) = (&target_opt, &study_opt, &bench_opt) {
                crate::commands::science_highlevel::ensure_valid_study_mode(&mode)?;
                let req = exec.to_request("science.run", Some(tgt.clone()), false)?;
                let (plan, _) = runtime::resolve_placement_live(cfg, &req).await?;
                if exec.dry_run {
                    return runtime::emit_plan(&plan, as_json || j);
                }
                let run_cmd = command
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("hanzo science run {tgt}"));
                let out = dispatch_gpu_queue(
                    &seam,
                    &GpuQueueDispatchOptions {
                        command: run_cmd,
                        target: plan.dispatch_target(),
                        min_memory_gb: plan.vram_gib.map(|v| v as f64),
                        max_compute_seconds: timeout_seconds.or(plan.timeout_secs),
                        activity_type: Some("research.bench".to_string()),
                        namespace: Some(DEFAULT_JOBS_NAMESPACE.to_string()),
                        study_id: Some(tgt.clone()),
                        agent_model: attr.agent_model.clone(),
                        agent_harness: attr.agent_harness.clone(),
                        mcp_client: Some(attr.mcp_client.clone()),
                        experiment_group: attr.experiment_group.clone(),
                        idempotency_key: non_empty_opt(idempotency_key),
                        wait: plan.watch && !plan.detach,
                        wait_timeout_seconds: timeout_seconds.or(plan.timeout_secs),
                        ..Default::default()
                    },
                )
                .await?;
                let receipt = runtime::receipt_from_dispatch(&plan, &out);
                let _ = runtime::jobs::record_last_run(
                    &receipt.run_id,
                    DEFAULT_JOBS_NAMESPACE,
                    Some(&plan.display_target),
                    "science.run",
                );
                return runtime::emit_receipt(&receipt, as_json || j);
            }

            let study = study_opt.ok_or_else(|| {
                anyhow::anyhow!(
                    "pass a target (e.g. `hanzo science run satori`) or `--study <ID> --benchmark <ID>`"
                )
            })?;
            let benchmark = bench_opt.ok_or_else(|| {
                anyhow::anyhow!(
                    "`--benchmark <ID>` is required when `--study` is specified (and must differ from `--study`)"
                )
            })?;
            validate_run_identity(&study, &benchmark, &mode)?;
            if exec.dry_run {
                let req = exec.to_request(
                    "science.run",
                    target_opt
                        .clone()
                        .or_else(|| candidate.clone())
                        .or_else(|| attr.agent_model.clone()),
                    false,
                )?;
                let (plan, _) = runtime::resolve_placement_live(cfg, &req).await?;
                return runtime::emit_plan(&plan, as_json || j);
            }
            let budget_micro_usd = budget_micro_usd.or(exec.budget_micro_usd()?);
            let timeout_seconds = timeout_seconds.or(exec.timeout_secs()?);
            let agent_model = attr.agent_model.clone();
            let agent_harness = attr.agent_harness.clone();
            let mcp_client = attr.mcp_client.clone();
            let experiment_group = attr.experiment_group.clone();

            let run_id = id.unwrap_or_else(|| {
                let ts_ms = chrono::Utc::now().timestamp_millis();
                let pid = std::process::id();
                let model_slug = agent_model
                    .as_deref()
                    .map(|m| {
                        m.chars()
                            .map(|c| {
                                if c.is_ascii_alphanumeric() {
                                    c.to_ascii_lowercase()
                                } else {
                                    '-'
                                }
                            })
                            .collect::<String>()
                            .trim_matches('-')
                            .to_string()
                    })
                    .filter(|s| !s.is_empty());
                match model_slug {
                    Some(ms) => format!(
                        "{}-{}-{}-{}-{}",
                        study,
                        benchmark.replace('.', "-"),
                        ms,
                        ts_ms,
                        pid
                    ),
                    None => format!(
                        "{}-{}-{}-{}",
                        study,
                        benchmark.replace('.', "-"),
                        ts_ms,
                        pid
                    ),
                }
            });
            let mut science_body = json!({
                "run_id": run_id,
                "study_id": study,
                "benchmark_id": benchmark,
                "candidate_id": candidate,
                "mode": mode,
                "split": split,
                "expected_questions": expected_questions,
                "answered": answered,
                "agent_model": agent_model,
                "agent_harness": agent_harness,
                "mcp_client": mcp_client,
                "experiment_group": experiment_group,
                "retry": retry,
                "dispatch": dispatch,
                "execution_pool": pool,
                "command": command,
                "notes": notes,
            });
            if let Some(ref by) = scientist_by {
                science_body["by"] = json!(by);
            }
            let completion = if dispatch {
                "pending"
            } else if expected_questions > 0 && answered >= expected_questions {
                "complete"
            } else {
                "partial"
            };
            let op_status = if dispatch { "running" } else { completion };
            let mut fb_run = json!({
                "id": run_id,
                "study": study,
                "benchmark": benchmark,
                "split": split,
                "questions": expected_questions,
                "answered": if dispatch { 0 } else { answered },
                "completion": completion,
                "mcp_client": mcp_client,
                "notes": format!("mode={mode} | {}", notes.unwrap_or_default()),
            });
            if let Some(ref c) = candidate {
                fb_run["candidate"] = json!(c);
            }
            if let Some(ref m) = agent_model {
                fb_run["agent_model"] = json!(m);
            }
            if let Some(ref h) = agent_harness {
                fb_run["agent_harness"] = json!(h);
            }
            if let Some(ref g) = experiment_group {
                fb_run["experiment_group"] = json!(g);
            }
            if let Some(ref by) = scientist_by {
                fb_run["by"] = json!(by);
            }
            let candidate_opt = non_empty_opt(candidate);
            if dispatch {
                let live_token = seam.current_token()?;
                if confined_science_route(&live_token, "/v1/research/dispatch") {
                    let cmd = command
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "--command is required when dispatching a confined science run via /v1/research/dispatch"
                            )
                        })?
                        .to_string();
                    let req = ResearchDispatchRequest {
                        kind: kind.unwrap_or_else(|| "bench".to_string()),
                        repo: non_empty_opt(repo),
                        git_ref: non_empty_opt(git_ref),
                        command: cmd,
                        study_id: Some(study.clone()),
                        experiment_id: Some(run_id.clone()),
                        zoo_family: None,
                        species: None,
                        lineage_id: None,
                        hypothesis_id: None,
                        budget_micro_usd,
                        timeout_seconds,
                        idempotency_key: non_empty_opt(idempotency_key),
                        agent_model: agent_model.clone(),
                        agent_harness: agent_harness.clone(),
                        mcp_client: Some(mcp_client.clone()),
                        experiment_group: experiment_group.clone(),
                        by: scientist_by.clone(),
                    };
                    let receipt = dispatch_research_job(&seam, &req).await?;
                    let _ = runtime::jobs::record_last_run(
                        &receipt.id,
                        DEFAULT_JOBS_NAMESPACE,
                        None,
                        "science.run",
                    );
                    record_science_operation_best_effort(
                        &seam,
                        ScienceOperationRecord {
                            run_id: &receipt.id,
                            study_id: Some(&study),
                            benchmark_id: Some(&benchmark),
                            candidate_id: candidate_opt.as_deref(),
                            attr: &attr,
                            kind: "execute",
                            surface: "/v1/eval",
                            status: "running",
                            summary: Some(format!("dispatched research run {}", receipt.id)),
                        },
                    )
                    .await;
                    return emit(&serde_json::to_value(receipt)?, as_json || j);
                }
                let val = seam
                    .send_json(
                        Method::POST,
                        "/v1/science/runs",
                        &[],
                        Some(science_body),
                        "dispatch science run",
                    )
                    .await?;
                let _ = runtime::jobs::record_last_run(
                    &run_id,
                    DEFAULT_JOBS_NAMESPACE,
                    None,
                    "science.run",
                );
                record_science_operation_best_effort(
                    &seam,
                    ScienceOperationRecord {
                        run_id: &run_id,
                        study_id: Some(&study),
                        benchmark_id: Some(&benchmark),
                        candidate_id: candidate_opt.as_deref(),
                        attr: &attr,
                        kind: "execute",
                        surface: "/v1/eval",
                        status: op_status,
                        summary: None,
                    },
                )
                .await;
                return emit(&val, as_json || j);
            }
            let fallback_body = json!({ "runs": [fb_run] });
            let val = send_with_fallback(
                &seam,
                Method::POST,
                "/v1/science/runs",
                &[],
                Some(science_body),
                "/v1/research/runs",
                &[],
                Some(fallback_body),
                "record or dispatch science run",
            )
            .await?;
            let _ = runtime::jobs::record_last_run(
                &run_id,
                DEFAULT_JOBS_NAMESPACE,
                None,
                "science.run",
            );
            record_science_operation_best_effort(
                &seam,
                ScienceOperationRecord {
                    run_id: &run_id,
                    study_id: Some(&study),
                    benchmark_id: Some(&benchmark),
                    candidate_id: candidate_opt.as_deref(),
                    attr: &attr,
                    kind: "execute",
                    surface: "/v1/eval",
                    status: op_status,
                    summary: None,
                },
            )
            .await;
            emit(&val, as_json || j)
        }
        Some(ScienceCommand::Machines(MachinesArgs {
            exclude_busy,
            include_offline,
            capability,
            backend,
            limit,
            json,
        })) => {
            let machines = fetch_machines(
                &seam,
                exclude_busy,
                include_offline,
                capability.as_deref(),
                backend.as_deref(),
                limit,
            )
            .await?;
            let out = json!({
                "count": machines.len(),
                "data": machines,
            });
            emit(&out, json || default_json)
        }
        Some(ScienceCommand::Jobs(JobsArgs { action, list })) => match action {
            None => {
                let val = list_jobs(&seam, &list).await?;
                emit(&val, list.json || default_json)
            }
            Some(JobsAction::Cancel {
                id,
                run_id,
                reason,
                namespace,
                json,
            }) => {
                let val = cancel_job(&seam, &namespace, &id, run_id.as_deref(), reason.as_deref())
                    .await?;
                emit(&val, json || default_json)
            }
        },
        Some(ScienceCommand::Status(StatusArgs {
            id: Some(id),
            run_id,
            namespace,
            json,
        })) => {
            let val = lookup_status(&seam, &id, run_id.as_deref(), &namespace).await?;
            emit(&val, json || default_json)
        }
        Some(ScienceCommand::Status(StatusArgs { id: None, .. }))
        | Some(ScienceCommand::Who(_)) => unreachable!(),
        Some(ScienceCommand::Ledger(LedgerArgs { limit, json })) => {
            let val = seam
                .send_json(
                    Method::GET,
                    "/v1/research/evidence",
                    &[],
                    None,
                    "read the evidence ledger",
                )
                .await?;
            emit(&apply_limit(val, limit), json || default_json)
        }
        Some(ScienceCommand::Dispatch(spec)) => {
            dispatch_science_command(cfg, &seam, *spec, default_json).await
        }
        Some(ScienceCommand::Cancel(CancelArgs { id, json })) => {
            let val = cancel_research_dispatch(&seam, &id).await?;
            emit(&val, json || default_json)
        }
        Some(ScienceCommand::Curve(opts)) => {
            crate::commands::science_curve::run(&seam, opts, default_json).await
        }
        Some(ScienceCommand::Heartbeat(opts)) => {
            crate::commands::science_fleet::run_heartbeat(&seam, *opts, default_json).await
        }
        Some(ScienceCommand::Fleet(opts)) => {
            crate::commands::science_fleet::run_fleet(&seam, opts, default_json).await
        }
        Some(ScienceCommand::Artifacts {
            command: ArtifactsCommand::Get { sha256, out },
        }) => {
            use std::io::Write;
            let bytes = fetch_artifact(&seam, &sha256).await?;
            match out {
                Some(path) => write_artifact_atomic(&path, &bytes),
                None => {
                    let mut stdout = std::io::stdout().lock();
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                    Ok(())
                }
            }
        }
        Some(ScienceCommand::Eval(_))
        | Some(ScienceCommand::Wedge { .. })
        | Some(ScienceCommand::Index { .. })
        | Some(ScienceCommand::Gate { .. })
        | Some(ScienceCommand::Evolve(_)) => unreachable!(),
        Some(ScienceCommand::Other(words)) => Err(super::verb::refuse("science", &words)),
        Some(ScienceCommand::Compare {
            a,
            b,
            study,
            baseline,
            candidate,
            benchmark,
            model_a,
            model_b,
            json,
        }) => {
            crate::commands::science_highlevel::run_compare(
                &seam,
                a,
                b,
                study,
                baseline,
                candidate,
                benchmark,
                model_a,
                model_b,
                json || default_json,
            )
            .await
        }
        Some(ScienceCommand::Frontier(fargs)) => {
            crate::commands::science_highlevel::run_frontier(&seam, fargs, default_json).await
        }
        Some(ScienceCommand::Radar(rargs)) => {
            crate::commands::science_highlevel::run_radar(&seam, rargs, default_json).await
        }
        Some(ScienceCommand::Report(rargs)) => {
            crate::commands::science_highlevel::run_report(&seam, rargs, default_json).await
        }
        Some(ScienceCommand::Reproduce(rargs)) => {
            crate::commands::science_highlevel::run_reproduce(cfg, &seam, *rargs, default_json)
                .await
        }
        Some(ScienceCommand::Promote(pargs)) => {
            crate::commands::science_highlevel::run_promote(&seam, pargs, default_json).await
        }
        Some(ScienceCommand::Correlate {
            experiment_group,
            benchmark,
            study,
            metric,
            agent_model,
            agent_harness,
            mcp_client,
            baseline_model,
            baseline_harness,
            source,
            json,
        }) => {
            let mut q = Vec::new();
            for (k, v) in [
                ("experiment_group", experiment_group),
                ("benchmark", benchmark),
                ("study", study),
                ("metric", metric),
                ("agent_model", agent_model),
                ("agent_harness", agent_harness),
                ("mcp_client", mcp_client),
                ("baseline_model", baseline_model),
                ("baseline_harness", baseline_harness),
                ("source", source),
            ] {
                if let Some(val) = v {
                    q.push((k.to_string(), val));
                }
            }
            let val = send_with_fallback(
                &seam,
                Method::GET,
                "/v1/science/correlate",
                &q,
                None,
                "/v1/research/correlate",
                &q,
                None,
                "correlate cross-agent science runs",
            )
            .await?;
            emit(&val, json || default_json)
        }
        Some(ScienceCommand::Replicate {
            claim_id,
            run_id,
            value,
            agreed,
            json,
        }) => {
            let path = format!("/v1/research/claims/{}/replicate", enc(claim_id.trim()));
            let body = json!({
                "run_id": run_id,
                "value": value,
                "agreed": agreed,
            });
            let val = seam
                .send_json(
                    Method::POST,
                    &path,
                    &[],
                    Some(body),
                    "record independent claim replication",
                )
                .await?;
            emit(&val, json || default_json)
        }
        Some(ScienceCommand::Review {
            study,
            candidate,
            benchmarks,
            mode,
            action,
            json,
        }) => {
            if benchmarks.is_empty() {
                bail!("--benchmarks must list at least one expected benchmark ID");
            }
            for b in &benchmarks {
                validate_run_identity(&study, b, &mode)?;
            }
            let body = json!({
                "study_id": study,
                "candidate_id": candidate,
                "required_mode": mode,
                "expected_benchmarks": benchmarks,
                "action": action,
            });
            let live_token = seam.current_token()?;
            let val = if confined_science_route(&live_token, "/v1/research/runs") {
                let raw = seam
                    .send_json(
                        Method::GET,
                        "/v1/research/runs",
                        &[format!("study={}", enc(&study))],
                        None,
                        "fetch study runs for local fail-closed reconciliation",
                    )
                    .await?;
                let runs = raw
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let verdict =
                    reconcile_runs_locally(&study, &candidate, &mode, &benchmarks, &runs)?;
                serde_json::to_value(verdict)?
            } else {
                match seam
                    .send_json(
                        Method::POST,
                        "/v1/science/review",
                        &[],
                        Some(body),
                        "run fail-closed science qualification review",
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if should_fallback_science_error(&live_token, &e) => {
                        let raw = seam
                            .send_json(
                                Method::GET,
                                "/v1/research/runs",
                                &[format!("study={}", enc(&study))],
                                None,
                                "fetch study runs for local fail-closed reconciliation",
                            )
                            .await?;
                        let runs = raw
                            .get("data")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let verdict =
                            reconcile_runs_locally(&study, &candidate, &mode, &benchmarks, &runs)?;
                        serde_json::to_value(verdict)?
                    }
                    Err(e) => return Err(e),
                }
            };
            emit(&val, json || default_json)
        }
        Some(ScienceCommand::Publish {
            study,
            run,
            visibility,
            publishable,
            json,
        }) => {
            let science_body = json!({
                "study_id": study,
                "run_id": run,
                "visibility": visibility,
                "publishable": publishable,
            });
            let fallback_body = json!({
                "id": run,
                "visibility": visibility,
                "publishable": publishable,
            });
            let val = send_with_fallback(
                &seam,
                Method::POST,
                "/v1/science/publish",
                &[],
                Some(science_body),
                "/v1/research/grants",
                &[],
                Some(fallback_body),
                "publish science run",
            )
            .await?;
            emit(&val, json || default_json)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        science: ScienceArgs,
    }

    #[test]
    fn parses_all_nine_science_subcommands() {
        let cases: &[&[&str]] = &[
            &["hanzo", "programs"],
            &["hanzo", "hypotheses"],
            &[
                "hanzo",
                "protocol",
                "validate",
                "--study",
                "s1",
                "--benchmark",
                "zen.aime_2025",
                "--mode",
                "qualification",
            ],
            &["hanzo", "run", "satori"],
            &[
                "hanzo",
                "run",
                "--study",
                "s1",
                "--benchmark",
                "zen.aime_2025",
                "--mode",
                "qualification",
                "--agent-model",
                "gpt6.3-astra",
                "--agent-harness",
                "codex",
                "--experiment-group",
                "arena-q4",
                "--retry",
                "--dispatch",
            ],
            &["hanzo", "compare", "zen7", "zen7-v2"],
            &["hanzo", "frontier", "zen7", "--json"],
            &["hanzo", "radar", "zen7", "--json"],
            &["hanzo", "report", "zen7", "--json"],
            &["hanzo", "reproduce", "run-1", "--dry-run", "--json"],
            &[
                "hanzo",
                "promote",
                "zen7-cand",
                "--protect",
                "safety",
                "--json",
            ],
            &[
                "hanzo",
                "evolve",
                "zen7",
                "--target",
                "math,code",
                "--protect",
                "safety",
                "--budget",
                "10",
            ],
            &[
                "hanzo",
                "wedge",
                "gdp-pdf-mirror",
                "--suite",
                "mirror.jsonl",
                "--verify-py",
                "--resume",
                "--json",
            ],
            &["hanzo", "wedge", "--help"],
            &[
                "hanzo",
                "compare",
                "--study",
                "s1",
                "--benchmark",
                "aime_2025",
                "--model-a",
                "v2f",
                "--model-b",
                "v2g",
            ],
            &[
                "hanzo",
                "correlate",
                "--experiment-group",
                "arena-q4",
                "--benchmark",
                "swe_bench_verified",
                "--baseline-model",
                "zen7",
            ],
            &[
                "hanzo",
                "replicate",
                "--claim",
                "sha256:abc",
                "--run",
                "r1",
                "--value",
                "90.0",
            ],
            &[
                "hanzo",
                "review",
                "--study",
                "s1",
                "--candidate",
                "sha256:cand",
                "--benchmarks",
                "zen.aime_2025,enso.gpqa_diamond",
            ],
            &["hanzo", "publish", "--run", "r1", "--visibility", "public"],
            &[
                "hanzo",
                "dispatch",
                "--kind",
                "bench",
                "--repo",
                "hanzoai/cli",
                "--ref",
                "main",
                "--command",
                "cargo test",
                "--study",
                "s1",
                "--experiment",
                "e1",
                "--budget-micro-usd",
                "500000",
                "--timeout-seconds",
                "900",
                "--idempotency-key",
                "idem-1",
            ],
            &["hanzo", "cancel", "disp-123"],
            &["hanzo", "ledger", "--limit", "5", "--json"],
            &[
                "hanzo",
                "heartbeat",
                "--agent",
                "dgx-1",
                "--phase",
                "train",
                "--step",
                "10/100",
                "--ttl",
                "300",
            ],
            &["hanzo", "heartbeat", "--agent", "dgx-1", "--done"],
            &["hanzo", "fleet", "--json"],
        ];
        for argv in cases {
            if let Err(err) = TestCli::try_parse_from(*argv) {
                panic!("failed to parse {:?}: {err}", argv);
            }
        }

        // Invalid dispatch flags fail closed at CLI parse time
        for bad in [
            vec!["hanzo", "dispatch", "--kind", "yolo", "--command", "true"],
            vec![
                "hanzo",
                "dispatch",
                "--kind",
                "test",
                "--command",
                "true",
                "--budget-micro-usd",
                "0",
            ],
            vec![
                "hanzo",
                "dispatch",
                "--kind",
                "test",
                "--command",
                "true",
                "--timeout-seconds",
                "0",
            ],
            vec![
                "hanzo",
                "dispatch",
                "--kind",
                "test",
                "--command",
                "true",
                "--idempotency-key",
                "",
            ],
        ] {
            assert!(
                TestCli::try_parse_from(&bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_conflated_study_and_benchmark_ids_and_invalid_modes() {
        assert!(validate_run_identity("zen7-stage2", "zen7-stage2", "confirmatory").is_err());
        assert!(validate_run_identity("zen7-stage2", "", "confirmatory").is_err());
        assert!(validate_run_identity("zen7-stage2", "zen.aime_2025", "yolo").is_err());
        assert!(validate_run_identity("zen7-stage2", "zen.aime_2025", "qualification").is_ok());
    }

    #[test]
    fn local_fallback_reconciliation_fails_closed_on_missing_partial_and_exploratory() {
        let runs = vec![
            json!({"id": "r-aime", "study": "s2", "benchmark": "zen.aime_2025", "candidate": "c1", "questions": 30, "answered": 30, "completion": "complete", "notes": "mode=qualification"}),
            json!({"id": "r-gpqa", "study": "s2", "benchmark": "enso.gpqa_diamond", "candidate": "c1", "questions": 198, "answered": 88, "completion": "partial", "notes": "mode=qualification"}),
            json!({"id": "r-prop", "study": "s2", "benchmark": "zen.propaganda_eval_803", "candidate": "c1", "questions": 803, "answered": 803, "completion": "complete", "notes": "mode=exploratory"}),
        ];
        let expected = vec![
            "zen.aime_2025".to_string(),
            "enso.gpqa_diamond".to_string(),
            "zen.propaganda_eval_803".to_string(),
            "enso.livecodebench".to_string(),
        ];
        let v = reconcile_runs_locally("s2", "c1", "qualification", &expected, &runs).unwrap();
        assert!(!v.passed);
        assert_eq!(v.matched_runs, vec!["r-aime"]);
        assert_eq!(v.issues.len(), 3);
        let codes: Vec<&str> = v.issues.iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains(&"incomplete_run"));
        assert!(codes.contains(&"mode_violation"));
        assert!(codes.contains(&"missing_run"));
    }

    #[test]
    fn detects_science_fallback_http_errors() {
        let error = |status| {
            anyhow::Error::new(HttpStatusError {
                path: "/v1/science/runs".into(),
                status,
                detail: "404 not found".into(),
                hint: None,
            })
        };
        for status in [404, 405, 501] {
            assert!(is_science_unavailable_error(&error(status)));
        }
        for status in [401, 403, 422, 500] {
            assert!(!is_science_unavailable_error(&error(status)));
        }
        assert!(!is_science_unavailable_error(&anyhow::anyhow!(
            "404 not found"
        )));
    }

    #[test]
    fn confined_routes_use_only_canonical_research_addresses() {
        let bearer = format!(
            "header.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"scope":"ai:inference research workflow:gpu"}"#)
        );
        assert!(confined_science_route(&bearer, "/v1/research"));
        assert!(confined_science_route(&bearer, "/v1/research/runs"));
        assert!(confined_science_route(&bearer, "/v1/research/dispatch"));
        assert!(!confined_science_route(&bearer, "/v1/benchmark/compare"));
        assert!(!confined_science_route("sk-key", "/v1/research/runs"));
    }

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        authorization: Option<String>,
        org: Option<String>,
        body: Value,
    }

    async fn spawn_mock_dispatch_server<F>(
        handler: F,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<RecordedRequest>>>,
    )
    where
        F: Fn(&RecordedRequest) -> (u16, Value) + Send + Sync + 'static,
    {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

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
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let authorization = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_string())
                    });
                    let org = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("x-org-id")
                            .then(|| v.trim().to_string())
                    });
                    let body_bytes = &raw[header_end..raw.len().min(header_end + content_len)];
                    let body = if body_bytes.is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_slice(body_bytes).unwrap_or(Value::Null)
                    };
                    let rec = RecordedRequest {
                        method,
                        path,
                        authorization,
                        org,
                        body,
                    };
                    let (status, resp_body) = handler(&rec);
                    recorded.lock().unwrap().push(rec);
                    let text = resp_body.to_string();
                    let reason = match status {
                        200 => "OK",
                        202 => "Accepted",
                        403 => "Forbidden",
                        404 => "Not Found",
                        _ => "Error",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        text.len(),
                        text
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        (format!("http://127.0.0.1:{}", addr.port()), recorded)
    }

    #[tokio::test]
    async fn research_dispatch_sends_wire_contract_rotates_credential_fails_closed_dedupes_and_cancels(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let cred_file = dir.path().join("run.cred");
        let confined_jwt_v1 = format!(
            "hdr.{}.sig1",
            URL_SAFE_NO_PAD.encode(br#"{"scope":"ai:inference research","gen":1}"#)
        );
        let confined_jwt_v2 = format!(
            "hdr.{}.sig2",
            URL_SAFE_NO_PAD.encode(br#"{"scope":"ai:inference research","gen":2}"#)
        );
        std::fs::write(&cred_file, &confined_jwt_v1).unwrap();

        let call_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_bg = std::sync::Arc::clone(&call_count);
        let (base_url, reqs) = spawn_mock_dispatch_server(move |req| {
            if req.method == "POST" && req.path == "/v1/research/dispatch" {
                let n = count_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if req.body.get("idempotency_key").and_then(Value::as_str)
                    == Some("idem-missing-sched")
                {
                    return (
                        200,
                        json!({
                            "id": "disp-bad",
                            "scheduler_id": "",
                            "ledger_receipt_id": "rcpt-1",
                            "ledger_receipt_sha256": "sha256:abc",
                            "status": "queued",
                            "deduplicated": false
                        }),
                    );
                }
                if req.body.get("idempotency_key").and_then(Value::as_str)
                    == Some("idem-missing-rcpt")
                {
                    return (
                        200,
                        json!({
                            "id": "disp-bad2",
                            "scheduler_id": "sched-1",
                            "ledger_receipt_id": "",
                            "status": "queued",
                            "deduplicated": false
                        }),
                    );
                }
                let dedup = n >= 1
                    && req.body.get("idempotency_key").and_then(Value::as_str)
                        == Some("idem-bench-1");
                return (
                    200,
                    json!({
                        "id": "disp-001",
                        "scheduler_id": "sched-gpu-42",
                        "ledger_receipt_id": "rcpt-999",
                        "ledger_receipt_sha256": "sha256:deadbeefcafebabe",
                        "status": "queued",
                        "budget_micro_usd": 500000,
                        "timeout_seconds": 900,
                        "deduplicated": dedup
                    }),
                );
            }
            if req.method == "POST" && req.path == "/v1/research/dispatch/disp-001/cancel" {
                return (
                    200,
                    json!({
                        "id": "disp-001",
                        "status": "cancelled"
                    }),
                );
            }
            (404, json!({"error": "unexpected route"}))
        })
        .await;

        let seam = Seam::for_http_test(&base_url, "stale-should-never-be-sent", None)
            .with_credential_file(&cred_file);

        // 1. Dispatch sends exact JSON contract and reads fresh HANZO_API_KEY_FILE
        let req = ResearchDispatchRequest {
            kind: "bench".to_string(),
            repo: Some("hanzoai/cli".to_string()),
            git_ref: Some("main".to_string()),
            command: "cargo test -j 4".to_string(),
            study_id: Some("study-zen7".to_string()),
            experiment_id: Some("exp-001".to_string()),
            budget_micro_usd: Some(500_000),
            timeout_seconds: Some(900),
            idempotency_key: Some("idem-bench-1".to_string()),
            ..Default::default()
        };
        let receipt = dispatch_research_job(&seam, &req).await.unwrap();
        assert_eq!(receipt.id, "disp-001");
        assert_eq!(receipt.scheduler_id, "sched-gpu-42");
        assert_eq!(receipt.ledger_receipt_id, "rcpt-999");
        assert_eq!(receipt.ledger_receipt_sha256, "sha256:deadbeefcafebabe");
        assert_eq!(receipt.budget_micro_usd, Some(500_000));
        assert_eq!(receipt.timeout_seconds, Some(900));
        assert!(!receipt.deduplicated);

        {
            let log = reqs.lock().unwrap();
            assert_eq!(log.len(), 1);
            assert_eq!(log[0].method, "POST");
            assert_eq!(log[0].path, "/v1/research/dispatch");
            assert_eq!(
                log[0].authorization.as_deref(),
                Some(format!("Bearer {confined_jwt_v1}").as_str())
            );
            assert_eq!(log[0].body["kind"], json!("bench"));
            assert_eq!(log[0].body["repo"], json!("hanzoai/cli"));
            assert_eq!(log[0].body["ref"], json!("main"));
            assert_eq!(log[0].body["command"], json!("cargo test -j 4"));
            assert_eq!(log[0].body["study_id"], json!("study-zen7"));
            assert_eq!(log[0].body["experiment_id"], json!("exp-001"));
            assert_eq!(log[0].body["budget_micro_usd"], json!(500_000));
            assert_eq!(log[0].body["timeout_seconds"], json!(900));
            assert_eq!(log[0].body["idempotency_key"], json!("idem-bench-1"));
        }

        // 2. Atomic rotation + duplicate idempotency_key returns deduplicated: true in 1 request
        let tmp_cred = dir.path().join("run.cred.next");
        std::fs::write(&tmp_cred, format!("{confined_jwt_v2}\n")).unwrap();
        std::fs::rename(&tmp_cred, &cred_file).unwrap();

        let before_dedup = reqs.lock().unwrap().len();
        let dedup_receipt = dispatch_research_job(&seam, &req).await.unwrap();
        assert!(dedup_receipt.deduplicated);
        assert_eq!(dedup_receipt.id, "disp-001");
        assert_eq!(dedup_receipt.scheduler_id, "sched-gpu-42");
        assert_eq!(dedup_receipt.ledger_receipt_id, "rcpt-999");
        {
            let log = reqs.lock().unwrap();
            // Exactly 1 HTTP call for the deduplicated submit (never launches a second job)
            assert_eq!(log.len(), before_dedup + 1);
            assert_eq!(
                log.last().unwrap().authorization.as_deref(),
                Some(format!("Bearer {confined_jwt_v2}").as_str())
            );
        }

        // 3. Fail closed when response omits scheduler_id or ledger_receipt_id
        let mut bad_sched = req.clone();
        bad_sched.idempotency_key = Some("idem-missing-sched".to_string());
        let err = dispatch_research_job(&seam, &bad_sched).await.unwrap_err();
        assert!(err.to_string().contains("scheduler_id"), "{err}");

        let mut bad_rcpt = req.clone();
        bad_rcpt.idempotency_key = Some("idem-missing-rcpt".to_string());
        let err = dispatch_research_job(&seam, &bad_rcpt).await.unwrap_err();
        assert!(err.to_string().contains("ledger_receipt_id"), "{err}");

        // 4. Cancel command posts to /v1/research/dispatch/{id}/cancel with fresh rotated token
        let cancelled = cancel_research_dispatch(&seam, "disp-001").await.unwrap();
        assert_eq!(cancelled["status"], json!("cancelled"));
        {
            let log = reqs.lock().unwrap();
            let last = log.last().unwrap();
            assert_eq!(last.method, "POST");
            assert_eq!(last.path, "/v1/research/dispatch/disp-001/cancel");
            assert_eq!(
                last.authorization.as_deref(),
                Some(format!("Bearer {confined_jwt_v2}").as_str())
            );
        }

        // 5. Fails closed when HANZO_API_KEY_FILE disappears — zero HTTP requests sent
        let count_before_remove = reqs.lock().unwrap().len();
        std::fs::remove_file(&cred_file).unwrap();
        assert!(dispatch_research_job(&seam, &req).await.is_err());
        assert!(cancel_research_dispatch(&seam, "disp-001").await.is_err());
        assert_eq!(reqs.lock().unwrap().len(), count_before_remove);
    }

    #[tokio::test]
    async fn send_with_fallback_routes_confined_to_research_and_never_treats_403_as_404() {
        let dir = tempfile::tempdir().unwrap();
        let cred_file = dir.path().join("confined.cred");
        let confined_jwt = format!(
            "hdr.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"scope":"ai:inference research"}"#)
        );
        std::fs::write(&cred_file, &confined_jwt).unwrap();

        let (base_url, reqs) = spawn_mock_dispatch_server(|req| match req.path.as_str() {
            "/v1/research/runs" => (200, json!({"data": [{"id": "r1"}]})),
            "/v1/science/runs" => (403, json!({"error": "forbidden: not a 404"})),
            _ => (404, json!({"error": "not found"})),
        })
        .await;

        // Confined token skips /v1/science/runs and goes straight to /v1/research/runs
        let confined_seam =
            Seam::for_http_test(&base_url, "unused", None).with_credential_file(&cred_file);
        let val = send_with_fallback(
            &confined_seam,
            Method::GET,
            "/v1/science/runs",
            &[],
            None,
            "/v1/research/runs",
            &[],
            None,
            "list runs",
        )
        .await
        .unwrap();
        assert_eq!(val["data"][0]["id"], json!("r1"));
        assert_eq!(reqs.lock().unwrap().len(), 1);
        assert_eq!(reqs.lock().unwrap()[0].path, "/v1/research/runs");

        // Non-confined token hitting 403 on /v1/science/runs MUST NOT fall back to /v1/research/runs
        reqs.lock().unwrap().clear();
        let normal_seam = Seam::for_http_test(&base_url, "normal-personal-token", None);
        let err = send_with_fallback(
            &normal_seam,
            Method::GET,
            "/v1/science/runs",
            &[],
            None,
            "/v1/research/runs",
            &[],
            None,
            "list runs",
        )
        .await
        .unwrap_err();
        let http = err
            .downcast_ref::<HttpStatusError>()
            .expect("expected typed HttpStatusError");
        assert_eq!(http.status, 403);
        assert_eq!(reqs.lock().unwrap().len(), 1);
        assert_eq!(reqs.lock().unwrap()[0].path, "/v1/science/runs");
    }

    #[tokio::test]
    async fn send_with_fallback_falls_back_on_science_upstream_proxy_401_with_same_token() {
        let (base_url, reqs) = spawn_mock_dispatch_server(|req| match req.path.as_str() {
            "/v1/science/runs" => (
                401,
                json!({
                    "detail": "science: upstream /v1/research/runs?limit=3&project=default returned HTTP 401: {\"detail\":\"a validated principal is required: send Authorization: Bearer <API key>\",\"status\":401,\"title\":\"Unauthorized\",\"type\":\"about:blank\"}",
                    "status": 401,
                    "title": "Unauthorized",
                    "type": "about:blank"
                }),
            ),
            "/v1/research/runs" => (200, json!({"data": [{"id": "run-live-1"}]})),
            _ => (404, json!({"error": "not found"})),
        })
        .await;

        let seam = Seam::for_http_test(&base_url, "valid-hanzo-jwt", Some("hanzo".into()));
        let val = send_with_fallback(
            &seam,
            Method::GET,
            "/v1/science/runs",
            &[],
            None,
            "/v1/research/runs",
            &[],
            None,
            "list science runs",
        )
        .await
        .expect("should fall back to /v1/research/runs on upstream proxy 401");
        assert_eq!(val["data"][0]["id"], json!("run-live-1"));

        let log = reqs.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].path, "/v1/science/runs");
        assert_eq!(log[1].path, "/v1/research/runs");
        assert_eq!(log[0].authorization.as_deref(), Some("Bearer valid-hanzo-jwt"));
        assert_eq!(log[1].authorization.as_deref(), Some("Bearer valid-hanzo-jwt"));
        assert_eq!(log[0].org.as_deref(), Some("hanzo"));
        assert_eq!(log[1].org.as_deref(), Some("hanzo"));
    }

    #[tokio::test]
    async fn send_with_fallback_does_not_fallback_on_genuine_401_or_empty_token() {
        let (base_url, reqs) = spawn_mock_dispatch_server(|req| match req.path.as_str() {
            "/v1/science/runs" => (
                401,
                json!({
                    "detail": "science: a validated principal with an org scope is required",
                    "status": 401,
                    "title": "Unauthorized"
                }),
            ),
            "/v1/science/correlate" => (
                401,
                json!({
                    "detail": "science: upstream /v1/research/correlate returned HTTP 401: {\"detail\":\"a validated principal is required\"}",
                    "status": 401,
                    "title": "Unauthorized"
                }),
            ),
            "/v1/research/runs" | "/v1/research/correlate" => {
                (200, json!({"data": [{"id": "should-not-hit"}]}))
            }
            _ => (404, json!({"error": "not found"})),
        })
        .await;

        // 1. Genuine 401 from /v1/science/runs MUST NOT fall back.
        let seam = Seam::for_http_test(&base_url, "expired-jwt", None);
        let err = send_with_fallback(
            &seam,
            Method::GET,
            "/v1/science/runs",
            &[],
            None,
            "/v1/research/runs",
            &[],
            None,
            "list science runs",
        )
        .await
        .unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!("list science runs: {}", crate::commands::product::SIGNED_OUT_HINT)
        );
        let http = crate::commands::product::http_status_error(&err)
            .expect("must retain typed HttpStatusError on 401");
        assert_eq!(http.status, 401);
        assert_eq!(reqs.lock().unwrap().len(), 1);
        assert_eq!(reqs.lock().unwrap()[0].path, "/v1/science/runs");

        // 2. Empty bearer token MUST NOT fall back even on upstream proxy 401 detail.
        reqs.lock().unwrap().clear();
        let anon_seam = Seam::for_http_test(&base_url, "", None);
        let err = send_with_fallback(
            &anon_seam,
            Method::GET,
            "/v1/science/correlate",
            &[],
            None,
            "/v1/research/correlate",
            &[],
            None,
            "correlate scientist attribution",
        )
        .await
        .unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!(
                "correlate scientist attribution: {}",
                crate::commands::product::SIGNED_OUT_HINT
            )
        );
        assert_eq!(reqs.lock().unwrap().len(), 1);
        assert_eq!(reqs.lock().unwrap()[0].path, "/v1/science/correlate");
    }

    #[test]
    fn parses_the_listing_verbs_with_their_defaults_and_flags() {
        let ok_cases: &[&[&str]] = &[
            &["hanzo", "studies", "--limit", "3", "--json"],
            &[
                "hanzo",
                "studies",
                "--program",
                "zen",
                "--limit",
                "5",
                "--json",
            ],
            &["hanzo", "runs", "--limit", "3", "--json"],
            &["hanzo", "runs", "--study", "s1", "--limit", "2", "--json"],
            &["hanzo", "programs", "--limit", "4", "--json"],
            &["hanzo", "hypotheses", "--limit", "2", "--json"],
            &["hanzo", "machines", "--json"],
            &["hanzo", "machines", "--exclude-busy", "--json"],
            &[
                "hanzo",
                "machines",
                "--include-offline",
                "--backend",
                "CUDA",
                "--limit",
                "2",
                "--json",
            ],
            &["hanzo", "jobs"],
            &["hanzo", "jobs", "--limit", "3", "--json"],
            &[
                "hanzo", "jobs", "--limit", "3", "--active", "--target", "dgx", "--json",
            ],
            &["hanzo", "jobs", "cancel", "job-123"],
            &[
                "hanzo",
                "jobs",
                "cancel",
                "job-123",
                "--reason",
                "superseded",
                "--json",
            ],
            &["hanzo", "status", "run-123", "--json"],
        ];
        for argv in ok_cases {
            if let Err(err) = TestCli::try_parse_from(*argv) {
                panic!("failed to parse parity command {argv:?}: {err}");
            }
        }

        // Verify jobs defaults cleanly to action: None with list flags populated
        let parsed = TestCli::try_parse_from(["hanzo", "jobs", "--limit", "3", "--json"]).unwrap();
        match parsed.science.command {
            Some(ScienceCommand::Jobs(JobsArgs { action, list })) => {
                assert!(action.is_none());
                assert_eq!(list.limit, Some(3));
                assert!(list.json);
                assert_eq!(list.namespace, "runs");
            }
            other => panic!("expected ScienceCommand::Jobs, got {other:?}"),
        }

        // Verify --limit 0 fails closed across list verbs
        for bad in [
            &["hanzo", "studies", "--limit", "0"][..],
            &["hanzo", "runs", "--limit", "0"][..],
            &["hanzo", "programs", "--limit", "0"][..],
            &["hanzo", "hypotheses", "--limit", "0"][..],
            &["hanzo", "jobs", "--limit", "0"][..],
            &["hanzo", "machines", "--limit", "0"][..],
        ] {
            assert!(
                TestCli::try_parse_from(bad).is_err(),
                "expected --limit 0 to fail for {bad:?}"
            );
        }
    }

    #[test]
    fn one_verb_per_operation() {
        let word = |argv: &[&str]| match TestCli::try_parse_from(argv).unwrap().science.command {
            Some(ScienceCommand::Other(words)) => Some(words),
            _ => None,
        };
        for old in [
            "program",
            "study",
            "hypothesis",
            "start",
            "watch",
            "machine",
            "job",
            "queue",
            "get",
            "list",
            "ls",
            "create",
        ] {
            assert!(word(&["hanzo", old]).is_some(), "`{old}` is no verb");
        }
        for twin in [
            &["hanzo", "studies", "list"][..],
            &["hanzo", "runs", "ls"],
            &[
                "hanzo",
                "runs",
                "create",
                "--study",
                "s",
                "--benchmark",
                "b",
            ],
            &["hanzo", "jobs", "list"],
            &["hanzo", "jobs", "get", "job-1"],
            &[
                "hanzo",
                "dispatch",
                "submit",
                "--kind",
                "build",
                "--command",
                "x",
            ],
            &["hanzo", "dispatch", "cancel", "d1"],
            &["hanzo", "jobs", "--gpu", "dgx"],
            &[
                "hanzo",
                "dispatch",
                "--study-id",
                "s",
                "--kind",
                "build",
                "--command",
                "x",
            ],
        ] {
            assert!(TestCli::try_parse_from(twin).is_err(), "{twin:?}");
        }
        let cmd = <TestCli as clap::CommandFactory>::command();
        for sub in cmd.get_subcommands() {
            assert_eq!(
                sub.get_visible_aliases().count(),
                0,
                "`{}` has an alias",
                sub.get_name()
            );
            assert_eq!(
                sub.get_all_aliases().count(),
                0,
                "`{}` has an alias",
                sub.get_name()
            );
        }
    }

    #[test]
    fn apply_limit_truncates_arrays_and_envelopes() {
        let raw = json!([1, 2, 3, 4, 5]);
        assert_eq!(apply_limit(raw, Some(2)), json!([1, 2]));

        let env = json!({"data": [{"id": "a"}, {"id": "b"}, {"id": "c"}], "total": 3});
        let trimmed = apply_limit(env, Some(2));
        assert_eq!(trimmed["data"].as_array().unwrap().len(), 2);
        assert_eq!(trimmed["total"], json!(3));

        let studies = json!({"studies": [{"id": "s1"}, {"id": "s2"}]});
        assert_eq!(
            apply_limit(studies, Some(1))["studies"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn machines_jobs_and_status_hit_canonical_endpoints_and_order() {
        let (base_url, reqs) = spawn_mock_dispatch_server(|req| {
            let path = req.path.as_str();
            match (req.method.as_str(), path) {
                ("GET", "/v1/devices") => (
                    200,
                    json!({
                        "devices": [
                            {"id": "dgx", "hostname": "dgx", "status": "online", "busy": false, "gpus": [{"name": "NVIDIA GB10"}]},
                            {"id": "evo", "hostname": "evo", "status": "busy", "busy": true, "busyReason": "gpu_utilization_high", "gpus": [{"name": "AMD Strix Halo"}]},
                            {"id": "offline-box", "hostname": "offline-box", "status": "offline", "busy": false}
                        ]
                    }),
                ),
                ("GET", "/v1/agent/targets") => (200, json!({"targets": []})),
                ("GET", p) if p.starts_with("/v1/workflow/namespaces/gpu-jobs/activities?") => (
                    200,
                    json!({
                        "activities": [
                            {"activityId": "job-1", "runId": "run-sched-1", "status": "ACTIVITY_TASK_STATE_SCHEDULED", "taskQueue": "gpu:evo"},
                            {"activityId": "job-2", "runId": "job-2", "status": "ACTIVITY_TASK_STATE_COMPLETED", "taskQueue": "gpu:dgx"},
                            {"activityId": "job-3", "runId": "job-3", "status": "ACTIVITY_TASK_STATE_RUNNING", "taskQueue": "gpu:dgx"}
                        ]
                    }),
                ),
                ("GET", "/v1/workflow/namespaces/gpu-jobs/activities/job-1/run-sched-1") => (
                    200,
                    json!({
                        "activityId": "job-1",
                        "runId": "run-sched-1",
                        "status": "ACTIVITY_TASK_STATE_SCHEDULED",
                        "taskQueue": "gpu:evo"
                    }),
                ),
                ("POST", "/v1/workflow/namespaces/gpu-jobs/activities/job-1/run-sched-1/cancel") => (
                    200,
                    json!({"activityId": "job-1", "runId": "run-sched-1", "canceled": true}),
                ),
                ("GET", "/v1/science/runs?id=run-hit") => (
                    200,
                    json!({"source": "/v1/research/runs", "upstream": {"data": [{"id": "run-hit", "status": "complete"}]}}),
                ),
                ("GET", "/v1/science/runs?id=study-hit") => (200, json!({"data": []})),
                ("GET", "/v1/research/runs?id=study-hit") => (200, json!({"data": []})),
                ("GET", "/v1/science/studies?id=study-hit") => (200, json!({"data": []})),
                ("GET", "/v1/research/studies?id=study-hit") => (
                    200,
                    json!({"data": [{"id": "study-hit", "title": "Study Hit"}]}),
                ),
                ("GET", "/v1/science/runs?id=job-1") => (200, json!({"data": []})),
                ("GET", "/v1/research/runs?id=job-1") => (200, json!({"data": []})),
                ("GET", "/v1/science/studies?id=job-1") => (200, json!({"data": []})),
                ("GET", "/v1/research/studies?id=job-1") => (200, json!({"data": []})),
                ("GET", "/v1/science/runs?id=missing-id") => (200, json!({"data": []})),
                ("GET", "/v1/research/runs?id=missing-id") => (200, json!({"data": []})),
                ("GET", "/v1/science/studies?id=missing-id") => (200, json!({"data": []})),
                ("GET", "/v1/research/studies?id=missing-id") => (200, json!({"data": []})),
                _ => (404, json!({"error": "not found"})),
            }
        })
        .await;

        let seam = Seam::for_http_test(&base_url, "test-token", None);

        // 1. machines excludes offline by default and respects --exclude-busy
        let all_online = fetch_machines(&seam, false, false, None, None, None)
            .await
            .unwrap();
        assert_eq!(all_online.len(), 2);
        let idle_only = fetch_machines(&seam, true, false, None, None, None)
            .await
            .unwrap();
        assert_eq!(idle_only.len(), 1);
        assert_eq!(idle_only[0]["id"], json!("dgx"));

        // 2. jobs list respects --limit and annotates waiting_on for scheduled jobs
        let jobs = list_jobs(
            &seam,
            &JobsListArgs {
                namespace: "runs".into(),
                active: false,
                target: None,
                limit: Some(2),
                json: true,
            },
        )
        .await
        .unwrap();
        let rows = jobs["data"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["id"], json!("job-1"));
        assert!(
            rows[0]["waiting_on"]
                .as_str()
                .unwrap_or("")
                .contains("evo is busy"),
            "expected waiting_on annotation: {:?}",
            rows[0]
        );

        // 3. jobs get and cancel resolve runId from the queue
        let got = get_job(&seam, "runs", "job-1", None).await.unwrap();
        assert_eq!(got["runId"], json!("run-sched-1"));
        let cancelled = cancel_job(&seam, "runs", "job-1", None, Some("stop"))
            .await
            .unwrap();
        assert_eq!(cancelled["canceled"], json!(true));

        // 4. status resolves run (including upstream-wrapped science envelope) -> study (with research fallback) -> job
        reqs.lock().unwrap().clear();
        let st_run = lookup_status(&seam, "run-hit", None, "runs").await.unwrap();
        assert_eq!(st_run["kind"], json!("run"));
        assert_eq!(reqs.lock().unwrap().len(), 1);

        reqs.lock().unwrap().clear();
        let st_study = lookup_status(&seam, "study-hit", None, "runs")
            .await
            .unwrap();
        assert_eq!(st_study["kind"], json!("study"));
        assert_eq!(reqs.lock().unwrap().len(), 4);

        reqs.lock().unwrap().clear();
        let st_job = lookup_status(&seam, "job-1", None, "runs").await.unwrap();
        assert_eq!(st_job["kind"], json!("job"));
        assert_eq!(st_job["data"]["runId"], json!("run-sched-1"));

        // 5. status fails clearly when none of run/study/job matches
        let err = lookup_status(&seam, "missing-id", None, "runs")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("no run, study, or job found"),
            "{err}"
        );
    }

    #[test]
    fn parses_gpu_queue_dispatch_flags_and_routing() {
        // 1. Existing /v1/research/dispatch path stays selected when --kind/--repo given without queue flags
        let legacy = TestCli::try_parse_from([
            "hanzo",
            "dispatch",
            "--kind",
            "bench",
            "--repo",
            "hanzoai/cli",
            "--command",
            "cargo test",
        ])
        .unwrap();
        match legacy.science.command {
            Some(ScienceCommand::Dispatch(d)) => {
                assert!(!d.uses_gpu_queue());
            }
            other => panic!("expected Dispatch, got {other:?}"),
        }

        // 2. Full GPU queue flags route to shared GPU queue
        let queued = TestCli::try_parse_from([
            "hanzo",
            "dispatch",
            "--target",
            "any",
            "--backend",
            "cuda",
            "--min-memory-gb",
            "60",
            "--fanout",
            "--allow-when-busy",
            "--max-compute-seconds",
            "1800",
            "--type",
            "research.bench",
            "--namespace",
            "runs",
            "--idempotency-key",
            "eval-gpqa-1",
            "--agent-model",
            "claude-opus-4-6",
            "--agent-harness",
            "antigravity",
            "--mcp-client",
            "hanzo-mcp@test",
            "--experiment-group",
            "zen7-final",
            "--force-new",
            "--dry-run",
            "--wait",
            "--command",
            "hanzo eval run --suite core",
        ])
        .unwrap();
        match queued.science.command {
            Some(ScienceCommand::Dispatch(d)) => {
                assert!(d.uses_gpu_queue());
                let opts = d.into_gpu_queue_options().unwrap();
                assert_eq!(opts.target.as_deref(), Some("any"));
                assert_eq!(opts.backend.as_deref(), Some("CUDA"));
                assert_eq!(opts.min_memory_gb, Some(60.0));
                assert!(opts.fanout);
                assert!(opts.allow_when_busy);
                assert_eq!(opts.max_compute_seconds, Some(1800));
                assert_eq!(opts.activity_type.as_deref(), Some("research.bench"));
                assert_eq!(opts.namespace.as_deref(), Some("runs"));
                assert_eq!(opts.idempotency_key.as_deref(), Some("eval-gpqa-1"));
                assert_eq!(opts.agent_model.as_deref(), Some("claude-opus-4-6"));
                assert_eq!(opts.agent_harness.as_deref(), Some("antigravity"));
                assert_eq!(opts.mcp_client.as_deref(), Some("hanzo-mcp@test"));
                assert_eq!(opts.experiment_group.as_deref(), Some("zen7-final"));
                assert!(opts.force_new);
                assert!(opts.dry_run);
                assert!(opts.wait);
                assert_eq!(opts.command, "hanzo eval run --suite core");
            }
            other => panic!("expected Dispatch, got {other:?}"),
        }

        // 3. Invalid backend or non-positive min-memory-gb / max-compute-seconds fail closed
        for bad in [
            &["hanzo", "dispatch", "--backend", "TPU", "--command", "true"][..],
            &[
                "hanzo",
                "dispatch",
                "--min-memory-gb",
                "0",
                "--command",
                "true",
            ],
            &[
                "hanzo",
                "dispatch",
                "--max-compute-seconds",
                "0",
                "--command",
                "true",
            ],
        ] {
            assert!(
                TestCli::try_parse_from(bad).is_err(),
                "expected parse error for {bad:?}"
            );
        }
    }

    #[test]
    fn dedup_key_and_queue_mapping_match_hanzo_research_wire_contract() {
        assert_eq!(resolve_task_queue(None), "runs");
        assert_eq!(resolve_task_queue(Some("any")), "runs");
        assert_eq!(resolve_task_queue(Some("runs")), "runs");
        assert_eq!(resolve_task_queue(Some("dgx")), "gpu:dgx");
        assert_eq!(resolve_task_queue(Some("gpu:evo")), "gpu:evo");

        // Deterministic canonical SHA-256 contract under `runs` namespace + volatile key stripping.
        let mut p1 = Map::new();
        p1.insert("command".into(), json!("echo hi"));
        let k1 = compute_dedup_key(
            "runs",
            "gpu:dgx",
            "research.bench",
            &p1,
            Some("eval-gpqa-1"),
        );
        assert_eq!(k1.len(), 64);
        assert_eq!(
            k1,
            compute_dedup_key(
                "runs",
                "gpu:dgx",
                "research.bench",
                &p1,
                Some("eval-gpqa-1")
            )
        );

        let mut p2 = Map::new();
        p2.insert(
            "command".into(),
            json!("  hanzo   eval   run --suite core  "),
        );
        p2.insert("when_idle_only".into(), json!(true));
        p2.insert("allow_when_busy".into(), json!(false));
        p2.insert("_dedup_key".into(), json!("ignored"));
        p2.insert("nonce".into(), json!("abc"));
        let k2 = compute_dedup_key("runs", "runs", "research.bench", &p2, None);
        let mut p2_clean = Map::new();
        p2_clean.insert("command".into(), json!("hanzo eval run --suite core"));
        p2_clean.insert("when_idle_only".into(), json!(true));
        p2_clean.insert("allow_when_busy".into(), json!(false));
        assert_eq!(
            k2,
            compute_dedup_key("runs", "runs", "research.bench", &p2_clean, None)
        );
        assert_ne!(k1, k2);
    }

    #[tokio::test]
    async fn gpu_queue_selects_best_idle_cuda_machine_and_supports_fanout_and_shared_fallback() {
        let all_busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let all_busy_bg = std::sync::Arc::clone(&all_busy);
        let (base_url, reqs) = spawn_mock_dispatch_server(move |req| {
            let busy_now = all_busy_bg.load(std::sync::atomic::Ordering::SeqCst);
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v1/devices") => (
                    200,
                    json!({
                        "devices": [
                            {
                                "id": "van",
                                "hostname": "van",
                                "status": "busy",
                                "busy": true,
                                "busyReason": "gpu_utilization_high",
                                "memory": "128 GiB",
                                "cpus": 20,
                                "gpus": [{"name": "NVIDIA GB10", "memoryTotal": "128 GiB"}]
                            },
                            {
                                "id": "mini-cuda",
                                "hostname": "mini-cuda",
                                "status": "online",
                                "busy": busy_now,
                                "memory": "24 GiB",
                                "cpus": 8,
                                "gpus": [{"name": "NVIDIA RTX 4090", "memoryTotal": "24 GiB"}]
                            },
                            {
                                "id": "evo",
                                "hostname": "evo",
                                "status": "online",
                                "busy": busy_now,
                                "memory": "128 GiB",
                                "cpus": 32,
                                "gpus": [{"name": "AMD Strix Halo", "memoryTotal": "128 GiB"}]
                            },
                            {
                                "id": "ra",
                                "hostname": "ra",
                                "status": "online",
                                "busy": busy_now,
                                "memory": "80 GiB",
                                "cpus": 16,
                                "gpus": [{"name": "NVIDIA H100", "memoryTotal": "80 GiB"}]
                            },
                            {
                                "id": "dgx",
                                "hostname": "dgx",
                                "status": "online",
                                "busy": busy_now,
                                "memory": "128 GiB",
                                "cpus": 20,
                                "gpus": [{"name": "NVIDIA GB10", "memoryTotal": "128 GiB"}]
                            }
                        ]
                    }),
                ),
                ("GET", "/v1/agent/targets") => (200, json!({"targets": []})),
                ("GET", p) if p.starts_with("/v1/workflow/namespaces/gpu-jobs/activities?") => {
                    (200, json!({"activities": []}))
                }
                ("POST", "/v1/workflow/namespaces/gpu-jobs/activities") => (
                    200,
                    json!({
                        "activityId": req.body["activityId"],
                        "runId": req.body["runId"],
                        "status": "ACTIVITY_TASK_STATE_SCHEDULED",
                        "taskQueue": req.body["taskQueue"]
                    }),
                ),
                _ => (404, json!({"error": "not found"})),
            }
        })
        .await;

        let seam = Seam::for_http_test(&base_url, "test-token", None);

        // 1. Best-idle selection: --target any --backend CUDA --min-memory-gb 60 -> picks `dgx`
        let opts = GpuQueueDispatchOptions {
            command: "hanzo eval run --suite core".to_string(),
            target: Some("any".to_string()),
            backend: Some("CUDA".to_string()),
            min_memory_gb: Some(60.0),
            max_compute_seconds: Some(900),
            ..Default::default()
        };
        let dispatched = dispatch_gpu_queue(&seam, &opts).await.unwrap();
        assert_eq!(dispatched["machine"], json!("dgx"));
        assert_eq!(dispatched["taskQueue"], json!("gpu:dgx"));
        assert_eq!(dispatched["deduplicated"], json!(false));
        assert_eq!(dispatched["existing"], json!(false));
        assert_eq!(dispatched["worker_budget_seconds"], json!(900));

        let posts: Vec<RecordedRequest> = reqs
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == "POST")
            .cloned()
            .collect();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].path, "/v1/workflow/namespaces/gpu-jobs/activities");
        assert_eq!(posts[0].body["taskQueue"], json!("gpu:dgx"));
        assert_eq!(posts[0].body["type"], json!("research.bench"));
        assert_eq!(
            posts[0].body["activityType"]["name"],
            json!("research.bench")
        );
        assert_eq!(posts[0].body["startToCloseTimeout"], json!("900s"));
        assert_eq!(posts[0].body["input"]["required_backend"], json!("CUDA"));
        assert_eq!(posts[0].body["input"]["min_memory_gb"], json!(60.0));
        assert_eq!(posts[0].body["input"]["target_machine"], json!("dgx"));
        assert_eq!(posts[0].body["input"]["when_idle_only"], json!(true));
        assert_eq!(posts[0].body["input"]["allow_when_busy"], json!(false));

        // 2. --fanout dispatches to both matching idle CUDA >= 60 GiB machines (`dgx`, `ra`)
        reqs.lock().unwrap().clear();
        let mut fanout_opts = opts.clone();
        fanout_opts.fanout = true;
        let fanned = dispatch_gpu_queue(&seam, &fanout_opts).await.unwrap();
        assert_eq!(fanned["count"], json!(2));
        let queues: Vec<&str> = fanned["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["taskQueue"].as_str())
            .collect();
        assert_eq!(queues, vec!["gpu:dgx", "gpu:ra"]);

        // 3. When all matching machines are busy, falls back to shared `"runs"` queue
        reqs.lock().unwrap().clear();
        all_busy.store(true, std::sync::atomic::Ordering::SeqCst);
        let fallback = dispatch_gpu_queue(&seam, &opts).await.unwrap();
        assert_eq!(fallback["machine"], json!("any"));
        assert_eq!(fallback["taskQueue"], json!("runs"));
    }

    #[tokio::test]
    async fn gpu_queue_deduplicates_by_idempotency_key_and_supports_dry_run_and_force_new() {
        use std::sync::{Arc, Mutex};
        let store: Arc<Mutex<std::collections::HashMap<String, Value>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let store_bg = Arc::clone(&store);

        let (base_url, reqs) = spawn_mock_dispatch_server(move |req| {
            let path = req.path.as_str();
            match (req.method.as_str(), path) {
                ("GET", "/v1/devices") => (
                    200,
                    json!({
                        "devices": [{
                            "id": "dgx",
                            "hostname": "dgx",
                            "status": "online",
                            "busy": false,
                            "memory": "128 GiB",
                            "gpus": [{"name": "NVIDIA GB10"}]
                        }]
                    }),
                ),
                ("GET", "/v1/agent/targets") => (200, json!({"targets": []})),
                ("GET", p) if p.starts_with("/v1/workflow/namespaces/gpu-jobs/activities?") => {
                    let vals: Vec<Value> = store_bg.lock().unwrap().values().cloned().collect();
                    (200, json!({"activities": vals}))
                }
                ("GET", p) if p.starts_with("/v1/workflow/namespaces/gpu-jobs/activities/") => {
                    let tail = p
                        .strip_prefix("/v1/workflow/namespaces/gpu-jobs/activities/")
                        .unwrap_or("");
                    let aid = tail.split('/').next().unwrap_or("");
                    if let Some(existing) = store_bg.lock().unwrap().get(aid).cloned() {
                        (200, existing)
                    } else {
                        (404, json!({"error": "not found"}))
                    }
                }
                ("POST", "/v1/workflow/namespaces/gpu-jobs/activities") => {
                    let aid = req.body["activityId"].as_str().unwrap_or("").to_string();
                    let rid = req.body["runId"].as_str().unwrap_or(&aid).to_string();
                    let saved = json!({
                        "id": aid,
                        "activityId": aid,
                        "runId": rid,
                        "status": "ACTIVITY_TASK_STATE_RUNNING",
                        "taskQueue": req.body["taskQueue"],
                        "type": req.body["type"],
                        "input": req.body["input"]
                    });
                    store_bg.lock().unwrap().insert(aid, saved.clone());
                    (200, saved)
                }
                _ => (404, json!({"error": "not found"})),
            }
        })
        .await;

        let seam = Seam::for_http_test(&base_url, "test-token", None);

        // 1. --dry-run before launch sends ZERO POSTs and reports would_dispatch: true
        let dry_opts = GpuQueueDispatchOptions {
            command: "hanzo eval run --suite gpqa_diamond".to_string(),
            target: Some("dgx".to_string()),
            idempotency_key: Some("eval-gpqa-1".to_string()),
            dry_run: true,
            ..Default::default()
        };
        let dry = dispatch_gpu_queue(&seam, &dry_opts).await.unwrap();
        assert_eq!(dry["dry_run"], json!(true));
        assert_eq!(dry["would_dispatch"], json!(true));
        assert_eq!(dry["deduplicated"], json!(false));
        assert_eq!(dry["taskQueue"], json!("gpu:dgx"));
        assert_eq!(
            reqs.lock()
                .unwrap()
                .iter()
                .filter(|r| r.method == "POST")
                .count(),
            0
        );

        // 2. First real dispatch issues exactly 1 POST
        let live_opts = GpuQueueDispatchOptions {
            dry_run: false,
            ..dry_opts.clone()
        };
        let first = dispatch_gpu_queue(&seam, &live_opts).await.unwrap();
        assert_eq!(first["deduplicated"], json!(false));
        assert_eq!(first["existing"], json!(false));
        let first_id = first["id"].as_str().unwrap().to_string();
        assert!(
            first_id.starts_with("idem-"),
            "expected idem- prefix: {first_id}"
        );
        assert_eq!(
            reqs.lock()
                .unwrap()
                .iter()
                .filter(|r| r.method == "POST")
                .count(),
            1
        );

        // 3. Second dispatch with same --idempotency-key attaches with ZERO additional POSTs
        reqs.lock().unwrap().clear();
        let dup = dispatch_gpu_queue(&seam, &live_opts).await.unwrap();
        assert_eq!(dup["deduplicated"], json!(true));
        assert_eq!(dup["existing"], json!(true));
        assert_eq!(dup["id"], json!(first_id));
        assert_eq!(dup["runId"], first["runId"]);
        assert_eq!(
            reqs.lock()
                .unwrap()
                .iter()
                .filter(|r| r.method == "POST")
                .count(),
            0,
            "duplicate dispatch must never POST a second job"
        );

        // 4. --dry-run while active detects duplicate with ZERO POSTs
        reqs.lock().unwrap().clear();
        let dry_dup = dispatch_gpu_queue(&seam, &dry_opts).await.unwrap();
        assert_eq!(dry_dup["dry_run"], json!(true));
        assert_eq!(dry_dup["would_dispatch"], json!(false));
        assert_eq!(dry_dup["deduplicated"], json!(true));
        assert_eq!(dry_dup["existing"], json!(true));
        assert_eq!(dry_dup["id"], json!(first_id));
        assert_eq!(
            reqs.lock()
                .unwrap()
                .iter()
                .filter(|r| r.method == "POST")
                .count(),
            0
        );

        // 5. --force-new bypasses dedup and issues a new POST
        reqs.lock().unwrap().clear();
        let force_opts = GpuQueueDispatchOptions {
            force_new: true,
            ..live_opts
        };
        let forced = dispatch_gpu_queue(&seam, &force_opts).await.unwrap();
        assert_eq!(forced["deduplicated"], json!(false));
        assert_ne!(forced["id"], json!(first_id));
        assert_eq!(
            reqs.lock()
                .unwrap()
                .iter()
                .filter(|r| r.method == "POST")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn gpu_queue_wait_consumes_live_sse_and_fetches_final_activity() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let completed = Arc::new(AtomicBool::new(false));
        let sse_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let saved_id: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

        let completed_bg = Arc::clone(&completed);
        let sse_paths_bg = Arc::clone(&sse_paths);
        let saved_id_bg = Arc::clone(&saved_id);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let completed = Arc::clone(&completed_bg);
                let sse_paths = Arc::clone(&sse_paths_bg);
                let saved_id = Arc::clone(&saved_id_bg);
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
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let body: Value = serde_json::from_slice(
                        &raw[header_end..raw.len().min(header_end + content_len)],
                    )
                    .unwrap_or(Value::Null);

                    if method == "GET" && path.starts_with("/v1/flow/events") {
                        sse_paths.lock().unwrap().push(path.to_string());
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(head.as_bytes()).await;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        let jid = saved_id.lock().unwrap().clone();
                        completed.store(true, Ordering::SeqCst);
                        let ev = json!({
                            "kind": "activity.completed",
                            "namespace": "runs",
                            "workflow_id": jid,
                            "run_id": jid,
                        });
                        let frame = format!("event: activity.completed\ndata: {ev}\n\n");
                        let _ = stream.write_all(frame.as_bytes()).await;
                        return;
                    }

                    let (status, resp_body) = match (method, path) {
                        ("GET", "/v1/devices") => (
                            200,
                            json!({"devices": [{"id": "dgx", "status": "online", "busy": false, "memory": "128 GiB"}]}),
                        ),
                        ("GET", "/v1/agent/targets") => (200, json!({"targets": []})),
                        ("GET", p)
                            if p.starts_with("/v1/workflow/namespaces/gpu-jobs/activities?") =>
                        {
                            (200, json!({"activities": []}))
                        }
                        ("POST", "/v1/workflow/namespaces/gpu-jobs/activities") => {
                            let jid = body["activityId"].as_str().unwrap_or("").to_string();
                            *saved_id.lock().unwrap() = jid.clone();
                            (
                                200,
                                json!({
                                    "id": jid,
                                    "activityId": jid,
                                    "runId": jid,
                                    "status": "ACTIVITY_TASK_STATE_RUNNING",
                                    "taskQueue": body["taskQueue"]
                                }),
                            )
                        }
                        ("GET", p)
                            if p.starts_with("/v1/workflow/namespaces/gpu-jobs/activities/") =>
                        {
                            let jid = saved_id.lock().unwrap().clone();
                            if jid.is_empty() {
                                (404, json!({"error": "not found"}))
                            } else if completed.load(Ordering::SeqCst) {
                                (
                                    200,
                                    json!({
                                        "id": jid,
                                        "activityId": jid,
                                        "runId": jid,
                                        "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                        "result": {"pass_rate": 0.94}
                                    }),
                                )
                            } else {
                                (
                                    200,
                                    json!({
                                        "id": jid,
                                        "activityId": jid,
                                        "runId": jid,
                                        "status": "ACTIVITY_TASK_STATE_RUNNING"
                                    }),
                                )
                            }
                        }
                        _ => (404, json!({"error": "not found"})),
                    };
                    let text = resp_body.to_string();
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        text.len(),
                        text
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let seam = Seam::for_http_test(&base_url, "test-token", None);
        let opts = GpuQueueDispatchOptions {
            command: "hanzo eval run --suite core".to_string(),
            target: Some("dgx".to_string()),
            wait: true,
            wait_timeout_seconds: Some(10),
            ..Default::default()
        };
        let done = dispatch_gpu_queue(&seam, &opts).await.unwrap();
        assert_eq!(done["status"], json!("ACTIVITY_TASK_STATE_COMPLETED"));
        assert_eq!(done["terminal_event"], json!("activity.completed"));
        assert_eq!(done["result"]["pass_rate"], json!(0.94));
        assert_eq!(
            sse_paths.lock().unwrap().as_slice(),
            &["/v1/flow/events?namespace=runs".to_string()]
        );
    }

    #[test]
    fn science_artifact_digest_and_atomic_write_checks() {
        let h: String = Sha256::digest(b"x")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(artifact_digest_of(&format!("sha256:{h}")).unwrap(), h);
        assert_eq!(artifact_digest_of(&h.to_uppercase()).unwrap(), h);
        assert!(artifact_digest_of("sha256:abc").is_err());
        assert!(artifact_digest_of("../etc/passwd").is_err());

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("a.bin");
        std::fs::write(&out, b"old contents").unwrap();
        write_artifact_atomic(&out, b"\x00new").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"\x00new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn scientist_v1_attribution_matches_cloud_correlate_contract() {
        let attr = ResolvedAgentAttribution {
            agent_model: Some("claude-opus-4-6".to_string()),
            agent_harness: Some("antigravity".to_string()),
            mcp_client: "hanzo-cli@test".to_string(),
            experiment_group: Some("zen7-final".to_string()),
        };
        let raw = build_scientist_v1_by(
            attr.agent_model.as_deref(),
            attr.agent_harness.as_deref(),
            Some(attr.mcp_client.as_str()),
            attr.experiment_group.as_deref(),
        )
        .expect("scientist/v1 payload must build");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["schema"], json!("scientist/v1"));
        assert_eq!(parsed["agent_id"], json!("antigravity:claude-opus-4-6"));
        assert_eq!(parsed["model"], json!("claude-opus-4-6"));
        assert_eq!(parsed["agent_model"], json!("claude-opus-4-6"));
        assert_eq!(parsed["harness"], json!("antigravity"));
        assert_eq!(parsed["agent_harness"], json!("antigravity"));
        assert_eq!(parsed["experiment_group"], json!("zen7-final"));
    }

    #[tokio::test]
    async fn dispatch_job_stamps_scientist_attribution_and_records_science_operation() {
        let (base_url, reqs) = spawn_mock_dispatch_server(|req| {
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v1/devices") => (
                    200,
                    json!({
                        "devices": [{
                            "id": "dgx",
                            "hostname": "dgx",
                            "status": "online",
                            "busy": false,
                            "memory": "128 GiB",
                            "gpus": [{"name": "NVIDIA GB10", "memoryTotal": "128 GiB"}]
                        }]
                    }),
                ),
                ("GET", "/v1/agent/targets") => (200, json!({"targets": []})),
                ("GET", p) if p.starts_with("/v1/workflow/namespaces/gpu-jobs/activities?") => {
                    (200, json!({"activities": []}))
                }
                ("POST", "/v1/workflow/namespaces/gpu-jobs/activities") => (
                    200,
                    json!({
                        "activityId": req.body["activityId"],
                        "runId": req.body["runId"],
                        "status": "ACTIVITY_TASK_STATE_SCHEDULED",
                        "taskQueue": req.body["taskQueue"]
                    }),
                ),
                ("POST", "/v1/science/operations") => (201, json!({"id": "sciop_test"})),
                _ => (404, json!({"error": "not found"})),
            }
        })
        .await;

        let seam = Seam::for_http_test(&base_url, "test-token", None);
        let opts = GpuQueueDispatchOptions {
            command: "hanzo-gate run-suite --target nvfp4".to_string(),
            target: Some("dgx".to_string()),
            study_id: Some("zen7-final-v1".to_string()),
            experiment_id: Some("exp-nvfp4-1".to_string()),
            agent_model: Some("claude-opus-4-6".to_string()),
            agent_harness: Some("antigravity".to_string()),
            mcp_client: Some("hanzo-mcp@test".to_string()),
            experiment_group: Some("zen7-release".to_string()),
            ..Default::default()
        };
        let dispatched = dispatch_gpu_queue(&seam, &opts).await.unwrap();
        assert_eq!(dispatched["machine"], json!("dgx"));

        let log = reqs.lock().unwrap();
        let wf_post = log
            .iter()
            .find(|r| r.method == "POST" && r.path == "/v1/workflow/namespaces/gpu-jobs/activities")
            .expect("workflow post");
        assert_eq!(wf_post.body["input"]["agent_model"], json!("claude-opus-4-6"));
        assert_eq!(wf_post.body["input"]["agent_harness"], json!("antigravity"));
        assert_eq!(wf_post.body["input"]["experiment_group"], json!("zen7-release"));
        let by_val: Value =
            serde_json::from_str(wf_post.body["input"]["by"].as_str().unwrap()).unwrap();
        assert_eq!(by_val["schema"], json!("scientist/v1"));

        let op_post = log
            .iter()
            .find(|r| r.method == "POST" && r.path == "/v1/science/operations")
            .expect("science operation post");
        assert_eq!(op_post.body["kind"], json!("execute"));
        assert_eq!(op_post.body["surface"], json!("/v1/eval"));
        assert_eq!(op_post.body["status"], json!("running"));
        assert_eq!(op_post.body["runRef"]["studyId"], json!("zen7-final-v1"));
        assert_eq!(
            op_post.body["runRef"]["agentModel"],
            json!("claude-opus-4-6")
        );
        assert_eq!(
            op_post.body["runRef"]["agentHarness"],
            json!("antigravity")
        );
        assert_eq!(
            op_post.body["runRef"]["experimentGroup"],
            json!("zen7-release")
        );
    }
}
