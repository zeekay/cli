use clap::Subcommand;
use std::path::PathBuf;

use crate::commands::lifecycle::units::{
    parse_cpus, parse_disk_mb, parse_memory_mb, parse_up_disk_mb, parse_up_memory_mb,
};
use crate::{commands, iam};

// ── `hanzo ci` ───────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum CiCommands {
    /// Runners, pools, queue depth, and latest pipeline run of each repository
    Status {
        /// Print the composed document as JSON
        #[arg(long)]
        json: bool,
    },
    /// Build the checked-out commit on cluster CI runners and print the image digest
    Build {
        /// A checkout of the repository to build; its commit must be pushed
        #[arg(default_value = ".")]
        context: PathBuf,
        /// The Dockerfile [default: Dockerfile]
        #[arg(short, long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// The image to push, registry/repository:tag
        #[arg(short = 't', long = "tag", value_name = "REF")]
        tag: String,
        /// Target platforms, e.g. linux/amd64,linux/arm64 [default: every architecture the fleet has]
        #[arg(long, value_delimiter = ',')]
        platform: Vec<String>,
        /// Print the finished build as JSON
        #[arg(long)]
        json: bool,
    },
    /// Stop a CI run that has not finished
    Cancel {
        /// The repository, owner/name
        repo: String,
        /// The run's id
        run: u64,
        /// Print the run as JSON
        #[arg(long)]
        json: bool,
    },
    /// Start a finished CI run again
    Rerun {
        /// The repository, owner/name
        repo: String,
        /// The run's id
        run: u64,
        /// Print the run as JSON
        #[arg(long)]
        json: bool,
    },
    /// List CI runners and pool health (`GET /v1/git/runners`)
    Runners {
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// List CI runner pools (`GET /v1/git/pools`)
    Pools {
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// List repository CI workflows (`GET /v1/git/workflows`)
    Workflows {
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
}

// ── `hanzo cd` ───────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum CdCommands {
    /// Delivery plane health and Hanzo CD GitOps application status
    Status {
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// List Hanzo CD GitOps applications, applied revisions, and sync state (`GET /v1/cd`)
    Gitops {
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Sync one application (or roll back when `--revision` is passed) (`/v1/cd/applications/{name}/sync`)
    Sync {
        /// Application name (DNS-1123 label, e.g. `universe-cd`, `cloud`, `site-<slug>`)
        name: String,
        /// Optional historical revision to roll back to
        #[arg(long)]
        revision: Option<String>,
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Roll back an application or site to a previously deployed revision
    Rollback {
        /// Application or site name (e.g. `cloud`, `site-<slug>`)
        name: String,
        /// Historical commit SHA or release id from `status.history`
        revision: String,
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the embedded GitOps reconciler (`/v1/cd/reconcile`)
    Reconcile {
        /// Optional single Application CR name to reconcile (omit for all discovered sources)
        #[arg(long)]
        source: Option<String>,
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect live vs desired manifest drift for a CD Application (`/v1/platform/apps/{app}/diff`)
    Diff {
        /// Application name
        app: String,
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify an immutable 40-char Git commit SHA pin (and optional repo HEAD / version / tag match)
    Pin(commands::release::PinCheckArgs),
    /// Generate or strictly verify cross-platform SHA-256 release checksum manifests (`SHA256SUMS`)
    Checksums(commands::release::ChecksumsArgs),
}

// ── `hanzo model` ────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum ModelCommands {
    /// Queue or launch a model training run (`runs`)
    Train {
        /// Target model or checkpoint identifier (e.g. `zen7`, `zen7_10k`)
        #[arg(id = "train_target", value_name = "MODEL")]
        target: Option<String>,
        /// Target model or checkpoint identifier (e.g. `zen7_10k`)
        #[arg(long)]
        checkpoint: Option<String>,
        /// Training dataset path or `s3://` URI
        #[arg(long)]
        from: Option<String>,
        /// Number of training steps
        #[arg(long, default_value_t = 1000)]
        steps: u64,
        /// Exclusion manifest enforced on training data
        #[arg(long = "exclusion-manifest", default_value = commands::data::DEFAULT_EXCLUSION_MANIFEST)]
        exclusion_manifest: String,
        /// Science study ID to link the training run
        #[arg(long)]
        study: Option<String>,
        /// Unified execution, resource, and placement flags
        #[command(flatten)]
        exec: crate::runtime::ExecFlags,
    },
    /// Queue a model distillation run (`runs`)
    Distill {
        /// Teacher model ID or checkpoint
        #[arg(long)]
        teacher: String,
        /// Student model ID or checkpoint
        #[arg(long)]
        student: String,
        /// Training/distillation corpus path or `s3://` URI
        #[arg(long)]
        from: Option<String>,
        /// Science study ID to link the distillation run
        #[arg(long)]
        study: Option<String>,
        /// Unified execution, resource, and placement flags
        #[command(flatten)]
        exec: crate::runtime::ExecFlags,
    },
    /// Weight-space programming and surgical model editing (`wsp`)
    #[command(disable_help_flag = true)]
    Edit(commands::forward::Forward),
    /// Pure-Rust model quantization (`safetensors`, `codecs-check`, `gguf`, `uqff`)
    #[command(disable_help_flag = true)]
    Quantize {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust BF16-teacher STE/KL quantization-aware training recovery (`recover`, `capture-teacher`, `merge-gguf`, `distill`)
    #[command(disable_help_flag = true)]
    Qat {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust weight composition and evolutionary delta soups (`soup`, `pareto-soup`, `compose`, `project`, `aggregate`, `compress`)
    #[command(disable_help_flag = true)]
    Soup {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust LoRA or delta merge into GGUF or safetensors checkpoints
    #[command(disable_help_flag = true)]
    Merge {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust packaging, strict audit, SHA256SUMS, specialist proof, and HF release
    #[command(disable_help_flag = true)]
    Pack {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust continuous learning (`status|consent|skills|inspect|export|import|rollback|reset|budget`)
    Learn(commands::learn::LearnArgs),
    /// Manage continuous project-local Zen 7 weights (`.hanzo/weights/` & `.hanzo/memory/`)
    Weights {
        #[command(subcommand)]
        command: hanzo_gen::learning::cli::WeightsSubcommand,
    },
    /// Serve a model on a local `/v1` inference endpoint or remote fleet node
    Serve {
        /// Model ID or alias to serve
        #[arg(id = "serve_target", value_name = "MODEL")]
        model: String,
        #[arg(long, value_name = "FILE")]
        overlay: Option<String>,
        /// Unified execution, resource, and placement flags
        #[command(flatten)]
        exec: crate::runtime::ExecFlags,
        #[arg(last = true, allow_hyphen_values = true)]
        passthrough: Vec<String>,
    },
    /// List cached and active local AI models
    List {
        #[arg(long)]
        json: bool,
    },
    /// Pull model weights into the shared Hugging Face cache
    Pull {
        model: String,
        #[arg(long, default_value = "local")]
        node: String,
    },
    /// Inspect model metadata, local cache snapshot, or serving engine `/v1/learning/identity`
    Inspect {
        /// Model ID or alias (e.g. `zen7`, `zen7-coder`)
        model: String,
        /// Engine base URL for live checkpoint identity verification
        #[arg(long = "engine-url", default_value = commands::learn::DEFAULT_ENGINE_URL)]
        engine_url: String,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// The engine this machine's hanzod runs: what it serves, which build, the lease on the GPU
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Start the engine, or move it onto another model
    Load { model: Option<String> },
    /// Stop the engine, and keep it stopped until `load` or `swap`
    Unload,
    /// Drain, stop, start another build or checkpoint, verify it; on failure the old one returns
    Swap {
        /// The build to run: `hanzo-engine-<VERSION>` beside the one in use
        #[arg(long)]
        version: Option<String>,
        /// The checkpoint directory the primary model of the engine config is moved onto
        #[arg(long, value_name = "DIR")]
        checkpoint: Option<String>,
        /// The base_model_sha256 the new engine must report
        #[arg(long)]
        sha256: Option<String>,
        /// Seconds to wait for requests in flight before giving up (the engine is then untouched)
        #[arg(long, value_name = "SECS")]
        drain: Option<u64>,
        /// Seconds to wait for unified memory to be admitted; nothing running is stopped to make room
        #[arg(long = "wait-memory", value_name = "SECS")]
        wait_memory: Option<u64>,
    },
}

// ── `hanzo memory` ───────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum MemoryCommands {
    /// Compile a `.hmem` v1 memory bank in pure Rust (or schedule a remote run via `--on`)
    Build(Box<commands::memory::BuildArgs>),
    /// Fetch/verify a `.hmem` bank and mount it live on a Hanzo engine
    Mount(commands::memory::MountArgs),
    /// Unmount a `.hmem` memory bank from a Hanzo engine
    Unmount(commands::memory::UnmountArgs),
    /// List marketplace `.hmem` memory banks (`GET /v1/memory/banks`)
    List(commands::memory::ListArgs),
    /// Validate a local `.hmem` bank and publish it to `POST /v1/memory/banks`
    Publish(Box<commands::memory::PublishArgs>),
    /// Inspect a local `.hmem` memory bank's header, stamps, and SHA-256
    Inspect(commands::memory::InspectArgs),
    /// Verify a local `.hmem` memory bank's cryptographic integrity and base-model binding
    Verify(commands::memory::VerifyArgs),
    /// Purchase metered or license access to a memory bank (`POST /v1/memory/banks/{id}/purchase`)
    Buy(commands::memory::BuyArgs),
    /// Inspect creator royalties and payouts (`GET /v1/memory/banks/earnings`)
    Earnings(commands::memory::EarningsArgs),
    /// Zero-VRAM NVMe-mmap ML-DSA-65 signed `.plebank` construction, verification, and query
    #[command(name = "ple-bank", disable_help_flag = true)]
    PleBank {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

// ── `hanzo agent` ────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum AgentCommands {
    /// Run or configure the local Hanzo MCP server (`doctor`, `install`, `pair`, `connect`)
    #[command(args_conflicts_with_subcommands = true)]
    Mcp {
        #[command(subcommand)]
        command: Option<McpCommands>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Surgical autopilot (`decontam`, `cache-key`, `verify-budget`, `schema`)
    #[command(disable_help_flag = true)]
    Autopilot(commands::forward::Forward),
    /// RecursiveSI v1 runner (`matrix`, `run`, `verify-seal`)
    #[command(disable_help_flag = true)]
    Rsi(commands::forward::Forward),
    /// Run a local Hanzo Bot gateway or embedded agent wired to local LLMs
    Bot {
        #[command(subcommand)]
        command: BotCommands,
    },
    /// Hanzo inbox, execution requests, and approval workflows
    Inbox(commands::inbox::InboxArgs),
    /// Canonical unified Hanzo system prompt and progressive `hanzoskills.com` discovery
    Prompt(commands::prompt::PromptArgs),
    /// Point an agent at the desktop and browser instead of the repo
    Desktop(Box<commands::cloud_sessions::SessionArgs>),
}

#[derive(Subcommand)]
pub(crate) enum McpCommands {
    /// Diagnose MCP clients, native computer control, ZAP router, and browser extension
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        fix: bool,
    },
    /// Configure Hanzo MCP for one or all local AI clients
    Install {
        #[arg(default_value = "all")]
        target: String,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Print or reset this user's browser pairing code for ZAP
    Pair {
        #[arg(long)]
        reset: bool,
    },
    /// Build tgrep's trigram index for a directory
    Index {
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Serve a single explicitly shared browser tab over stdio
    Share {
        #[arg(long)]
        browser: String,
        #[arg(long)]
        tab: String,
        #[arg(long)]
        url: String,
    },
    /// Run a Kai action via hanzo-mcp
    Kai {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Connect this machine to Hanzo Cloud for mobile, cloud agents, and third-party MCP clients
    Connect {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        once: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum BotCommands {
    /// Start the local Hanzo Bot gateway
    Gateway {
        #[arg(long, default_value_t = 19001)]
        port: u16,
        #[arg(long, default_value = "zen-nano")]
        model: String,
        #[arg(long, default_value = "http://127.0.0.1:1234")]
        engine_url: String,
        #[arg(long)]
        force: bool,
    },
    /// Send a one-shot prompt to the local Hanzo Bot
    Ask {
        message: String,
        #[arg(long, default_value = "zen-nano")]
        model: String,
        #[arg(long, default_value = "http://127.0.0.1:1234")]
        engine_url: String,
        #[arg(long)]
        json: bool,
    },
    /// Browser and computer-use automation
    Browser {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show local Hanzo Bot gateway status
    Status {
        #[arg(long, default_value = "http://127.0.0.1:1234")]
        engine_url: String,
        #[arg(long, default_value_t = 19001)]
        port: u16,
    },
}

// ── `hanzo compute` ──────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum ComputeCommands {
    /// Linked and cloud machines, provider accounts, usage, and target selection (`/v1/devices`)
    Machines(commands::machines::MachinesArgs),
    /// Available GPUs across linked and cloud machines (`/v1/gpus`)
    Gpus(commands::machines::GpusArgs),
    /// Discover linked compute fleet machines (`/v1/devices`)
    Fleet(commands::science::MachinesArgs),
    /// Manage the local microVM (`start|stop|resize|status`) or pass args through to `hanzo-vm`
    #[command(disable_help_flag = true)]
    Vm {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Provide this machine as a CI runner
    Runner {
        #[command(subcommand)]
        command: RunnerCommands,
    },
    /// Show local 3-layer system status and cloud fleet health
    Status {
        /// Show the fleet as the device registry states it
        #[arg(long)]
        infer: bool,
        /// Show only the local 3-layer system status (skip remote cloud fleet query)
        #[arg(long)]
        local: bool,
    },
    /// Manage the local or Zero-Trust Hanzo Kubernetes cluster (`kubectl` passthrough)
    #[command(disable_help_flag = true)]
    K8s {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Agent sandboxes and isolated execution environments
    Sandbox {
        #[command(subcommand)]
        command: Option<SandboxCommands>,
    },
    /// Live telemetry inspector and cluster dashboard for GPU inference cluster & models
    Monitor(commands::monitor::Args),
    /// Keep this machine present in the fleet: one beat every 30s, no shell, no session
    Beat,
    /// Opt-in shell startup hook and quiet background fleet presence + runner
    Shell {
        #[command(subcommand)]
        command: commands::shell::Action,
    },
    /// Pull and load models across the distributed cluster fleet
    Load {
        #[arg(long, default_value = "all")]
        node: String,
        #[arg(long)]
        model: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum RunnerCommands {
    /// Start registering and running CI jobs on this machine
    Start,
}

pub(crate) fn parse_link_target(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.parse::<u16>().is_ok_and(|p| p > 0)
        || s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with('~')
        || s.contains(':')
    {
        Ok(s.to_string())
    } else {
        Err(format!(
            "unknown link subcommand or target `{s}` — pass a local port (e.g. `hanzo link 3000`), \
             or one of: ssh, git, ls, rm"
        ))
    }
}

#[derive(Subcommand)]
pub(crate) enum LinkCommands {
    /// Enable IAM-secured `ssh.zt` on this machine, or connect to a remote machine (`hanzo link ssh [MACHINE]`)
    Ssh {
        /// Optional remote machine name to connect to over Hanzo ZT
        machine: Option<String>,
        /// Local SSH port to expose when hosting `ssh.zt`
        #[arg(long, default_value_t = 22, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        /// Remote SSH user when connecting to a machine
        #[arg(short = 'l', long)]
        user: Option<String>,
        #[command(flatten)]
        signer: commands::link::Signer,
        /// Additional arguments forwarded to `ssh` when connecting to a machine
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Configure and connect PQ `git.zt` automatically over Hanzo ZT
    Git {
        /// Local tunnel port for `git.zt` (default 2224 for client, 2222 for --host)
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        /// Host local git over Hanzo ZT instead of connecting as client
        #[arg(long)]
        host: bool,
        #[command(flatten)]
        signer: commands::link::Signer,
    },
    /// List active Hanzo ZT linked services and machine link status
    Ls {
        #[command(flatten)]
        signer: commands::link::Signer,
    },
    /// Remove a published Hanzo ZT service
    Rm {
        name: String,
        #[command(flatten)]
        signer: commands::link::Signer,
    },
    /// Grant a local folder to cloud coding runs
    Grant { folder: PathBuf },
    /// Revoke a granted local folder
    Revoke { folder: PathBuf },
    /// List folders granted to cloud coding runs
    Folders,
    /// Inspect, export, diff, and sync `~/.hanzo/dev/AGENTS.md` across linked machines
    Instructions {
        #[command(subcommand)]
        command: commands::link::instructions::InstructionsCommands,
    },
}

#[derive(Subcommand)]
pub(crate) enum SandboxCommands {
    /// Run a coding agent in an isolated sandbox
    Run(Box<commands::cloud_sessions::SessionArgs>),
    /// Execute a command inside the Seatbelt kernel sandbox (or `--vm` Linux microVM)
    Exec {
        #[arg(long)]
        vm: bool,
        #[arg(long, requires = "vm")]
        allow_net: bool,
        #[arg(short = 'C', long, conflicts_with = "vm")]
        cd: Option<PathBuf>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Run a sandboxed headless browser computer-use capture & audit on a URL
    Computer {
        url: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "http://127.0.0.1:1234")]
        engine_url: String,
    },
    /// List active sandboxes & agent workspaces
    List,
    /// Explore container environments, sandbox templates, and model catalog
    Explore,
    /// Start an isolated sandbox environment
    Start {
        name: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(long, default_value = "local")]
        node: String,
    },
    /// Stop a running sandbox environment
    Stop { name: Option<String> },
    /// Launch an environment from a template
    Launch {
        template: String,
        #[arg(long, default_value = "local")]
        node: String,
    },
    /// Show the models the fleet's engines report on `/v1/devices`
    Models,
    /// Pull model weights targeting a specific node
    Pull {
        model: String,
        #[arg(long, default_value = "local")]
        node: String,
    },
    /// Load model weights into memory across the cluster fleet
    Load {
        #[arg(long, default_value = "all")]
        node: String,
        #[arg(long)]
        model: Option<String>,
    },
    /// Open the interactive fleet operations console
    Ui,
}

// ── `hanzo cloud` ────────────────────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum CloudCommands {
    /// Bring up the local Hanzo Cloud environment
    Up {
        #[command(subcommand)]
        command: Option<UpCommands>,
        #[arg(long, default_value = "4", value_parser = parse_cpus)]
        cpus: u32,
        #[arg(long, default_value = "4096", value_parser = parse_up_memory_mb)]
        memory: u64,
        #[arg(long = "disk-size", default_value = "32768", value_parser = parse_up_disk_mb)]
        disk_size: u64,
        #[arg(long, value_name = "IMAGE", default_value = commands::up::CLOUD)]
        cloud: String,
        #[arg(
            long,
            value_name = "LAYOUT",
            num_args = 0..=1,
            default_missing_value = "",
            conflicts_with_all = ["ai_only", "native", "strict_registry"]
        )]
        local: Option<String>,
        #[arg(long, value_name = "SUBSYSTEMS", env = "CLOUD_ENABLE_STAGED")]
        staged: Option<String>,
        #[arg(long, value_name = "URL", env = "CLOUD_IAM_ISSUER")]
        iam_issuer: Option<String>,
        #[arg(long, value_name = "URL", env = "CLOUD_AI_BASE_URL")]
        ai_base_url: Option<String>,
        #[arg(long, env = "HANZO_STRICT_REGISTRY")]
        strict_registry: bool,
        #[arg(long)]
        attest: bool,
        #[arg(long, value_name = "CLUSTER")]
        link: Option<String>,
        #[arg(long, conflicts_with = "no_ui")]
        ui: bool,
        #[arg(long, conflicts_with = "ui")]
        no_ui: bool,
        #[arg(long, conflicts_with_all = ["ai_only", "cloud_only"])]
        full: bool,
        #[arg(long, conflicts_with_all = ["cloud_only", "full"])]
        ai_only: bool,
        #[arg(long, conflicts_with_all = ["ai_only", "full"])]
        cloud_only: bool,
        #[arg(long)]
        mainnet: bool,
        #[arg(long)]
        native: bool,
        #[arg(long, help = commands::lifecycle::runtime::RUNC_WARNING)]
        allow_runc: bool,
    },
    /// Stop workloads in the selected environment while keeping the local runtime warm
    Down {
        #[arg(long, conflicts_with_all = ["cloud", "all_workloads"])]
        vm: bool,
        #[arg(long, conflicts_with_all = ["vm", "all_workloads"])]
        cloud: bool,
        #[arg(long, conflicts_with_all = ["vm", "cloud"])]
        all_workloads: bool,
    },
    /// Start the local Hanzo runtime without deploying Cloud or apps
    Start {
        #[arg(long, default_value = "4", value_parser = parse_cpus)]
        cpus: u32,
        #[arg(long, default_value = "4096", value_parser = parse_memory_mb)]
        memory: u64,
        #[arg(long = "disk-size", default_value = "32768", value_parser = parse_disk_mb)]
        disk_size: u64,
        #[arg(long)]
        native: bool,
        #[arg(long, help = commands::lifecycle::runtime::RUNC_WARNING)]
        allow_runc: bool,
        #[arg(long, env = "HANZO_STRICT_REGISTRY")]
        strict_registry: bool,
    },
    /// Restart the local Hanzo runtime and restore previously running workloads
    Restart {
        #[arg(long, default_value = "4", value_parser = parse_cpus)]
        cpus: u32,
        #[arg(long, default_value = "4096", value_parser = parse_memory_mb)]
        memory: u64,
        #[arg(long = "disk-size", default_value = "32768", value_parser = parse_disk_mb)]
        disk_size: u64,
        #[arg(long, value_name = "IMAGE", default_value = commands::up::CLOUD)]
        cloud: String,
        #[arg(long, value_name = "SUBSYSTEMS", env = "CLOUD_ENABLE_STAGED")]
        staged: Option<String>,
        #[arg(long, value_name = "URL", env = "CLOUD_IAM_ISSUER")]
        iam_issuer: Option<String>,
        #[arg(long, value_name = "URL", env = "CLOUD_AI_BASE_URL")]
        ai_base_url: Option<String>,
        #[arg(long, env = "HANZO_STRICT_REGISTRY")]
        strict_registry: bool,
        #[arg(long)]
        native: bool,
        #[arg(long, help = commands::lifecycle::runtime::RUNC_WARNING)]
        allow_runc: bool,
    },
    /// Reset local Hanzo dev environment state
    Reset {
        #[arg(long)]
        all: bool,
    },
    /// Start, stop, restart, and inspect local Hanzo platform services
    Service {
        #[command(subcommand)]
        command: Option<ServiceCommands>,
    },
    /// Start, stop, list, and inspect logs for local user applications
    App {
        #[command(subcommand)]
        command: Option<AppCommands>,
    },
    /// The local cloud host — serve cloud commands from a checkout
    Host {
        #[command(subcommand)]
        command: HostCommands,
    },
    /// Network selection, local `hanzod` node operations, and sovereign networks
    Network {
        #[command(subcommand)]
        command: NetworkCommands,
    },
    /// Wallet identity — PQ cloud custody (KMS/MPC) or local keychain
    Wallet {
        #[command(subcommand)]
        command: WalletCommands,
    },
    /// Opt in to or out of the embedded chain (`hanzo-chain`)
    Chain {
        #[command(subcommand)]
        command: ChainCommands,
    },
    /// Non-exportable KMS remote signing, verification, key custody, and sealed org secrets
    Kms {
        #[command(subcommand)]
        command: commands::kms::KmsCommands,
    },
    /// Native release verification: immutable SHA pinning, SHA-256 checksums, and updater signing
    Release {
        #[command(subcommand)]
        command: commands::release::ReleaseCommands,
    },
    /// Open the unified Hanzo operations console
    Console(commands::console::ConsoleArgs),
    /// Show local 3-layer system status and cloud fleet health
    Status {
        #[arg(long)]
        infer: bool,
        #[arg(long)]
        local: bool,
    },
    /// Upgrade every Hanzo tool (`hanzo`, `mcp`, `zt`) to its current release
    Upgrade { tools: Vec<String> },
    /// Roll back the local runtime to the last completed blueprint
    Rollback {
        #[arg(long, help = commands::lifecycle::runtime::RUNC_WARNING)]
        allow_runc: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Converge local 3-layer Hanzo infrastructure to match desired state
    Reconcile {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        native: bool,
        #[arg(long, help = commands::lifecycle::runtime::RUNC_WARNING)]
        allow_runc: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify cryptographic compute receipts, local node provenance, cluster attestation, or release integrity
    Verify {
        file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["file", "attest", "offline"])]
        releases: bool,
        #[arg(long, conflicts_with_all = ["file", "releases"])]
        attest: bool,
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value_t = 3600)]
        max_age_secs: i64,
        #[arg(long)]
        no_replay: bool,
        #[arg(long)]
        json: bool,
    },
    /// A shell on a Hanzo machine over Hanzo ZT or Cloudflare Access
    Ssh {
        machine: String,
        #[arg(short = 'l', long)]
        user: Option<String>,
        #[arg(long, value_enum, default_value_t)]
        via: commands::ssh::Via,
        #[command(flatten)]
        signer: commands::link::Signer,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Scan local files for exposed secrets
    Scan { path: PathBuf },
    /// Look at a file in the terminal: images, PDFs, documents, tables, code, video
    Preview {
        path: PathBuf,
        #[arg(long)]
        tui: bool,
    },
    /// Serve, bundle, and preview local web SPAs and static sites
    Serve(commands::serve::Args),
    /// Build a container image with BuildKit inside a `hanzo-vm` microVM
    Build(commands::build::Args),
    /// Collect and share a redacted coding session & diagnostic report
    Report {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Discover this machine's unified cryptographic node identity and capabilities
    Discover {
        #[arg(long)]
        json: bool,
    },
    /// Configure opt-in resource contribution limits, schedule, and signed consent (compat alias for `hanzo contribute`)
    #[command(hide = true)]
    Contribute {
        /// Opt in to the Zen 8 Open Network (48h / >99% availability / Next-Day D+1 cohort)
        #[arg(long)]
        zen8_beta: bool,
        /// Optional Stake-for-SI amount (LUX/AI/ZOO) for concave sub-linear SI weight preview/recording
        #[arg(long, value_name = "AMOUNT")]
        stake: Option<f64>,
        /// Show contribution & Zen 8 Beta status without modifying local policy
        #[arg(long)]
        status: bool,
        /// Authorize sharing idle local compute limits
        #[arg(long, visible_alias = "yes")]
        consent: bool,
        /// Push the signed policy to local hanzod immediately (fail if unavailable)
        #[arg(long)]
        sync: bool,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        command: Option<ContributeCommands>,
    },
    /// Join a Hanzo decentralized cloud network with a signed Ed25519 admission envelope
    Join {
        network: Option<String>,
        #[arg(long = "class", value_name = "CLASS")]
        classes: Vec<String>,
        #[arg(long)]
        hours_per_day: Option<f64>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Gracefully drain and leave a Hanzo decentralized cloud network
    Leave {
        network: Option<String>,
        #[arg(long)]
        no_drain: bool,
        #[arg(long)]
        revoke_key: bool,
        #[arg(long)]
        json: bool,
    },
    /// Participate as a blockchain validator (`start`, `stop`, `status`, `stake`)
    Validate {
        #[command(subcommand)]
        command: ValidateCommands,
    },
    /// Mine AI inference and compute workloads via `hanzod`
    Mine {
        #[command(subcommand)]
        command: MineCommands,
    },
    /// Generate, verify, and inspect Ed25519-signed verifiable workload receipts & proofs
    Prove {
        #[command(subcommand)]
        command: ProofCommands,
    },
    /// Inspect metered workload receipts, rewards, and payout balances
    Earnings {
        #[arg(long)]
        network: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        local: bool,
        #[arg(long)]
        json: bool,
    },
    /// Personal & organization knowledge graph
    Graph {
        #[command(subcommand)]
        command: commands::graph::GraphCommands,
    },
    /// List and manage connected social & messaging channels
    Channels(commands::channels::ChannelsArgs),
    /// Connect a social or messaging channel via OAuth
    Connect(commands::channels::ConnectArgs),
    /// Create, schedule, publish, and inspect social posts & RSS autoposts
    Post(commands::channels::PostArgs),
}

#[derive(Subcommand)]
pub(crate) enum ServiceCommands {
    Start {
        name: String,
    },
    Stop {
        name: String,
    },
    Restart {
        name: String,
    },
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum AppCommands {
    Start {
        name: Option<String>,
    },
    Stop {
        name: Option<String>,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    Logs {
        name: Option<String>,
        #[arg(short = 'f', long = "follow")]
        follow: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ChainCommands {
    Up { network: String },
    Status,
    Down,
}

#[derive(Subcommand)]
pub(crate) enum HostCommands {
    Start,
    Status,
    Stop,
    Serve {
        #[arg(default_value = "cloud")]
        service: String,
        #[arg(last = true, allow_hyphen_values = true)]
        passthrough: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum UpCommands {
    Console,
    Status,
    Ca {
        #[arg(long, conflicts_with_all = ["path", "json"])]
        env: bool,
        #[arg(long, conflicts_with_all = ["env", "json"])]
        path: bool,
        #[arg(long, conflicts_with_all = ["env", "path"])]
        json: bool,
    },
    Plan {
        #[arg(long)]
        json: bool,
    },
    Rollback,
    Down {
        #[arg(long, conflicts_with_all = ["cloud", "all_workloads"])]
        vm: bool,
        #[arg(long, conflicts_with_all = ["vm", "all_workloads"])]
        cloud: bool,
        #[arg(long, conflicts_with_all = ["vm", "cloud"])]
        all_workloads: bool,
    },
    #[command(hide = true)]
    Supervise {
        #[arg(long)]
        runtime_only: bool,
    },
    #[command(external_subcommand)]
    Service(Vec<String>),
}

#[derive(Subcommand)]
pub(crate) enum NetworkCommands {
    List,
    Current,
    Use {
        name: String,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Sessions {
        #[command(subcommand)]
        command: Option<crate::commands::daemon::SessionCommand>,
    },
    Computer {
        #[arg(value_name = "ACTION")]
        action: Option<String>,
        #[arg(long, value_name = "JSON")]
        data: Option<String>,
        #[arg(long = "arg", value_name = "KEY=VALUE")]
        args: Vec<String>,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        json: bool,
    },
    Add {
        name: String,
        #[arg(long)]
        network_id: u64,
        #[arg(long)]
        chain_id: Option<u64>,
        #[arg(long)]
        rpc: String,
        #[arg(long)]
        api: String,
        #[arg(long)]
        iam: Option<String>,
        #[arg(long)]
        explorer: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        activate: bool,
    },
    Discover {
        #[arg(long)]
        json: bool,
    },
    Join {
        network: Option<String>,
        #[arg(long = "class", value_name = "CLASS")]
        classes: Vec<String>,
        #[arg(long)]
        hours_per_day: Option<f64>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    Leave {
        network: Option<String>,
        #[arg(long)]
        no_drain: bool,
        #[arg(long)]
        revoke_key: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ContributeCommands {
    Status {
        /// Display Zen 8 Open Network 48h cohort unlock timeline and Stake-for-SI preview
        #[arg(long)]
        zen8_beta: bool,
        /// Optional Stake-for-SI amount (LUX/AI/ZOO) for multiplier preview
        #[arg(long, value_name = "AMOUNT")]
        stake: Option<f64>,
        #[arg(long)]
        json: bool,
    },
    Enable {
        #[arg(long = "class", value_name = "CLASS")]
        classes: Vec<String>,
        #[arg(long)]
        max_cpu_cores: Option<usize>,
        #[arg(long)]
        max_memory_gb: Option<u32>,
        #[arg(long)]
        max_gpu_percent: Option<u8>,
        #[arg(long)]
        hours_per_day: Option<f64>,
        #[arg(long)]
        schedule: Option<String>,
        #[arg(long)]
        network: Option<String>,
        /// Opt in to the Zen 8 Open Network (48h / >99% availability / Next-Day D+1 cohort)
        #[arg(long)]
        zen8_beta: bool,
        /// Optional Stake-for-SI amount (LUX/AI/ZOO) for concave sub-linear SI weight preview/recording
        #[arg(long, value_name = "AMOUNT")]
        stake: Option<f64>,
        #[arg(long, visible_alias = "yes")]
        consent: bool,
        #[arg(long)]
        sync: bool,
        #[arg(long)]
        json: bool,
    },
    Disable {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ValidateCommands {
    Start {
        network: Option<String>,
        #[arg(long, default_value_t = 500)]
        commission_bps: u16,
        #[arg(long)]
        json: bool,
    },
    Stop {
        #[arg(long)]
        json: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Stake {
        #[arg(long)]
        amount: String,
        #[arg(long)]
        network: Option<String>,
        #[arg(long, default_value_t = 500)]
        commission_bps: u16,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum MineCommands {
    Start {
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        network: Option<String>,
        #[arg(long, default_value_t = 1)]
        max_concurrency: u32,
        #[arg(long)]
        json: bool,
    },
    Stop {
        #[arg(long)]
        json: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ProofCommands {
    Generate {
        #[arg(long)]
        workload_id: String,
        #[arg(long)]
        model: String,
        #[arg(long, default_value_t = 0)]
        input_tokens: u64,
        #[arg(long, default_value_t = 0)]
        output_tokens: u64,
        #[arg(long, default_value_t = 0)]
        compute_ms: u64,
        #[arg(long)]
        network: Option<String>,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Verify {
        file: PathBuf,
        #[arg(long, default_value_t = 3600)]
        max_age_secs: i64,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        check_replay: bool,
        #[arg(long)]
        json: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Receipts {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum WalletCommands {
    Show,
    Address,
    Create {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        local: bool,
        #[arg(long, default_value = "kms")]
        custody: String,
    },
    Import {
        secret: String,
        #[arg(long)]
        name: Option<String>,
    },
    Use {
        address: String,
    },
    List,
}

// ── `hanzo auth` & `hanzo config` ────────────────────────────────────────────

#[derive(Subcommand)]
pub(crate) enum AuthCommands {
    /// Sign in (defaults to Hanzo IAM; pass `--provider <name>` for another provider)
    Login {
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        #[arg(long, value_name = "TOKEN")]
        token: Option<String>,
        #[arg(long, value_name = "ACCOUNT", conflicts_with = "token")]
        account: Option<String>,
    },
    /// Sign out one identity (the active one by default), or every identity with `--all`
    Logout {
        #[arg(value_name = "IDENTITY")]
        identity: Option<String>,
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        all: bool,
    },
    /// Who is signed in: the active identity and its org
    Whoami {
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        json: bool,
    },
    /// Every identity this machine holds, the active one marked
    List {
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        json: bool,
    },
    /// Make an identity (`owner/name`) active or set default organization context
    Switch {
        #[arg(value_name = "TARGET")]
        identity: Option<String>,
        #[arg(long = "org", value_name = "ORG", conflicts_with = "clear_org")]
        context_org: Option<String>,
        #[arg(long)]
        clear_org: bool,
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
    },
    /// Print the active identity's short-lived access token
    Token {
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        network: Option<String>,
    },
    /// Git credential helper for factory.hanzo.ai and git.hanzo.ai
    #[command(name = "git-credential")]
    GitCredential {
        /// Git credential operation (`get`, `store`, or `erase`)
        #[arg(value_enum)]
        operation: commands::auth::GitCredentialOp,
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
    },
    /// Manage SSH public keys via Hanzo IAM (`list`, `add`, `delete`)
    #[command(name = "ssh-key")]
    SshKey {
        #[command(subcommand)]
        command: SshKeyCommands,
    },
    /// Request a short-lived OpenSSH user certificate from Hanzo IAM (`/v1/iam/ssh/certificate`)
    #[command(name = "ssh-cert")]
    SshCert {
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        network: Option<String>,
        /// Private key path (defaults to `~/.ssh/hanzo_ed25519`; generated if absent)
        #[arg(long, value_name = "PATH")]
        key: Option<std::path::PathBuf>,
        /// Requested certificate lifetime (e.g. `1h`, `4h`, `8h`)
        #[arg(long, default_value = commands::auth::DEFAULT_SSH_CERT_TTL)]
        ttl: String,
        /// Target audience embedded in `aud@hanzo.ai` (defaults to `hanzo-git`)
        #[arg(long, default_value = commands::auth::DEFAULT_SSH_CERT_AUDIENCE)]
        audience: String,
        /// Optional comma-separated IP/CIDR list for the `source-address` critical option
        #[arg(long, value_name = "CIDR")]
        source_address: Option<String>,
        /// Override the IAM issuer origin (defaults to the active brand's IAM origin)
        #[arg(long, value_name = "URL")]
        issuer: Option<String>,
        /// Upsert a managed PQ SSH stanza for `ssh.hanzo.ai`, `git.zt`, and `ssh.*.hanzo` in `~/.ssh/config`
        #[arg(long)]
        configure_ssh: bool,
        /// Print the certificate issuance metadata as JSON
        #[arg(long)]
        json: bool,
    },
    #[command(external_subcommand)]
    Other(Vec<String>),
}

#[derive(Subcommand)]
pub(crate) enum SshKeyCommands {
    /// List SSH public keys registered for your Hanzo IAM identity / org
    List {
        #[arg(long, env = "HANZO_API_URL", default_value = commands::ssh_key::DEFAULT_API_URL)]
        api: String,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        json: bool,
    },
    /// Add an SSH public key to Hanzo IAM / Factory via `/v1/git/keys`
    Add {
        #[arg(value_name = "KEY_FILE")]
        key_file: Option<PathBuf>,
        #[arg(short = 't', long)]
        title: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        read_only: bool,
        #[arg(long, env = "HANZO_API_URL", default_value = commands::ssh_key::DEFAULT_API_URL)]
        api: String,
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        json: bool,
    },
    /// Delete an SSH public key by ID
    Delete {
        id: String,
        #[arg(long, env = "HANZO_API_URL", default_value = commands::ssh_key::DEFAULT_API_URL)]
        api: String,
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ConfigCommands {
    /// List local CLI configuration entries
    List,
    /// Read a configuration value by key
    Get { key: String },
    /// Set a configuration value by key
    Set { key: String, value: String },
    /// Emit unified Operation Registry schemas (`mcp`, `json-schema`, `openapi`, `python-sdk`, `desktop`, `docs`)
    Schema {
        /// Output surface format
        #[arg(long, value_enum, default_value_t = commands::config::SchemaFormat::JsonSchema)]
        format: commands::config::SchemaFormat,
        /// Optional comma-separated backend capabilities to surface flat at top level (e.g. `kms,s3`)
        #[arg(long, value_delimiter = ',')]
        capabilities: Vec<String>,
    },
    #[command(hide = true)]
    Profile,
}
