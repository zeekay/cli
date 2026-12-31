use clap::Subcommand;
use std::path::PathBuf;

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
    /// Delivery plane health and SQL-backed Hanzo CD release status (`/v1/cd/health`, `/v1/cd`)
    Status {
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// List Hanzo CD applications, active releases, sync, and health (`GET /v1/cd`)
    Gitops {
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Deploy a workload via `/v1/cd/deploy` or trigger rapid GitOps publish + sync + health wait + auto-rollback
    Deploy(Box<commands::cd::DeployArgs>),
    /// List release history for an application (`GET /v1/cd/applications/{name}/releases`)
    Releases {
        /// Application name (DNS-1123 label, e.g. `cloud`, `api`)
        name: String,
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Adopt live Kubernetes objects into `/v1/cd` as release 1 (`POST /v1/cd/applications/{name}/adopt`)
    Adopt(commands::cd::AdoptArgs),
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
    /// Zero-downtime upgrade: canary gate -> rollout -> health check -> automatic rollback on first failure
    Upgrade(Box<commands::cd::UpgradeArgs>),
    /// Roll back an application or site to a previously deployed revision
    Rollback {
        /// Application or site name (e.g. `cloud`, `site-<slug>`)
        name: String,
        /// Optional historical release number or commit SHA from `releases` / `status.history`
        revision: Option<String>,
        /// Print as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run native Rust canary probe + CD health and drift check
    Canary(Box<commands::cd::CanaryArgs>),
    /// Unified native Rust pre/post/netpol CI/CD gate (security guard + netpol + digest pins + health)
    Gate(Box<commands::cd::GateArgs>),
    /// Nudge the `/v1/cd` leader to reconcile one or all applications (`POST /v1/cd/applications/{name}/sync`)
    Reconcile {
        /// Optional single CD application name to reconcile (omit for all visible apps)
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

pub(crate) use crate::commands::model::ModelCommands;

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
             or one of: status, ssh, git, browser, ls, rm"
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
    /// Run a loopback-only `.zt` HTTP CONNECT proxy for browsers and the Hanzo extension
    Browser {
        /// Loopback listen port for the `.zt` browser proxy
        #[arg(
            long,
            default_value_t = commands::link::browser::DEFAULT_PORT,
            value_parser = clap::value_parser!(u16).range(1..)
        )]
        port: u16,
        /// Loopback bind address (`127.0.0.1` or `::1` only)
        #[arg(long, default_value = commands::link::browser::DEFAULT_BIND)]
        bind: String,
        #[command(flatten)]
        signer: commands::link::Signer,
    },
    /// Show active Hanzo ZT linked services, local tunnels, git ZT proxy health, and IAM SSH cert validity
    Status {
        /// Emit structured JSON (redacted; never prints secrets or tokens)
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        signer: commands::link::Signer,
    },
    /// List active Hanzo ZT linked services and machine link status
    Ls {
        /// Emit structured JSON (redacted; never prints secrets or tokens)
        #[arg(long)]
        json: bool,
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
    /// Proxy raw stdio to a `.zt` host:port over the unified Hanzo ZT SOCKS5 listener (SSH `ProxyCommand`)
    #[command(name = "dial-stdio", hide = true)]
    DialStdio {
        /// Target hostname (e.g. `dgx.zt` or `ssh.dgx.hanzo`)
        host: String,
        /// Target TCP port
        #[arg(default_value_t = 22, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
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

pub(crate) use crate::cli_cloud_subcommands::CloudCommands;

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

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct TopUpArgs {
    #[command(subcommand)]
    pub(crate) command: Option<UpCommands>,
    #[arg(long, default_value = "4", value_parser = commands::lifecycle::units::parse_cpus)]
    pub(crate) cpus: u32,
    #[arg(long, default_value = "4096", value_parser = commands::lifecycle::units::parse_up_memory_mb)]
    pub(crate) memory: u64,
    #[arg(long = "disk-size", default_value = "32768", value_parser = commands::lifecycle::units::parse_up_disk_mb)]
    pub(crate) disk_size: u64,
    #[arg(long, value_name = "IMAGE", default_value = commands::up::CLOUD)]
    pub(crate) cloud: String,
    #[arg(
        long,
        value_name = "LAYOUT",
        num_args = 0..=1,
        default_missing_value = "",
        conflicts_with_all = ["ai_only", "native", "strict_registry"]
    )]
    pub(crate) local: Option<String>,
    #[arg(long, value_name = "SUBSYSTEMS", env = "CLOUD_ENABLE_STAGED")]
    pub(crate) staged: Option<String>,
    #[arg(long, value_name = "URL", env = "CLOUD_IAM_ISSUER")]
    pub(crate) iam_issuer: Option<String>,
    #[arg(long, value_name = "URL", env = "CLOUD_AI_BASE_URL")]
    pub(crate) ai_base_url: Option<String>,
    #[arg(long, env = "HANZO_STRICT_REGISTRY")]
    pub(crate) strict_registry: bool,
    #[arg(long)]
    pub(crate) attest: bool,
    #[arg(long, value_name = "CLUSTER")]
    pub(crate) link: Option<String>,
    #[arg(long, conflicts_with = "no_ui")]
    pub(crate) ui: bool,
    #[arg(long, conflicts_with = "ui")]
    pub(crate) no_ui: bool,
    #[arg(long, conflicts_with_all = ["ai_only", "cloud_only"])]
    pub(crate) full: bool,
    #[arg(long, conflicts_with_all = ["cloud_only", "full"])]
    pub(crate) ai_only: bool,
    #[arg(long, conflicts_with_all = ["ai_only", "full"])]
    pub(crate) cloud_only: bool,
    #[arg(long)]
    pub(crate) mainnet: bool,
    #[arg(long)]
    pub(crate) native: bool,
    #[arg(long, help = commands::lifecycle::runtime::RUNC_WARNING)]
    pub(crate) allow_runc: bool,
}

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct DownArgs {
    #[arg(long, conflicts_with_all = ["cloud", "all_workloads"])]
    pub(crate) vm: bool,
    #[arg(long, conflicts_with_all = ["vm", "all_workloads"])]
    pub(crate) cloud: bool,
    #[arg(long, conflicts_with_all = ["vm", "cloud"])]
    pub(crate) all_workloads: bool,
}

#[derive(Subcommand, Debug, Clone)]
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
    /// Join the `hanzo` org OSS/free-tier compute mesh (`trustTier=community`, `workloadTier=oss-free`) with a signed ML-DSA-65 admission envelope, or attach an admin-owned production `hanzod` node (`admin` org owner only)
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
    /// Show local contribution policy, Zen 8 Open Network status, and Stake-for-SI preview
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
    /// Enable idle compute contribution with signed ML-DSA-65 consent
    #[command(alias = "start")]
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
    /// Disable local compute contribution and revoke signed consent
    #[command(alias = "stop")]
    Disable {
        #[arg(long)]
        json: bool,
    },
    /// Inspect verified RLVR rollouts, PoAI credits, ML-DSA-65 ledger attestation, and Merkle claim proofs
    Credits {
        /// Epoch ID to inspect or fetch a sealed Merkle claim proof for
        #[arg(long, value_name = "EPOCH")]
        epoch: Option<u64>,
        /// Optional non-zero 20-byte 0x EVM recipient address for Merkle proof lookup
        #[arg(long, value_name = "0xADDR")]
        recipient: Option<String>,
        /// Trusted base64-encoded FIPS 204 ML-DSA-65 ledger verifying key anchor
        #[arg(long, env = "HANZO_RLVR_LEDGER_PUBKEY", value_name = "BASE64")]
        ledger_pubkey: Option<String>,
        /// Fetch and display `PoAIMerkleDistributorV1.claim(...)` Merkle proof calldata parameters
        #[arg(long)]
        proof: bool,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the sandboxed public RLVR community miner (`hanzod public-rlvr`)
    Mine {
        /// Preferred pinned Zen model ID (e.g. `zenlm/zen8`)
        #[arg(long, value_name = "ID")]
        model_id: Option<String>,
        /// Pinned 64-hex SHA-256 of the locally loaded Zen checkpoint (auto-resolved from `/v1/rlvr/status` if omitted)
        #[arg(long, value_name = "SHA256")]
        model_sha: Option<String>,
        /// Local loopback hanzo-engine URL (strictly `127.0.0.1` or `[::1]`)
        #[arg(long, value_name = "URL")]
        engine_url: Option<String>,
        /// Payout EVM address (non-zero 20-byte `0x` hex)
        #[arg(long, value_name = "0xADDR")]
        wallet: Option<String>,
        /// Optional verifiable task domain filter (`math`, `code`, `tool`, or `reasoning`)
        #[arg(long, value_name = "DOMAIN")]
        domain: Option<String>,
        /// Execute a single lease/inference/submit cycle and exit
        #[arg(long)]
        once: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ValidateCommands {
    /// Start validating on mainnet/testnet/devnet (`admin` org owner only) or local sandbox
    Start {
        network: Option<String>,
        #[arg(long, default_value_t = 500)]
        commission_bps: u16,
        #[arg(long)]
        json: bool,
    },
    /// Stop local validator participation
    Stop {
        #[arg(long)]
        json: bool,
    },
    /// Show local validator status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Stake validator collateral on mainnet/testnet/devnet (`admin` org owner only) or local sandbox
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
        /// End this sign-in after `15m`, `8h`, `7d` (default: as long as Hanzo IAM allows)
        #[arg(long, value_name = "TIME", conflicts_with = "token")]
        ttl: Option<iam::ttl::Ttl>,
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
        /// Print a new one that lasts no longer than `90s`, `15m`, `8h`
        #[arg(long, value_name = "TIME")]
        ttl: Option<iam::ttl::Ttl>,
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
        /// Requested certificate lifetime (e.g. `1h`, `4h`, `8h`, `24h`; up to server max)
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
