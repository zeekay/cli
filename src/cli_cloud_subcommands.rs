//! `hanzo cloud` subcommand definitions (re-exported via `crate::cli_subcommands`).

use clap::Subcommand;
use std::path::PathBuf;

use crate::cli_subcommands::{
    AppCommands, ChainCommands, ContributeCommands, HostCommands, MineCommands, NetworkCommands,
    ProofCommands, ServiceCommands, UpCommands, ValidateCommands, WalletCommands,
};
use crate::commands;
use crate::commands::lifecycle::units::{
    parse_cpus, parse_disk_mb, parse_memory_mb, parse_up_disk_mb, parse_up_memory_mb,
};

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
    /// Participate as a production `hanzod` blockchain validator (`start`, `stop`, `status`, `stake`; `admin` org owner only on mainnet/testnet/devnet)
    Validate {
        #[command(subcommand)]
        command: ValidateCommands,
    },
    /// Mine OSS/free-tier AI inference and compute workloads via `hanzod`
    Mine {
        #[command(subcommand)]
        command: MineCommands,
    },
    /// Generate, verify, and inspect ML-DSA-65-signed verifiable workload receipts & proofs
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
    /// Manage org-scoped plugins (`native`, `oauth`, `key`, `channel`, `mcp`) (`/v1/plugins`)
    Plugins(commands::cloud_os::PluginsArgs),
    /// Manage event-driven sync links and webhooks (`/v1/sync`)
    Sync(commands::cloud_os::SyncArgs),
    /// Manage declarative IFTTT autopilot rules, compilation, flows, and runs (`/v1/autopilot`)
    Autopilot(commands::cloud_os::AutopilotArgs),
    /// Reconcile the Zero-Trust network registry (`POST /v1/admin/network/registry/reconcile`)
    #[command(name = "network-reconcile")]
    NetworkReconcile(commands::network_reconcile::NetworkReconcileArgs),
}
