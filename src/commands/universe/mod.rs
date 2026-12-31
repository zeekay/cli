//! `hanzo universe` — ONE consolidated pure-Rust operations CLI for Hanzo Universe.
//!
//! Replaces all ad-hoc security, health, model-verification, lifecycle, pin, hook,
//! review, and CD shell/Python scripts with one unified Rust implementation shared
//! cleanly with `hanzo cd`, `hanzo up`, and `hanzo down`.

pub mod cd_publish;
pub mod ctl;
pub mod guard;
pub mod health;
pub mod hooks;
pub mod models;
pub mod pin;
pub mod review;

use anyhow::Result;
use clap::{Args, Subcommand};

use crate::commands::cd;
use crate::config::Config;

#[derive(Args, Debug, Clone)]
pub struct UniverseArgs {
    #[command(subcommand)]
    pub command: UniverseCommand,
}

#[derive(Subcommand, Debug, Clone)]
pub enum UniverseCommand {
    /// Run pure-Rust security, invariant, provider-credential, isolation & pre-push guards
    Guard(Box<guard::GuardArgs>),
    /// Run parallel async read-only health & negative auth gate checks
    Health(health::HealthArgs),
    /// Smoke-test `/v1/models` catalog + streaming `/v1/chat/completions`
    Models(Box<models::ModelsArgs>),
    /// Bring up a universe environment (`local` unifies with `hanzo up`; `devnet|testnet|mainnet|prod|all`)
    Up(Box<ctl::CtlArgs>),
    /// Stop a universe environment (`local` unifies with `hanzo down`; `--confirm-prod` required for prod/mainnet)
    Down(Box<ctl::CtlArgs>),
    /// Show workload status for a universe environment (pure-Rust JSON parsing, zero Python)
    Status(Box<ctl::CtlArgs>),
    /// Publish releases to `/v1/cd/applications/<app>/releases` and signed `/v1/cd/webhook/git`
    #[command(name = "cd-publish")]
    CdPublish(Box<cd_publish::CdPublishArgs>),
    /// Rapid publish + sync + health wait with optional `--auto-rollback` (shared with `hanzo cd deploy`)
    Deploy(Box<cd::DeployArgs>),
    /// Zero-downtime upgrade: canary gate -> rollout -> health wait -> automatic rollback (shared with `hanzo cd upgrade`)
    Upgrade(Box<cd::UpgradeArgs>),
    /// Roll back a CD application to a previous or specified revision (shared with `hanzo cd rollback`)
    Rollback {
        /// Application name
        name: String,
        /// Optional historical commit SHA or release revision
        revision: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Run native Rust canary probe + CD health/diff check (shared with `hanzo cd canary`)
    Canary(Box<cd::CanaryArgs>),
    /// Unified native Rust pre/post/netpol CI/CD gate (shared with `hanzo cd gate`)
    Gate(Box<cd::GateArgs>),
    /// Verify or update immutable OCI digest pins in `charts/app/values` & `releases/lockfile.yaml`
    Pin(Box<pin::PinArgs>),
    /// Install minimal git hooks delegating to `hanzo universe guard`
    Hooks(hooks::HooksArgs),
    /// Run fail-closed AI security & defect diff review via `https://api.hanzo.ai`
    Review(Box<review::ReviewArgs>),
}

pub async fn run(cfg: &mut Config, args: UniverseArgs) -> Result<()> {
    match args.command {
        UniverseCommand::Guard(a) => guard::run(*a).await,
        UniverseCommand::Health(a) => health::run(a).await,
        UniverseCommand::Models(a) => models::run(cfg, *a).await,
        UniverseCommand::Up(a) => ctl::up_env(cfg, *a).await,
        UniverseCommand::Down(a) => ctl::down_env(cfg, *a).await,
        UniverseCommand::Status(a) => ctl::status(*a).await,
        UniverseCommand::CdPublish(a) => cd_publish::run(cfg, *a).await,
        UniverseCommand::Deploy(a) => cd::deploy(cfg, *a).await,
        UniverseCommand::Upgrade(a) => cd::upgrade(cfg, *a).await,
        UniverseCommand::Rollback {
            name,
            revision,
            json,
        } => cd::rollback(cfg, &name, revision.as_deref(), json).await,
        UniverseCommand::Canary(a) => cd::canary(cfg, *a).await,
        UniverseCommand::Gate(a) => cd::gate(*a).await,
        UniverseCommand::Pin(a) => pin::run(*a).await,
        UniverseCommand::Hooks(a) => hooks::run(a),
        UniverseCommand::Review(a) => review::run(cfg, *a).await,
    }
}
