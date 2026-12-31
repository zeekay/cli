#![deny(warnings)]

use anyhow::Result;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use std::path::PathBuf;

mod cli_cloud_subcommands;
mod cli_dispatch;
mod cli_dispatch_extra;
mod cli_subcommands;
mod commands;
mod config;
mod dx_cache;
mod iam;
mod image;
mod paths;
mod runtime;
mod telemetry;
mod zap;

#[cfg(test)]
mod main_lifecycle_tests;
#[cfg(test)]
mod main_product_tests;
#[cfg(test)]
mod main_tests;

pub use hanzo_gen::warn;

use cli_subcommands::*;
use commands::dev::Target;

#[derive(Parser)]
#[command(name = "hanzo")]
#[command(author = "Hanzo AI")]
#[command(disable_version_flag = true, disable_help_subcommand = true)]
#[command(about = "Unified CLI for Hanzo AI development tools", long_about = None)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
struct Cli {
    /// Sets a custom config file
    #[arg(short, long, value_name = "FILE", global = true)]
    config: Option<PathBuf>,

    /// Act as this org instead of your own
    #[arg(long = "as", value_name = "ORG", global = true, overrides_with = "org")]
    org: Option<String>,

    /// Increase logging verbosity
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Print the CLI version
    #[arg(short = 'V', long = "version", action = clap::ArgAction::SetTrue)]
    version: bool,

    /// The coding-session args, flattened so a bare `hanzo [flags] [task]` is a
    /// coding session with them. Ignored when an explicit subcommand is given.
    #[command(flatten)]
    code: commands::cloud_sessions::SessionArgs,

    #[command(subcommand)]
    command: Option<Commands>,
}

/// Strictly consolidated top-level CLI grammar:
/// 20 canonical nouns + 13 universal lifecycle verbs + 6 onboarding/connection/upgrade verbs (39 total).
/// Zero aliases, zero hidden shims, zero duplicate verbs.
#[derive(Subcommand)]
enum Commands {
    // ── 20 Canonical Nouns ───────────────────────────────────────────────────
    /// Coding agents and interactive development sessions
    Dev(Box<commands::cloud_sessions::SessionArgs>),

    /// Unified infrastructure operations CLI and 9-view TUI (`pods`, `nodes`, `models`, `workloads`)
    Console(commands::console::ConsoleArgs),

    /// Hanzo Factory runner status, recent runs, cancel, rerun, and image builds
    Factory {
        #[command(subcommand)]
        command: commands::factory::FactoryCommands,
    },

    /// Repositories, commits, branches, pull requests, keys, and PQ `.zt` Git operations
    Git,

    /// Pull requests, diffs, comments, reviews, and remote ref deletion on Hanzo Factory (`/v1/git`)
    Pr(Box<commands::git::PrArgs>),

    /// Repository issues, labels, state transitions, and comments on Hanzo Factory (`/v1/git`)
    Issue(Box<commands::git::IssueArgs>),

    /// Pipelines, builds, runners, pools, workflows, and CI test gates
    Ci {
        #[command(subcommand)]
        command: Option<CiCommands>,
    },

    /// Deployments, releases, rollouts, immutable pins, and delivery environments
    #[command(visible_alias = "deploy")]
    Cd {
        #[command(subcommand)]
        command: Option<CdCommands>,
    },

    /// Experiments, benchmarks, research artifacts, evals, and reproducibility
    Science(commands::science::ScienceArgs),

    /// Global AI Zoo Open Intelligence surface — models, families, generations, lineage, gates, receipts, research, fleet, network, commons, chain, SSE watch, and ZAP v2 streaming (`/v1/zoo/*`)
    Zoo(Box<commands::zoo_types::ZooArgs>),

    /// Models, weights, training, distillation, editing, continual learning, and inference
    Model {
        #[command(subcommand)]
        command: ModelCommands,
    },

    /// Datasets, corpus provenance, licensing, and decontamination
    Data {
        #[command(subcommand)]
        command: commands::data::DataCommands,
    },

    /// HMEM memory bank compilation, verification, mounting, and marketplace
    Memory {
        #[command(subcommand)]
        command: MemoryCommands,
    },

    /// Agent lifecycle, MCP server, autopilot, orchestration, and inbox
    Agent {
        #[command(subcommand)]
        command: AgentCommands,
    },

    /// Devices, GPUs, fleet workers, microVMs, linking, and execution environments
    Compute {
        #[command(subcommand)]
        command: ComputeCommands,
    },

    /// Manage org GPUs, inspect availability, view the GPU queue, and run GPU workloads (`/v1/gpus`)
    #[command(visible_alias = "gpus")]
    Gpu(commands::gpu::GpuArgs),

    /// Cloud infrastructure, local runtime, deployments, services, and generated cloud products
    Cloud {
        #[command(subcommand)]
        command: Option<CloudCommands>,
    },

    /// Sovereign Hanzo Universe operations: guards, health, models, lifecycle, pins, hooks, review & CD
    Universe(Box<commands::universe::UniverseArgs>),

    /// Hanzo IAM identities, org context, SSH keys, and credentials
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },

    /// Local CLI configuration and defaults
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },

    // ── 13 Universal Lifecycle Verbs ─────────────────────────────────────────
    /// Bring up the local Hanzo Cloud environment (microVM + k3s + Cloud)
    Up(Box<TopUpArgs>),

    /// Stop workloads in the local Hanzo environment while keeping the runtime warm (symmetric with `hanzo up`)
    Down(DownArgs),

    /// Native polyglot build (Bun, Rust, Go, C++, Python, BuildKit container, or `--cloud`)
    Build(commands::native_build_test::BuildArgs),

    /// Native polyglot test & spec corpus validator (`bun test`, `cargo-nextest`, `go1.27.1 -race`, `ctest`, `uv run pytest`, HIPs/ZIPs, or `--cloud`)
    Test(commands::native_build_test::TestArgs),

    /// Serve a project locally (Bun-native dev/preview server, Go, Rust, Python) or in Hanzo Cloud (`--cloud`)
    Serve(commands::serve::Args),

    /// Execute an application, model, agent, or workload
    Run {
        /// Model ID/alias, project directory, registered app name, script, or image
        target: String,
        /// Unified execution, resource, and placement flags
        #[command(flatten)]
        exec: runtime::ExecFlags,
        /// Arguments or prompt passed to the target
        args: Vec<String>,
    },

    /// Show status of local runtime, services, applications, and active runs
    Ps {
        /// Include completed/failed runs from `/v1/flow`
        #[arg(short = 'a', long)]
        all: bool,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    /// View or follow logs for a local application or run (`--follow` streams native binary ZAP v2)
    Logs {
        /// Application name or run ID
        target: Option<String>,
        /// Target the most recent run recorded in `~/.hanzo/state/last-run.json`
        #[arg(long)]
        last: bool,
        /// Follow live log output over binary ZAP v2 (`/v1/ws`, zero polling)
        #[arg(short = 'f', long = "follow")]
        follow: bool,
        /// Durable ZAP v2 bus sequence cursor to resume/replay from (`0` = live tail)
        #[arg(long, value_name = "SEQ")]
        cursor: Option<u64>,
        /// Perform one-shot binary `POST /v1/zap` cursor replay catch-up and exit
        #[arg(long = "replay-once")]
        replay_once: bool,
        /// Flow namespace when inspecting a remote run (defaults to `runs`)
        #[arg(long)]
        namespace: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Stream live binary ZAP v2 event notifications over `/v1/ws` or replay via `POST /v1/zap` (zero polling)
    Watch(commands::watch::WatchArgs),

    /// Stop a running flow run or gracefully drain and stop the local runtime
    Stop {
        /// Optional run / dispatch ID (omitted without `--last` stops local runtime)
        target: Option<String>,
        /// Target the most recent run recorded in `~/.hanzo/state/last-run.json`
        #[arg(long)]
        last: bool,
        /// Flow namespace when stopping a remote run (defaults to `runs`)
        #[arg(long)]
        namespace: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Resume a paused flow run or workload
    Resume {
        /// Run or session ID to resume (omit when passing `--last`)
        id: Option<String>,
        /// Target the most recent run recorded in `~/.hanzo/state/last-run.json`
        #[arg(long)]
        last: bool,
        /// Flow namespace (defaults to `runs`)
        #[arg(long)]
        namespace: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Retry a failed flow run with a fresh idempotency key
    Retry {
        /// Run ID to retry (omit when passing `--last`)
        id: Option<String>,
        /// Target the most recent run recorded in `~/.hanzo/state/last-run.json`
        #[arg(long)]
        last: bool,
        /// Flow namespace (defaults to `runs`)
        #[arg(long)]
        namespace: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Inspect a science run, study, flow run, or local `.hmem` artifact
    Inspect {
        /// Run ID, study ID, or `.hmem` file path (omit when passing `--last`)
        id: Option<String>,
        /// Target the most recent run recorded in `~/.hanzo/state/last-run.json`
        #[arg(long)]
        last: bool,
        /// Flow namespace (defaults to `runs`)
        #[arg(long)]
        namespace: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },

    // ── 4 Onboarding & Connection Verbs ──────────────────────────────────────
    /// Sign in with Hanzo IAM (or another provider via `--provider`)
    Login {
        #[arg(long, default_value_t = iam::paths::DEFAULT_BRAND.to_string())]
        brand: String,
        /// Provider to sign in with (defaults to `hanzo`)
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

    /// Scaffold `hanzo.toml` (or a new project), or index an existing folder with `--learn`
    Init {
        #[arg(short, long, default_value = "default", conflicts_with = "learn")]
        template: String,
        name: Option<String>,
        /// Overwrite an existing `hanzo.toml` or project directory
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        memory: commands::init::MemoryArgs,
    },

    /// Link this machine, SSH, Git, or a local port onto Hanzo ZT & Fleet
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Link {
        /// Optional local port or URL to publish over Hanzo ZT (e.g. `3000`, `127.0.0.1:8080`)
        #[arg(value_parser = parse_link_target)]
        target: Option<String>,
        #[command(subcommand)]
        command: Option<LinkCommands>,
        #[command(flatten)]
        opts: commands::link::LinkOpts,
    },

    /// Share idle compute on the Zen 8 Open Network (`status`, `enable`, `disable`, `credits`, `mine`)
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

    /// Upgrade every Hanzo tool (`hanzo`, `mcp`, `zt`, `node`, `cloud`) to its current release, or audit versions with `--check`
    Upgrade {
        tools: Vec<String>,
        /// Read-only audit: compare installed Hanzo binaries against latest published versions with zero mutations
        #[arg(long)]
        check: bool,
        /// Override the Factory-native release base URL (`https://...`, defaults to `https://hanzo.sh/releases`)
        #[arg(long, env = "HANZO_RELEASE_BASE_URL", value_name = "URL")]
        release_url: Option<String>,
        /// Re-download and reinstall even when already at the latest version
        #[arg(long)]
        force: bool,
        /// Allow downgrading an installed binary that is newer than the published release
        #[arg(long)]
        allow_downgrade: bool,
    },

    /// Check auth, devices, GPU, models, runtimes, endpoints, project, and permissions (`--fix`, `--json`)
    Doctor {
        /// Download current releases and verify provenance and installed bytes
        #[arg(long, conflicts_with = "offline")]
        verify: bool,
        /// Skip network and authentication checks
        #[arg(long)]
        offline: bool,
        /// Share diagnostics, Kai decision trace, and recent coding session report with Hanzo
        #[arg(long)]
        share: bool,
        /// Automatically repair safe local issues (permissions, state dirs, corrupt cursors)
        #[arg(long)]
        fix: bool,
        /// Emit structured JSON diagnostics report
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn is_broken_pipe(payload: &(dyn std::any::Any + Send)) -> bool {
    let text = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("");
    text.contains("Broken pipe") || text.contains("failed printing to")
}

fn install_broken_pipe_quiet() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if is_broken_pipe(info.payload()) {
            std::process::exit(0);
        }
        default(info);
    }));
}

fn run_async<F, Fut, T>(make_fut: F) -> T
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T>,
    T: Send + 'static,
{
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("hanzo-main".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_stack_size(8 * 1024 * 1024)
                    .build()
                    .expect("Failed building the Runtime")
                    .block_on(make_fut())
            })
            .expect("Failed spawning main thread")
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
    }
    #[cfg(not(windows))]
    {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed building the Runtime")
            .block_on(make_fut())
    }
}

fn report_outcome(res: Result<()>) -> std::process::ExitCode {
    match res {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            if let Some(child) = err.downcast_ref::<commands::launch::ChildExited>() {
                let code = child.status.code().unwrap_or(1);
                let byte = if code == 0 {
                    1
                } else {
                    (code & 0xff).max(1) as u8
                };
                return std::process::ExitCode::from(byte);
            }
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "Error: {err:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn main() -> std::process::ExitCode {
    install_broken_pipe_quiet();
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let raw_args: Vec<String> = std::env::args().collect();

    // Early busybox / subcommand intercept for embedded pure-Rust `hanzo git-ssh`
    // (and `hanzo-git-ssh -> hanzo` symlink) so SSH flags (`-o`, `-p`, `-i`, `-G`,
    // `-v`, `-4`, `-6`, `--`) never collide with clap global flags and remote
    // exit codes propagate byte-for-byte.
    let argv0_name = raw_args
        .first()
        .and_then(|s| std::path::Path::new(s).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if matches!(argv0_name, "hanzo-git-ssh" | "hanzo-git-ssh.exe") {
        let args = raw_args[1..].to_vec();
        let code = run_async(move || async move { commands::git_ssh::run_cli(&args).await });
        return std::process::ExitCode::from((code & 0xff) as u8);
    }
    if raw_args.get(1).map(String::as_str) == Some("git-ssh") {
        let args = raw_args[2..].to_vec();
        let code = run_async(move || async move { commands::git_ssh::run_cli(&args).await });
        return std::process::ExitCode::from((code & 0xff) as u8);
    }

    let tail = &raw_args[1..];
    if tail.len() == 1 && matches!(tail[0].as_str(), "--version" | "-V") {
        commands::version::run();
        return std::process::ExitCode::SUCCESS;
    }
    if tail.len() == 1 && matches!(tail[0].as_str(), "--help" | "-h") {
        print!("{}", commands::man::page(&Cli::command()));
        return std::process::ExitCode::SUCCESS;
    }
    if matches!(tail, [dev, exec, ..] if dev == "dev" && exec == "exec") {
        let args = tail[2..].to_vec();
        return report_outcome(run_async(move || async move {
            let host = commands::dev::Store::host(config::Config::load(None)?);
            hanzo_gen::exec::run_argv(&args, hanzo_gen::Root::need()?, host).await
        }));
    }
    if matches!(tail, [dev, server, ..] if dev == "dev" && server == "app-server") {
        let args = tail[2..].to_vec();
        return report_outcome(run_async(move || async move {
            let root = hanzo_gen::Root::need()?;
            let host = commands::dev::Store::host(config::Config::load(None)?);
            hanzo_gen::app_server::run_argv(&args, root, host).await
        }));
    }
    if tail.first().map(String::as_str) == Some("__mcp") {
        let args = tail[1..].to_vec();
        return report_outcome(run_async(move || async move {
            hanzo_gen::mcp::main(hanzo_gen::Root::user(), &args).await
        }));
    }

    report_outcome(run_parsed(raw_args))
}

fn run_parsed(raw_args: Vec<String>) -> Result<()> {
    let hand = Cli::command();
    let first_non_global = leading_globals(&raw_args);
    let merged = commands::product::augment_for_argv(hand.clone(), &raw_args, first_non_global);
    let argv = backend_flags(&merged, hoist(&merged, raw_args));
    if let Some(message) = misspelled(&merged, &argv) {
        clap::Error::raw(clap::error::ErrorKind::InvalidSubcommand, message).exit();
    }
    let matches = merged.get_matches_from(argv);

    if matches.get_flag("version") {
        commands::version::run();
        return Ok(());
    }

    let log_level = match matches.get_count("verbose") {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt().with_env_filter(log_level).init();
    if matches.subcommand_name() != Some("doctor") {
        commands::host::retire_shared();
    }

    let mut config = config::Config::load(matches.get_one::<PathBuf>("config").cloned())?;
    (config.org, config.org_from) = match (
        matches.get_one::<String>("org").cloned(),
        config.default_org.clone(),
        std::env::var("HANZO_ORG").ok(),
    ) {
        (Some(org), _, _) => (Some(org), Some("--as")),
        (None, Some(org), _) => (Some(org), Some("default_org in the config file")),
        (None, None, Some(org)) => (Some(org), Some("HANZO_ORG")),
        (None, None, None) => (None, None),
    };
    config.network.bound = Some(commands::network::active(&config).name);
    let telemetry_disabled = hanzo_event::opted_out()
        || matches
            .subcommand_matches("doctor")
            .is_some_and(|args| args.get_flag("offline"));

    if let Some(resolved) = commands::product::resolve(&hand, &matches) {
        return run_async(move || async move {
            let telemetry = if telemetry_disabled {
                hanzo_event::Telemetry::disabled()
            } else {
                let t = telemetry::build(&config);
                telemetry::install_panic_hook(&t);
                t
            };
            let started = std::time::Instant::now();
            let outcome = commands::product::dispatch(&mut config, resolved).await;
            if let Err(ref err) = outcome {
                if telemetry::should_capture_error(err) {
                    telemetry.capture_error(
                        "CommandError",
                        &err.to_string(),
                        None,
                        true,
                        Some("product"),
                    );
                }
            }
            telemetry.command("product", started.elapsed(), outcome.is_ok());
            telemetry.flush().await;
            outcome
        });
    }

    let cli = Cli::from_arg_matches(&matches)?;
    // Purely synchronous config subcommands with telemetry disabled skip Tokio startup entirely.
    if telemetry_disabled {
        if let Some(Commands::Config { command }) = cli.command {
            return match command {
                ConfigCommands::List => commands::config::list(&config),
                ConfigCommands::Get { key } => commands::config::get(&config, &key),
                ConfigCommands::Set { key, value } => commands::config::set(&mut config, &key, &value),
                ConfigCommands::Schema {
                    format,
                    capabilities,
                } => commands::config::schema(format, &capabilities),
                ConfigCommands::Profile => commands::dev::profile(&config),
            };
        }
    }

    run_async(move || async move {
        let telemetry = if telemetry_disabled {
            hanzo_event::Telemetry::disabled()
        } else {
            let t = telemetry::build(&config);
            telemetry::install_panic_hook(&t);
            t
        };
        match cli.command {
            Some(command) => {
                let command_label = telemetry::label(&command);
                let started = std::time::Instant::now();
                let outcome = cli_dispatch::dispatch(command, config).await;
                if let Err(ref err) = outcome {
                    if telemetry::should_capture_error(err) {
                        telemetry.capture_error(
                            "CommandError",
                            &err.to_string(),
                            None,
                            true,
                            Some(command_label),
                        );
                    }
                }
                telemetry.command(command_label, started.elapsed(), outcome.is_ok());
                telemetry.flush().await;
                outcome
            }
            None => {
                let mut code = cli.code;
                code.link = true;
                let started = std::time::Instant::now();
                let outcome = commands::dev::session(&mut config, code, Target::Repo).await;
                if let Err(ref err) = outcome {
                    if telemetry::should_capture_error(err) {
                        telemetry.capture_error(
                            "CommandError",
                            &err.to_string(),
                            None,
                            true,
                            Some("dev"),
                        );
                    }
                }
                telemetry.command("dev", started.elapsed(), outcome.is_ok());
                telemetry.flush().await;
                outcome
            }
        }
    })
}

const VALUED: [&str; 3] = ["--config", "-c", "--as"];

fn leading_globals(argv: &[String]) -> usize {
    let mut i = 1;
    while let Some(a) = argv.get(i).map(String::as_str) {
        if VALUED.contains(&a) {
            i += 2;
        } else if a == "--verbose"
            || a.starts_with("--config=")
            || a.starts_with("--as=")
            || (a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|b| b == b'v'))
        {
            i += 1;
        } else {
            break;
        }
    }
    i
}

pub(crate) fn backend_flags(cmd: &clap::Command, argv: Vec<String>) -> Vec<String> {
    let at = leading_globals(&argv);
    let session = match argv.get(at).map(String::as_str) {
        None => true,
        Some(w) if !w.starts_with('-') => w == "dev" || cmd.find_subcommand(w).is_none(),
        Some(_) => true,
    };
    if !session {
        return argv;
    }
    hanzo_gen::args::expand(cmd, argv)
}

const MAX_MISSPELLED_SUGGESTIONS: usize = 5;

fn format_suggestions(paths: &[String], extra: usize) -> String {
    let quoted: Vec<String> = paths.iter().map(|p| format!("`hanzo {p}`")).collect();
    if extra > 0 {
        return format!("{} (+{extra} more)", quoted.join(", "));
    }
    match quoted.as_slice() {
        [a] => a.clone(),
        [a, b] => format!("{a} or {b}"),
        [head @ .., last] => format!("{}, or {last}", head.join(", ")),
        [] => String::new(),
    }
}

/// A lone unquoted word that is no top-level command but nearly one (`hanzo stauts`),
/// or matches one or more commands deeper in the tree (`hanzo balance` for `hanzo cloud
/// billing balance`, or ambiguous nested verbs), is a command mistake, not a coding
/// task: the flattened session positional would otherwise start an agent on it. A
/// one-word task meant as one runs explicitly as `hanzo dev "<task>"`. When both
/// fit, exact nested paths are named first and the near top-level command second.
pub(crate) fn misspelled(cmd: &clap::Command, argv: &[String]) -> Option<String> {
    let at = leading_globals(argv);
    let word = argv.get(at)?;
    if word == "cloud" && argv.get(at + 1).is_some_and(|w| w == "upgrade") {
        return Some("no command `cloud upgrade`: did you mean `hanzo upgrade`?".into());
    }
    let lone =
        argv.len() == at + 1 && !word.starts_with('-') && !word.contains(char::is_whitespace);
    if !lone || cmd.find_subcommand(word).is_some() || hanzo_gen::backend::BackendKind::names(word)
    {
        return None;
    }
    let near = cmd
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .flat_map(|c| std::iter::once(c.get_name()).chain(c.get_all_aliases()))
        .map(|name| (strsim::jaro_winkler(word, name), name))
        .filter(|(score, _)| *score >= 0.85)
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, name)| name.to_string());
    let mut found = Vec::new();
    nested(cmd, word, &mut Vec::new(), &mut found);
    let mut suggestions: Vec<String> = Vec::new();
    let mut extra = 0usize;
    if let Some(moved) = commands::verb::moved(word) {
        suggestions.push(moved.to_string());
    } else if !found.is_empty() {
        for path in found {
            if !suggestions.contains(&path) {
                if suggestions.len() < MAX_MISSPELLED_SUGGESTIONS {
                    suggestions.push(path);
                } else {
                    extra += 1;
                }
            }
        }
    }
    if let Some(name) = near {
        if !suggestions.contains(&name) {
            if extra == 0 && suggestions.len() < MAX_MISSPELLED_SUGGESTIONS {
                suggestions.push(name);
            } else {
                extra += 1;
            }
        }
    }
    if suggestions.is_empty() {
        return None;
    }
    let mean = format_suggestions(&suggestions, extra);
    Some(format!(
        "no command `{word}`: did you mean {mean}? As a coding task: `hanzo dev \"{word}\"`"
    ))
}

fn nested<'a>(
    cmd: &'a clap::Command,
    word: &str,
    path: &mut Vec<&'a str>,
    found: &mut Vec<String>,
) {
    for sub in cmd.get_subcommands().filter(|c| !c.is_hide_set()) {
        path.push(sub.get_name());
        if sub.get_name() == word || sub.get_all_aliases().any(|a| a == word) {
            found.push(path.join(" "));
        }
        nested(sub, word, path, found);
        path.pop();
    }
}

pub(crate) fn hoist(cmd: &clap::Command, mut argv: Vec<String>) -> Vec<String> {
    let i = leading_globals(&argv);
    let (mut at, mut end) = (cmd, i);
    while let Some(sub) = argv.get(end).and_then(|w| at.find_subcommand(w)) {
        (at, end) = (sub, end + 1);
    }
    if i > 1 && end > i {
        argv[1..end].rotate_left(i - 1);
    }
    argv
}
