//! Top-level `Commands` dispatcher for the consolidated 25-command Hanzo CLI.

use crate::commands::dev::Target;
use crate::commands::lifecycle::{self, resources, RuntimeChoice};
use crate::commands::science::{dispatch_gpu_queue, GpuQueueDispatchOptions};
use crate::{commands, config, iam, runtime};
use crate::{
    AgentCommands, AppCommands, BotCommands, CdCommands, ChainCommands, CiCommands, Cli,
    CloudCommands, Commands, ComputeCommands, ConfigCommands, HostCommands, LinkCommands,
    MineCommands, NetworkCommands, ProofCommands, RunnerCommands, SandboxCommands, ServiceCommands,
    UpCommands, ValidateCommands, WalletCommands,
};
use anyhow::Result;
use clap::CommandFactory;

fn print_subcommand_help(name: &str) -> Result<()> {
    let merged = if name == "cloud" {
        commands::product::augment(Cli::command())
    } else {
        commands::product::augment_for_product(Cli::command(), name)
    };
    if let Some(mut sub) = merged.find_subcommand(name).cloned() {
        sub.print_help()?;
        println!();
    }
    Ok(())
}

pub(crate) async fn dispatch(command: Commands, mut config: config::Config) -> Result<()> {
    match command {
        // ── 15 Canonical Nouns ───────────────────────────────────────────────
        Commands::Dev(args) => {
            commands::dev::session(&mut config, (*args).dev("hanzo dev")?, Target::Repo).await?
        }
        Commands::Console(args) => commands::console::run(args).await?,
        Commands::Factory { command } => commands::factory::run(command, &mut config).await?,
        Commands::Git => print_subcommand_help("git")?,
        Commands::Pr(args) => commands::git::run_pr(args.command, &mut config).await?,
        Commands::Issue(args) => commands::git::run_issue(args.command, &mut config).await?,
        Commands::Ci { command } => dispatch_ci(command, &mut config).await?,
        Commands::Cd { command } => dispatch_cd(command, &mut config).await?,
        Commands::Science(args) => commands::science::run(&mut config, args).await?,
        Commands::Zoo(args) => commands::zoo::run(&mut config, *args).await?,
        Commands::Model { command } => commands::model::dispatch(command, &mut config).await?,
        Commands::Data { command } => commands::data::run(&mut config, command).await?,
        Commands::Memory { command } => commands::memory::run(&mut config, command).await?,
        Commands::Agent { command } => dispatch_agent(command, &mut config).await?,
        Commands::Compute { command } => dispatch_compute(command, &mut config).await?,
        Commands::Gpu(args) => commands::gpu::run(&mut config, args).await?,
        Commands::Cloud { command } => dispatch_cloud(command, &mut config).await?,
        Commands::Universe(args) => commands::universe::run(&mut config, *args).await?,
        Commands::Auth { command } => {
            crate::cli_dispatch_extra::dispatch_auth(command, &mut config).await?
        }
        Commands::Config { command } => match command {
            ConfigCommands::List => commands::config::list(&config)?,
            ConfigCommands::Get { key } => commands::config::get(&config, &key)?,
            ConfigCommands::Set { key, value } => commands::config::set(&mut config, &key, &value)?,
            ConfigCommands::Schema {
                format,
                capabilities,
            } => commands::config::schema(format, &capabilities)?,
            ConfigCommands::Profile => commands::dev::profile(&config)?,
        },

        // ── 13 Universal Lifecycle Verbs ─────────────────────────────────────
        Commands::Up(args) => {
            let a = *args;
            dispatch_up(
                &mut config,
                a.command,
                a.cpus,
                a.memory,
                a.disk_size,
                a.cloud,
                a.local,
                a.staged,
                a.iam_issuer,
                a.ai_base_url,
                a.strict_registry,
                a.attest,
                a.link,
                a.ui,
                a.no_ui,
                a.full,
                a.ai_only,
                a.cloud_only,
                a.mainnet,
                a.native,
                a.allow_runc,
            )
            .await?
        }
        Commands::Down(d) => lifecycle::env_down(&mut config, d.vm, d.cloud, d.all_workloads).await?,
        Commands::Build(args) => commands::native_build_test::run_build(&mut config, args).await?,
        Commands::Test(args) => commands::native_build_test::run_test(&mut config, args).await?,
        Commands::Serve(args) => commands::project::run_serve(args, &mut config).await?,
        Commands::Run { target, exec, args } => {
            if exec.has_placement_override() {
                let req = exec.to_request("run", Some(target.clone()), true)?;
                let (plan, seam) = runtime::resolve_placement_live(&mut config, &req).await?;
                if exec.dry_run {
                    runtime::emit_plan(&plan, exec.json)?;
                    return Ok(());
                }
                if !matches!(plan.mode, runtime::PlacementMode::Local) {
                    let seam = seam.ok_or_else(|| {
                        anyhow::anyhow!(
                            "remote execution requires authentication — run `hanzo login`"
                        )
                    })?;
                    let mut cmd = format!("hanzo run {}", target.trim());
                    if !args.is_empty() {
                        cmd.push(' ');
                        cmd.push_str(&args.join(" "));
                    }
                    let out = dispatch_gpu_queue(
                        &seam,
                        &GpuQueueDispatchOptions {
                            command: cmd,
                            target: plan.dispatch_target(),
                            min_memory_gb: plan.vram_gib.map(|v| v as f64),
                            max_compute_seconds: plan.timeout_secs,
                            activity_type: Some("research.bench".to_string()),
                            namespace: Some(commands::watch::DEFAULT_FLOW_NAMESPACE.to_string()),
                            wait: plan.watch && !plan.detach,
                            wait_timeout_seconds: plan.timeout_secs,
                            reproducibility: plan.reproducibility.clone(),
                            ..Default::default()
                        },
                    )
                    .await?;
                    let receipt = runtime::receipt_from_dispatch(&plan, &out);
                    let _ = runtime::jobs::record_last_run(
                        &receipt.run_id,
                        commands::watch::DEFAULT_FLOW_NAMESPACE,
                        Some(&plan.display_target),
                        "run",
                    );
                    runtime::emit_receipt(&receipt, exec.json)?;
                    return Ok(());
                }
            }
            let slug: String = target
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            let local_run_id = format!(
                "run-{}-{}",
                slug.trim_matches('-'),
                chrono::Utc::now().timestamp_millis()
            );
            let _ = runtime::jobs::record_last_run(
                &local_run_id,
                commands::watch::DEFAULT_FLOW_NAMESPACE,
                Some("local"),
                "run",
            );
            resources::run_target(&mut config, target, args).await?
        }
        Commands::Ps { all, json } => commands::lifecycle_verbs::ps(&mut config, all, json).await?,
        Commands::Logs {
            target,
            last,
            follow,
            cursor,
            replay_once,
            namespace,
            json,
        } => {
            commands::lifecycle_verbs::logs(
                &mut config,
                target,
                last,
                follow,
                cursor,
                replay_once,
                namespace,
                json,
            )
            .await?
        }
        Commands::Watch(args) => commands::watch::run(&mut config, args).await?,
        Commands::Stop {
            target,
            last,
            namespace,
            json,
        } => commands::lifecycle_verbs::stop(&mut config, target, last, namespace, json).await?,
        Commands::Resume {
            id,
            last,
            namespace,
            json,
        } => commands::lifecycle_verbs::resume(&mut config, id, last, namespace, json).await?,
        Commands::Retry {
            id,
            last,
            namespace,
            json,
        } => commands::lifecycle_verbs::retry(&mut config, id, last, namespace, json).await?,
        Commands::Inspect {
            id,
            last,
            namespace,
            json,
        } => commands::lifecycle_verbs::inspect(&mut config, id, last, namespace, json).await?,

        // ── 3 Onboarding Verbs ───────────────────────────────────────────────
        Commands::Login {
            brand,
            provider,
            token,
            account,
            ttl,
        } => commands::auth::login(&mut config, &brand, provider, token, account, ttl).await?,
        Commands::Init {
            template,
            name,
            force,
            memory,
        } => {
            if memory.learn {
                commands::init::index(name.as_deref().unwrap_or("."), memory).await?;
            } else {
                commands::init::run(template, name, force).await?;
            }
        }
        Commands::Link {
            target,
            command,
            opts,
        } => match command {
            None => {
                if let Some(port_or_url) = target {
                    let backend_mode = if std::path::Path::new(&port_or_url).is_dir() {
                        "static".to_string()
                    } else {
                        "proxy".to_string()
                    };
                    commands::share::run(&mut config, port_or_url, backend_mode, opts.name).await?;
                } else {
                    commands::link::run(&mut config, opts).await?;
                }
            }
            Some(LinkCommands::Ssh {
                machine,
                port,
                user,
                signer,
                args,
            }) => {
                commands::link::connect_ssh(&mut config, machine, port, user, signer, args).await?;
            }
            Some(LinkCommands::Git { port, host, signer }) => {
                commands::link::connect_git(&mut config, port, host, signer).await?;
            }
            Some(LinkCommands::Browser { port, bind, signer }) => {
                commands::link::browser::run(&mut config, port, bind, signer).await?;
            }
            Some(LinkCommands::Status { json, signer })
            | Some(LinkCommands::Ls { json, signer }) => {
                commands::link::status(&mut config, signer, json).await?
            }
            Some(LinkCommands::Rm { name, signer }) => {
                commands::link::rm(&mut config, name, signer).await?;
            }
            Some(LinkCommands::Grant { folder }) => {
                commands::link::folders::grant(&mut config, folder).await?;
            }
            Some(LinkCommands::Revoke { folder }) => {
                commands::link::folders::revoke(&mut config, folder).await?;
            }
            Some(LinkCommands::Folders) => commands::link::folders::list(&mut config).await?,
            Some(LinkCommands::Instructions { command }) => {
                commands::link::instructions::run(&mut config, command).await?;
            }
            Some(LinkCommands::DialStdio { host, port }) => {
                commands::link::dial_stdio(&host, port).await?;
            }
        },
        Commands::Contribute {
            zen8_beta,
            stake,
            status,
            consent,
            sync,
            json,
            command,
        } => {
            crate::cli_dispatch_extra::dispatch_contribute(
                &mut config,
                zen8_beta,
                stake,
                status,
                consent,
                sync,
                json,
                command,
            )
            .await?;
        }
        Commands::Upgrade {
            tools,
            check,
            release_url,
            force,
            allow_downgrade,
        } => {
            commands::upgrade::run(
                tools,
                commands::upgrade::Options {
                    check,
                    release_url,
                    force,
                    allow_downgrade,
                },
            )
            .await?
        }
        Commands::Doctor {
            verify,
            offline,
            share,
            fix,
            json,
        } => commands::doctor::run(&mut config, verify, offline, share, fix, json).await?,
    }
    Ok(())
}

async fn dispatch_ci(command: Option<CiCommands>, config: &mut config::Config) -> Result<()> {
    let Some(command) = command else {
        return print_subcommand_help("ci");
    };
    match command {
        CiCommands::Status { json } => commands::factory::status(config, json).await,
        CiCommands::Build {
            context,
            file,
            tag,
            platform,
            json,
        } => {
            commands::factory::build(config, &context, file.as_deref(), &tag, &platform, json).await
        }
        CiCommands::Cancel { repo, run, json } => {
            commands::factory::act(config, "cancel", &repo, run, json).await
        }
        CiCommands::Rerun { repo, run, json } => {
            commands::factory::act(config, "rerun", &repo, run, json).await
        }
        CiCommands::Runners { json } => {
            commands::factory::fetch_surface(config, "/v1/git/runners", json).await
        }
        CiCommands::Pools { json } => {
            commands::factory::fetch_surface(config, "/v1/git/pools", json).await
        }
        CiCommands::Workflows { json } => {
            commands::factory::fetch_surface(config, "/v1/git/workflows", json).await
        }
    }
}

async fn dispatch_cd(command: Option<CdCommands>, config: &mut config::Config) -> Result<()> {
    let Some(command) = command else {
        return print_subcommand_help("cd");
    };
    match command {
        CdCommands::Status { json } => commands::cd::status(config, json).await,
        CdCommands::Gitops { json } => commands::cd::gitops(config, json).await,
        CdCommands::Deploy(args) => commands::cd::deploy(config, *args).await,
        CdCommands::Releases { name, json } => commands::cd::releases(config, &name, json).await,
        CdCommands::Adopt(args) => commands::cd::adopt(config, args).await,
        CdCommands::Sync {
            name,
            revision,
            json,
        } => commands::cd::sync(config, &name, revision.as_deref(), json).await,
        CdCommands::Upgrade(args) => commands::cd::upgrade(config, *args).await,
        CdCommands::Rollback {
            name,
            revision,
            json,
        } => commands::cd::rollback(config, &name, revision.as_deref(), json).await,
        CdCommands::Canary(args) => commands::cd::canary(config, *args).await,
        CdCommands::Gate(args) => commands::cd::gate(*args).await,
        CdCommands::Reconcile { source, json } => {
            commands::cd::reconcile(config, source.as_deref(), json).await
        }
        CdCommands::Diff { app, json } => commands::cd::diff(config, &app, json).await,
        CdCommands::Pin(args) => {
            commands::release::run(config, commands::release::ReleaseCommands::PinCheck(args)).await
        }
        CdCommands::Checksums(args) => {
            commands::release::run(config, commands::release::ReleaseCommands::Checksums(args))
                .await
        }
    }
}

async fn dispatch_agent(command: AgentCommands, config: &mut config::Config) -> Result<()> {
    match command {
        AgentCommands::Mcp { command, args } => commands::mcp::run(command, args),
        AgentCommands::Autopilot(args) => commands::forward::autopilot(args).await,
        AgentCommands::Rsi(args) => commands::forward::rsi(args).await,
        AgentCommands::Bot { command } => match command {
            BotCommands::Gateway {
                port,
                model,
                engine_url,
                force,
            } => commands::bot::gateway(config, port, model, engine_url, force).await,
            BotCommands::Ask {
                message,
                model,
                engine_url,
                json,
            } => commands::bot::ask(message, model, engine_url, json).await,
            BotCommands::Browser { args } => commands::bot::browser(args),
            BotCommands::Status { engine_url, port } => {
                commands::bot::status(engine_url, port).await
            }
        },
        AgentCommands::Inbox(args) => commands::inbox::run(config, args).await,
        AgentCommands::Prompt(args) => commands::prompt::run(args).await,
        AgentCommands::Desktop(args) => {
            commands::dev::session(config, *args, Target::Desktop).await
        }
    }
}

async fn dispatch_compute(command: ComputeCommands, config: &mut config::Config) -> Result<()> {
    match command {
        ComputeCommands::Machines(args) => commands::machines::run(config, args).await,
        ComputeCommands::Gpus(args) => commands::machines::run_gpus(config, args).await,
        ComputeCommands::Fleet(args) => {
            commands::science::run(
                config,
                commands::science::ScienceArgs {
                    command: Some(commands::science::ScienceCommand::Machines(args.clone())),
                    json: args.json,
                },
            )
            .await
        }
        ComputeCommands::Vm { args } => resources::dispatch_vm(config, args).await,
        ComputeCommands::Runner { command } => match command {
            RunnerCommands::Start => commands::runner::start(config).await,
        },
        ComputeCommands::Status { infer, local } => {
            commands::status::run(config, infer, local).await
        }
        ComputeCommands::K8s { args } => commands::k8s::run(args).await,
        ComputeCommands::Sandbox { command } => match command {
            Some(SandboxCommands::Run(args)) => {
                commands::dev::session(config, *args, Target::Repo).await
            }
            Some(SandboxCommands::Exec {
                vm,
                allow_net,
                cd,
                command,
            }) => commands::bot::sandbox_exec(config, vm, allow_net, cd, command).await,
            Some(SandboxCommands::Computer {
                url,
                out,
                engine_url,
            }) => commands::bot::sandbox_computer(url, out, engine_url).await,
            Some(SandboxCommands::List) => commands::status::list_sandboxes(config).await,
            Some(SandboxCommands::Explore) => {
                explore_sandboxes();
                Ok(())
            }
            Some(SandboxCommands::Launch { template, node }) => {
                resources::sandbox_start(config, Some(template.clone()), Some(template), node).await
            }
            Some(SandboxCommands::Start { name, image, node }) => {
                resources::sandbox_start(config, name, image, node).await
            }
            Some(SandboxCommands::Stop { name }) => resources::sandbox_stop(config, name).await,
            Some(SandboxCommands::Models) => list_models(config).await,
            Some(SandboxCommands::Pull { model, node }) => {
                commands::engine::pull(&model, &node).await
            }
            Some(SandboxCommands::Load { node, model }) => {
                load_cluster_fleet(&node, model.as_deref()).await
            }
            Some(SandboxCommands::Ui) | None => commands::up::dashboard(),
        },
        ComputeCommands::Monitor(args) => commands::monitor::run(&args).await,
        ComputeCommands::Beat => {
            let host = commands::dev::Store::host(config.clone());
            hanzo_gen::target::present(host, &hanzo_gen::Root::need()?, iam::paths::DEFAULT_BRAND)
                .await
        }
        ComputeCommands::Shell { command } => commands::shell::run(config, command).await,
        ComputeCommands::Load { node, model } => load_cluster_fleet(&node, model.as_deref()).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_up(
    config: &mut config::Config,
    command: Option<UpCommands>,
    cpus: u32,
    memory: u64,
    disk_size: u64,
    cloud: String,
    local: Option<String>,
    staged: Option<String>,
    iam_issuer: Option<String>,
    ai_base_url: Option<String>,
    strict_registry: bool,
    attest: bool,
    link: Option<String>,
    ui: bool,
    no_ui: bool,
    full: bool,
    ai_only: bool,
    cloud_only: bool,
    mainnet: bool,
    native: bool,
    allow_runc: bool,
) -> Result<()> {
    let runtime = RuntimeChoice::from_flags(native, allow_runc);
    if local.is_some() && runtime.native {
        anyhow::bail!("--local requires the managed microVM. Unset HANZO_RUNTIME.");
    }
    if local.is_some() && cloud != commands::up::CLOUD {
        anyhow::bail!(
            "--local runs the image this machine builds and --cloud names a published \
             one: give one of them"
        );
    }
    let boot = commands::up::Boot {
        cpus,
        memory_mb: memory,
        disk_mb: disk_size,
        cloud,
        staged,
        iam_issuer,
        ai_base_url,
        strict_registry,
        local: None,
    };
    let mode = lifecycle::resolve_up_mode(full, ai_only, cloud_only);
    match command {
        None if attest => commands::up::attest(),
        None => {
            lifecycle::resolve_up_network(config, mainnet, link.is_some())?;
            lifecycle::env_up(config, boot, mode, link, ui, no_ui, runtime, local).await
        }
        Some(UpCommands::Console) => commands::up::dashboard(),
        Some(UpCommands::Status) => commands::up::status().await,
        Some(UpCommands::Ca { env, path, json }) => commands::up::ca(env, path, json),
        Some(UpCommands::Plan { json }) => lifecycle::env_plan(boot, mode, runtime, json),
        Some(UpCommands::Rollback) => lifecycle::env_rollback(config, allow_runc).await,
        Some(UpCommands::Down {
            vm,
            cloud,
            all_workloads,
        }) => lifecycle::env_down(config, vm, cloud, all_workloads).await,
        Some(UpCommands::Supervise { runtime_only }) => {
            commands::up::supervise(config, boot, runtime_only).await
        }
        Some(UpCommands::Service(argv)) => commands::up::deprecated_service(argv).await,
    }
}

async fn dispatch_cloud(command: Option<CloudCommands>, config: &mut config::Config) -> Result<()> {
    let Some(command) = command else {
        return commands::status::run(config, false, false).await;
    };
    match command {
        CloudCommands::Up(args) => {
            let a = *args;
            dispatch_up(
                config,
                a.command,
                a.cpus,
                a.memory,
                a.disk_size,
                a.cloud,
                a.local,
                a.staged,
                a.iam_issuer,
                a.ai_base_url,
                a.strict_registry,
                a.attest,
                a.link,
                a.ui,
                a.no_ui,
                a.full,
                a.ai_only,
                a.cloud_only,
                a.mainnet,
                a.native,
                a.allow_runc,
            )
            .await
        }
        CloudCommands::Down(d) => lifecycle::env_down(config, d.vm, d.cloud, d.all_workloads).await,
        CloudCommands::Start {
            cpus,
            memory,
            disk_size,
            native,
            allow_runc,
            strict_registry,
        } => {
            lifecycle::runtime_start(
                config,
                cpus,
                memory,
                disk_size,
                RuntimeChoice::from_flags(native, allow_runc),
                strict_registry,
            )
            .await
        }
        CloudCommands::Restart {
            cpus,
            memory,
            disk_size,
            cloud,
            staged,
            iam_issuer,
            ai_base_url,
            strict_registry,
            native,
            allow_runc,
        } => {
            let runtime = RuntimeChoice::from_flags(native, allow_runc);
            let boot = commands::up::Boot {
                cpus,
                memory_mb: memory,
                disk_mb: disk_size,
                cloud,
                staged,
                iam_issuer,
                ai_base_url,
                strict_registry,
                local: None,
            };
            lifecycle::runtime_restart(config, boot, runtime).await
        }
        CloudCommands::Reset { all } => lifecycle::reset(config, all).await,
        CloudCommands::Service { command } => {
            match command.unwrap_or(ServiceCommands::List { json: false }) {
                ServiceCommands::Start { name } => {
                    resources::service_action(config, "start", Some(&name), false).await
                }
                ServiceCommands::Stop { name } => {
                    resources::service_action(config, "stop", Some(&name), false).await
                }
                ServiceCommands::Restart { name } => {
                    resources::service_action(config, "restart", Some(&name), false).await
                }
                ServiceCommands::List { json } => {
                    resources::service_action(config, "list", None, json).await
                }
            }
        }
        CloudCommands::App { command } => {
            match command.unwrap_or(AppCommands::List { json: false }) {
                AppCommands::Start { name } => resources::app_start(config, name.as_deref()).await,
                AppCommands::Stop { name } => resources::app_stop(config, name.as_deref()).await,
                AppCommands::List { json } => resources::app_list(config, json).await,
                AppCommands::Logs { name, follow } => {
                    resources::app_logs(config, name.as_deref(), follow).await
                }
            }
        }
        CloudCommands::Host { command } => match command {
            HostCommands::Start => commands::host::start(config).await,
            HostCommands::Status => commands::host::status(config).await,
            HostCommands::Stop => commands::host::stop(config).await,
            HostCommands::Serve {
                service,
                passthrough,
            } => commands::host::serve(service, passthrough).await,
        },
        CloudCommands::Network { command } => match command {
            NetworkCommands::List => commands::network::list(config),
            NetworkCommands::Current => commands::network::current(config),
            NetworkCommands::Use { name } => commands::network::use_network(config, name),
            NetworkCommands::Status { json } => {
                commands::daemon::run(
                    config,
                    commands::daemon::DaemonArgs {
                        command: Some(commands::daemon::DaemonCommand::Status { json }),
                    },
                )
                .await
            }
            NetworkCommands::Sessions { command } => {
                commands::daemon::run(
                    config,
                    commands::daemon::DaemonArgs {
                        command: Some(commands::daemon::DaemonCommand::Sessions { command }),
                    },
                )
                .await
            }
            NetworkCommands::Computer {
                action,
                data,
                args,
                approve,
                json,
            } => {
                commands::daemon::run(
                    config,
                    commands::daemon::DaemonArgs {
                        command: Some(commands::daemon::DaemonCommand::Computer {
                            action,
                            data,
                            args,
                            approve,
                            json,
                        }),
                    },
                )
                .await
            }
            NetworkCommands::Add {
                name,
                network_id,
                chain_id,
                rpc,
                api,
                iam,
                explorer,
                label,
                activate,
            } => commands::network::add(
                config, name, network_id, chain_id, rpc, api, iam, explorer, label, activate,
            ),
            NetworkCommands::Discover { json } => commands::participation::discover(json),
            NetworkCommands::Join {
                network,
                classes,
                hours_per_day,
                dry_run,
                json,
            } => {
                commands::participation::join(
                    config,
                    network,
                    classes,
                    hours_per_day,
                    dry_run,
                    json,
                )
                .await
            }
            NetworkCommands::Leave {
                network,
                no_drain,
                revoke_key,
                json,
            } => commands::participation::leave(config, network, !no_drain, revoke_key, json).await,
        },
        CloudCommands::Wallet { command } => match command {
            WalletCommands::Show => commands::wallet::show(config),
            WalletCommands::Address => commands::wallet::address(config),
            WalletCommands::Create {
                name,
                local,
                custody,
            } => commands::wallet::create(config, name, local, custody).await,
            WalletCommands::Import { secret, name } => {
                commands::wallet::import(config, secret, name).await
            }
            WalletCommands::Use { address } => commands::wallet::use_wallet(config, address),
            WalletCommands::List => commands::wallet::list(config),
        },
        CloudCommands::Chain { command } => match command {
            ChainCommands::Up { network } => commands::chain::up(config, network).await,
            ChainCommands::Status => commands::chain::status(config).await,
            ChainCommands::Down => commands::chain::down(config).await,
        },
        CloudCommands::Kms { command } => commands::kms::run(config, command).await,
        CloudCommands::Release { command } => commands::release::run(config, command).await,
        CloudCommands::Console(args) => commands::console::run(args).await,
        CloudCommands::Status { infer, local } => commands::status::run(config, infer, local).await,
        CloudCommands::Rollback {
            dry_run,
            json,
            allow_runc,
        } => commands::genesis::rollback(config, dry_run, json, allow_runc).await,
        CloudCommands::Reconcile {
            dry_run,
            native,
            allow_runc,
            json,
        } => commands::genesis::reconcile(config, dry_run, native, allow_runc, json).await,
        CloudCommands::Verify {
            file,
            releases,
            attest,
            offline,
            max_age_secs,
            no_replay,
            json,
        } => {
            commands::genesis::verify(
                config,
                file,
                releases,
                attest,
                offline,
                max_age_secs,
                !no_replay,
                json,
            )
            .await
        }
        CloudCommands::Ssh {
            machine,
            user,
            via,
            signer,
            args,
        } => commands::ssh::run(config, machine, user, via, signer, args).await,
        CloudCommands::Scan { path } => commands::scan::scan(path).await,
        CloudCommands::Preview { path, tui } => commands::preview::preview(path, tui),
        CloudCommands::Serve(args) => {
            if matches!(
                args.command,
                Some(commands::serve::ServeCommand::Build { .. })
            ) {
                commands::serve::run(args, config).await
            } else {
                let port = match &args.command {
                    Some(commands::serve::ServeCommand::Preview { port, .. }) => *port,
                    _ => args.port,
                };
                let dir = match &args.command {
                    Some(commands::serve::ServeCommand::Preview { dir, .. }) => dir.clone(),
                    _ => args.dir.clone(),
                };
                let title = format!("hanzo cloud serve :{port}");
                commands::launch::with_session_link(
                    config,
                    "serve",
                    &title,
                    dir.as_deref(),
                    commands::serve::run(args, config),
                )
                .await
            }
        }
        CloudCommands::Build(args) => commands::build::run(args).await,
        CloudCommands::Report { args } => commands::doctor::share_report(&args).await,
        CloudCommands::Discover { json } => commands::participation::discover(json),
        CloudCommands::Contribute {
            zen8_beta,
            stake,
            status,
            consent,
            sync,
            json,
            command,
        } => {
            crate::cli_dispatch_extra::dispatch_contribute(
                config, zen8_beta, stake, status, consent, sync, json, command,
            )
            .await
        }
        CloudCommands::Join {
            network,
            classes,
            hours_per_day,
            dry_run,
            json,
        } => {
            commands::participation::join(config, network, classes, hours_per_day, dry_run, json)
                .await
        }
        CloudCommands::Leave {
            network,
            no_drain,
            revoke_key,
            json,
        } => commands::participation::leave(config, network, !no_drain, revoke_key, json).await,
        CloudCommands::Validate { command } => match command {
            ValidateCommands::Start {
                network,
                commission_bps,
                json,
            } => commands::genesis::validate_start(config, network, commission_bps, json).await,
            ValidateCommands::Stop { json } => commands::genesis::validate_stop(json).await,
            ValidateCommands::Status { json } => {
                commands::genesis::validate_status(config, json).await
            }
            ValidateCommands::Stake {
                amount,
                network,
                commission_bps,
                dry_run,
                json,
            } => {
                commands::genesis::validate_stake(
                    config,
                    amount,
                    network,
                    commission_bps,
                    dry_run,
                    json,
                )
                .await
            }
        },
        CloudCommands::Mine { command } => match command {
            MineCommands::Start {
                model,
                network,
                max_concurrency,
                json,
            } => {
                commands::participation::mine_start(config, model, network, max_concurrency, json)
                    .await
            }
            MineCommands::Stop { json } => commands::participation::mine_stop(json).await,
            MineCommands::Status { json } => commands::participation::mine_status(json).await,
        },
        CloudCommands::Prove { command } => match command {
            ProofCommands::Generate {
                workload_id,
                model,
                input_tokens,
                output_tokens,
                compute_ms,
                network,
                out,
                json,
            } => commands::participation::proof_generate(
                config,
                workload_id,
                model,
                input_tokens,
                output_tokens,
                compute_ms,
                network,
                out,
                json,
            ),
            ProofCommands::Verify {
                file,
                max_age_secs,
                check_replay,
                json,
            } => commands::participation::proof_verify(file, max_age_secs, check_replay, json),
            ProofCommands::Status { json } => commands::participation::proof_status(json),
            ProofCommands::Receipts { limit, json } => {
                commands::participation::proof_receipts(limit, json)
            }
        },
        CloudCommands::Earnings {
            network,
            limit,
            local,
            json,
        } => commands::genesis::earnings(config, network, limit, local, json).await,
        CloudCommands::Graph { command } => commands::graph::run(command, config).await,
        CloudCommands::Channels(args) => commands::channels::run_channels(config, args).await,
        CloudCommands::Connect(args) => commands::channels::run_connect(config, args).await,
        CloudCommands::Post(args) => commands::channels::run_post(config, args).await,
        CloudCommands::Plugins(args) => commands::cloud_os::run_plugins(config, args).await,
        CloudCommands::Sync(args) => commands::cloud_os::run_sync(config, args).await,
        CloudCommands::Autopilot(args) => commands::cloud_os::run_autopilot(config, args).await,
        CloudCommands::NetworkReconcile(args) => {
            commands::network_reconcile::run(config, args).await
        }
    }
}

fn explore_sandboxes() {
    println!("Available Hanzo Container & MicroVM Environments:\n");
    println!(
        "  {:<18} {:<18} {:<30} ISOLATION",
        "TEMPLATE", "BASE RUNTIME", "RECOMMENDED AGENT"
    );
    println!(
        "  {:<18} {:<18} {:<30} MicroVM / Workspace",
        "hanzo", "alpine/rust/node", "Hanzo (Autonomous)"
    );
    println!(
        "  {:<18} {:<18} {:<30} MicroVM / VirtioFS",
        "claude-env", "node-lts/git", "Claude Code (Anthropic)"
    );
    println!(
        "  {:<18} {:<18} {:<30} MicroVM / Workspace",
        "codex-runner", "python/uv/bash", "Codex CLI (OpenAI)"
    );
    println!(
        "  {:<18} {:<18} {:<30} Metal GPU MicroVM",
        "zen-coder", "hanzo-engine/metal", "Zen 7 Coder (MoE-35B-A3B)"
    );
    println!(
        "  {:<18} {:<18} {:<30} Bare-Metal / ROCm / CUDA",
        "runc-native", "bare-metal/gpu", "High-Perf Agentic LLMs"
    );
    println!("\nLaunch with: `hanzo compute sandbox launch <TEMPLATE> [--node <NODE>]`");
    println!("Or run agent directly: `hanzo dev --claude` / `hanzo dev`");
    println!("High-perf bare-metal/runc: `hanzo dev --runc` (GPU pass-through)\n");
}

async fn list_models(cfg: &mut crate::config::Config) -> Result<()> {
    let telem = commands::monitor::collect_telemetry(cfg).await?;
    let models = commands::up::tui::App::build_local_models(Some(&telem));
    if models.is_empty() {
        println!("no device record reports a local_ai engine");
        return Ok(());
    }
    println!(
        "{:<36} {:<16} {:<16} {:<28} STATUS",
        "MODEL ID", "ENGINE", "MACHINE", "HARDWARE"
    );
    for m in &models {
        if hanzo_gen::enso::is_hidden_enso_model(&m.id) {
            continue;
        }
        println!(
            "{:<36} {:<16} {:<16} {:<28} {}",
            hanzo_gen::enso::format_model_id(&m.id),
            m.backend,
            m.target_node,
            m.hardware,
            m.status,
        );
    }
    Ok(())
}

async fn load_cluster_fleet(node: &str, model: Option<&str>) -> Result<()> {
    let target = model.unwrap_or("zen7");
    commands::engine::pull(target, node).await
}
