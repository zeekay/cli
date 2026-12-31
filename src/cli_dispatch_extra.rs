//! Auth and Contribute dispatch helpers extracted from `cli_dispatch`.

use anyhow::Result;

use crate::{commands, config};
use crate::{AuthCommands, ContributeCommands, SshKeyCommands};

pub(crate) async fn dispatch_auth(command: AuthCommands, config: &mut config::Config) -> Result<()> {
    match command {
        AuthCommands::Login {
            brand,
            provider,
            token,
            account,
            ttl,
        } => commands::auth::login(config, &brand, provider, token, account, ttl).await,
        AuthCommands::Logout {
            identity,
            brand,
            all,
        } => commands::auth::logout(config, &brand, identity, all).await,
        AuthCommands::Whoami { brand, json } => commands::auth::whoami(config, &brand, json).await,
        AuthCommands::List { brand, json } => commands::auth::list(config, &brand, json).await,
        AuthCommands::Switch {
            identity,
            context_org,
            clear_org,
            brand,
        } => commands::auth::switch_context(config, &brand, identity, context_org, clear_org),
        AuthCommands::Token {
            brand,
            network,
            ttl,
        } => {
            if let Some(network) = network {
                commands::network::bind(config, &network)?;
            }
            commands::auth::token(config, &brand, ttl).await
        }
        AuthCommands::GitCredential { operation, brand } => {
            commands::auth::git_credential(config, &brand, operation).await
        }
        AuthCommands::SshKey { command } => {
            let brand = match &command {
                SshKeyCommands::List { brand, .. }
                | SshKeyCommands::Add { brand, .. }
                | SshKeyCommands::Delete { brand, .. } => brand.clone(),
            };
            commands::ssh_key::run(config, &brand, command).await
        }
        AuthCommands::SshCert {
            brand,
            network,
            key,
            ttl,
            audience,
            source_address,
            issuer,
            configure_ssh,
            json,
        } => {
            if let Some(network) = network {
                commands::network::bind(config, &network)?;
            }
            commands::auth::ssh_cert(
                config,
                &brand,
                commands::auth::SshCertOptions {
                    key_path: key,
                    ttl,
                    audience,
                    source_address,
                    issuer,
                    configure_ssh,
                    json,
                },
            )
            .await
        }
        AuthCommands::Other(words) => Err(commands::verb::refuse("auth", &words)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_contribute(
    config: &mut crate::config::Config,
    parent_zen8_beta: bool,
    parent_stake: Option<f64>,
    show_status: bool,
    parent_consent: bool,
    parent_sync: bool,
    parent_json: bool,
    command: Option<ContributeCommands>,
) -> Result<()> {
    match command {
        Some(ContributeCommands::Status {
            zen8_beta,
            stake,
            json,
        }) => commands::genesis::contribute_status_with_options(
            zen8_beta || parent_zen8_beta,
            stake.or(parent_stake),
            json || parent_json,
        ),
        Some(ContributeCommands::Enable {
            classes,
            max_cpu_cores,
            max_memory_gb,
            max_gpu_percent,
            hours_per_day,
            schedule,
            network,
            zen8_beta,
            stake,
            consent,
            sync,
            json,
        }) => {
            commands::genesis::contribute_enable_with_zen8(
                config,
                classes,
                max_cpu_cores,
                max_memory_gb,
                max_gpu_percent,
                hours_per_day,
                schedule,
                network,
                consent || parent_consent,
                sync || parent_sync,
                zen8_beta || parent_zen8_beta,
                stake.or(parent_stake),
                json || parent_json,
            )
            .await
        }
        Some(ContributeCommands::Disable { json }) => {
            commands::genesis::contribute_disable(config, json || parent_json).await
        }
        Some(ContributeCommands::Credits {
            epoch,
            recipient,
            ledger_pubkey,
            proof,
            json,
        }) => {
            commands::contribute::credits(
                config,
                commands::contribute::CreditsOptions {
                    epoch,
                    recipient,
                    ledger_pubkey,
                    proof,
                    json: json || parent_json,
                },
            )
            .await
        }
        Some(ContributeCommands::Mine {
            model_id,
            model_sha,
            engine_url,
            wallet,
            domain,
            once,
        }) => {
            commands::contribute::mine(
                config,
                commands::contribute::MineOptions {
                    model_id,
                    model_sha,
                    engine_url,
                    wallet,
                    domain,
                    once,
                },
            )
            .await
        }
        None if show_status || (!parent_zen8_beta && !parent_consent && !parent_sync) => {
            commands::genesis::contribute_status_with_options(
                parent_zen8_beta,
                parent_stake,
                parent_json,
            )
        }
        None => {
            commands::genesis::contribute_enable_with_zen8(
                config,
                vec![],
                None,
                None,
                None,
                None,
                None,
                None,
                parent_consent,
                parent_sync,
                true,
                parent_stake,
                parent_json,
            )
            .await
        }
    }
}
