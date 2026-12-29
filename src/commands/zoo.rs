//! `hanzo zoo` — pure-Rust CLI for the Global AI Zoo (`/v1/zoo/*`) covering
//! all 10 canonical AI species (`zen` 1–8, `kai`, `enso`, `sekai`, `jin`,
//! `satori`, `zoo`, `search`, `guard`, `agents`), durable status management,
//! and native binary ZAP v2 realtime streaming (`/v1/zap` & `/v1/ws`).

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result};
use hanzo_client::zoo_types::{
    ClaimLeaseRequest, CommonsQuery, ConfirmAuditRequest, DatasetsQuery, FamiliesQuery,
    MemoryBanksQuery, ModelsQuery, PostUpdateRequest, RecordAuditRequest, ReleaseIndexQuery,
    ReleaseLeaseRequest, RenewLeaseRequest, RunsQuery, ScopeQuery, UpdateGenerationRequest,
    UpdatesQuery, ZooStreamQuery,
};
use hanzo_client::{Http, ZooClient};
use serde::Serialize;

use crate::commands::product::Seam;
use crate::commands::zoo_render;
use crate::commands::zoo_types::{parse_json_object, parse_metrics_json, ZooArgs, ZooCommand};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

#[cfg(test)]
#[path = "zoo_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "zoo_stream_tests.rs"]
mod stream_tests;

const STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

fn build_client(seam: &Seam, explicit_org: Option<&str>, cfg_org: Option<&str>) -> Result<ZooClient<Http>> {
    let base = seam.http_base_url();
    let token = seam.current_token()?;
    let mut client = ZooClient::new().base(base);
    if !token.is_empty() {
        client = client.token(token);
    }
    let effective_org = explicit_org
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| cfg_org.map(str::trim).filter(|s| !s.is_empty()));
    if let Some(org) = effective_org {
        client = client.org(org);
    }
    Ok(client)
}

fn emit<T: Serialize>(
    value: &T,
    as_json: bool,
    render: impl FnOnce(&T) -> String,
    out: &mut impl Write,
) -> Result<()> {
    if as_json {
        let s = serde_json::to_string_pretty(value).context("serializing JSON output")?;
        writeln!(out, "{s}")?;
    } else {
        write!(out, "{}", render(value))?;
    }
    Ok(())
}

/// Entry point wired from `cli_dispatch::dispatch`.
pub async fn run(cfg: &mut Config, args: ZooArgs) -> Result<()> {
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
    let client = build_client(&seam, args.zoo_org.as_deref(), seam.org.as_deref())?;
    let mut stdout = std::io::stdout().lock();
    execute(&client, args, &mut stdout).await
}

/// Core testable executor taking a [`ZooClient`] and output writer.
pub(crate) async fn execute(
    client: &ZooClient<Http>,
    args: ZooArgs,
    out: &mut impl Write,
) -> Result<()> {
    let as_json = args.json;
    let org = args.zoo_org.clone();
    let include_private = args.include_private;
    let scope = ScopeQuery {
        org: org.clone(),
        include_private,
    };

    let cmd = args.command.unwrap_or(ZooCommand::Overview);
    match cmd {
        ZooCommand::Overview => {
            let res = client.overview(&scope).await?;
            emit(&res, as_json, zoo_render::render_overview, out)?;
        }
        ZooCommand::Families {
            species,
            family,
            query,
        } => {
            let res = client
                .families(&FamiliesQuery {
                    species,
                    family,
                    q: query,
                    org,
                    include_private,
                })
                .await?;
            emit(&res, as_json, zoo_render::render_families, out)?;
        }
        ZooCommand::Family { species } => {
            let res = client.family(&species, &scope).await?;
            emit(&res, as_json, zoo_render::render_family_detail, out)?;
        }
        ZooCommand::Gen { species, gen } => {
            let res = client.generation(&species, &gen, &scope).await?;
            emit(&res, as_json, zoo_render::render_generation_detail, out)?;
        }
        ZooCommand::Updates {
            species,
            family,
            gen,
            kind,
            limit,
        } => {
            let res = client
                .updates(&UpdatesQuery {
                    species,
                    family,
                    generation: gen,
                    kind: kind.map(|k| k.as_str().to_string()),
                    limit,
                    org,
                    include_private,
                })
                .await?;
            emit(&res, as_json, zoo_render::render_updates, out)?;
        }
        ZooCommand::Models {
            family,
            status,
            query,
        } => {
            let res = client
                .models(&ModelsQuery {
                    family,
                    status,
                    q: query,
                    org,
                    include_private,
                })
                .await?;
            emit(&res, as_json, zoo_render::render_models, out)?;
        }
        ZooCommand::Model { id } => {
            let res = client.model(&id, &scope).await?;
            emit(&res, as_json, zoo_render::render_model_detail, out)?;
        }
        ZooCommand::Runs {
            study,
            system,
            model,
            domain,
            benchmark,
            scientist,
            outcome,
            query,
            limit,
            cursor,
        } => {
            let res = client
                .runs(&RunsQuery {
                    domain,
                    model,
                    system,
                    study,
                    benchmark,
                    scientist,
                    outcome,
                    q: query,
                    limit,
                    cursor,
                    org,
                    include_private,
                })
                .await?;
            emit(&res, as_json, zoo_render::render_runs, out)?;
        }
        ZooCommand::Datasets { domain, query } => {
            let res = client
                .datasets(&DatasetsQuery {
                    domain,
                    q: query,
                    org,
                    include_private,
                })
                .await?;
            emit(&res, as_json, zoo_render::render_datasets, out)?;
        }
        ZooCommand::Commons {
            id,
            kind,
            compatible_model,
            query,
        } => {
            if let Some(id) = id {
                let res = client.commons_by_id(&id, &scope).await?;
                emit(&res, as_json, zoo_render::render_commons_artifact, out)?;
            } else {
                let res = client
                    .commons(&CommonsQuery {
                        kind,
                        compatible_model,
                        q: query,
                        org,
                        include_private,
                    })
                    .await?;
                emit(&res, as_json, zoo_render::render_commons, out)?;
            }
        }
        ZooCommand::MemoryBanks {
            id,
            kind,
            compatible_model,
            query,
        } => {
            if let Some(id) = id {
                let res = client.memory_bank(&id, &scope).await?;
                emit(&res, as_json, zoo_render::render_memory_bank, out)?;
            } else {
                let res = client
                    .memory_banks(&MemoryBanksQuery {
                        kind,
                        compatible_model,
                        q: query,
                        org,
                        include_private,
                    })
                    .await?;
                emit(&res, as_json, zoo_render::render_memory_banks, out)?;
            }
        }
        ZooCommand::Federated => {
            let res = client.federated(&scope).await?;
            emit(&res, as_json, zoo_render::render_federated, out)?;
        }
        ZooCommand::Chain => {
            let res = client.chain().await?;
            emit(&res, as_json, zoo_render::render_chain, out)?;
        }
        ZooCommand::Health => {
            let res = client.health().await?;
            emit(&res, as_json, zoo_render::render_health, out)?;
        }
        ZooCommand::Stream {
            species,
            family,
            cursor,
            replay_once,
        } => {
            let query = ZooStreamQuery {
                species,
                family,
                org,
                include_private,
                cursor,
            };
            if replay_once {
                replay_to_writer(client, &query, as_json, out).await?;
            } else {
                stream_to_writer(client, &query, as_json, out).await?;
            }
        }
        ZooCommand::Dashboard { open } => {
            let url = client.dashboard_url();
            if as_json {
                writeln!(out, "{}", serde_json::json!({ "url": url, "opened": open }))?;
            } else {
                writeln!(out, "{url}")?;
            }
            if open {
                webbrowser::open(&url)
                    .with_context(|| format!("opening Zoo dashboard URL {url}"))?;
            }
        }
        ZooCommand::UpdateGen {
            species,
            gen,
            stage,
            summary,
            owner,
            workstream,
            docs_markdown,
            next_milestone,
            bf16_gates,
            quant_gates,
            gate_total,
            gate_program,
            sha256_verified,
            blocker,
            receipt_ref,
            visibility,
            fencing_token,
            holder,
        } => {
            let req = UpdateGenerationRequest {
                org,
                stage: stage.map(|s| s.as_str().to_string()),
                visibility: visibility.map(|v| v.as_str().to_string()),
                owner,
                workstream,
                summary,
                docs_markdown,
                next_milestone,
                sha256_verified,
                bf16_gates_passed: bf16_gates,
                quant_gates_passed: quant_gates,
                gate_total,
                gate_program,
                receipt_refs: receipt_ref,
                formats: None,
                blockers: blocker,
                fencing_token,
                holder,
            };
            let res = client.update_generation(&species, &gen, &req).await?;
            emit(&res, as_json, zoo_render::render_generation_detail, out)?;
        }
        ZooCommand::PostUpdate {
            species,
            gen,
            kind,
            title,
            body,
            commit,
            receipt,
            metrics,
            visibility,
        } => {
            let parsed_metrics = parse_metrics_json(metrics.as_deref())?;
            let req = PostUpdateRequest {
                org,
                kind: kind.as_str().to_string(),
                title,
                body: (!body.is_empty()).then_some(body),
                metrics: parsed_metrics,
                commit_sha: commit,
                receipt_url: receipt,
                visibility: visibility.map(|v| v.as_str().to_string()),
            };
            let res = client.post_update(&species, &gen, &req).await?;
            emit(&res, as_json, zoo_render::render_post_update, out)?;
        }
        ZooCommand::Claim {
            species,
            gen,
            holder,
            work,
            node,
            job_id,
            ttl,
            track,
            force,
        } => {
            let req = ClaimLeaseRequest {
                org,
                holder,
                work,
                node,
                job_id,
                ttl_seconds: ttl,
                track,
                force: force.then_some(true),
            };
            let res = client.claim_lease(&species, &gen, &req).await?;
            emit(&res, as_json, zoo_render::render_lease, out)?;
        }
        ZooCommand::Renew {
            species,
            gen,
            fencing_token,
            holder,
            ttl,
            work,
            job_id,
            track,
        } => {
            let req = RenewLeaseRequest {
                org,
                fencing_token,
                holder,
                ttl_seconds: ttl,
                work,
                job_id,
                track,
            };
            let res = client.renew_lease(&species, &gen, &req).await?;
            emit(&res, as_json, zoo_render::render_lease, out)?;
        }
        ZooCommand::Release {
            species,
            gen,
            fencing_token,
            holder,
            track,
            force,
        } => {
            let req = ReleaseLeaseRequest {
                org,
                fencing_token,
                holder,
                track,
                force: force.then_some(true),
            };
            let res = client.release_lease(&species, &gen, &req).await?;
            emit(&res, as_json, zoo_render::render_lease, out)?;
        }
        ZooCommand::ReleaseIndex {
            species,
            family,
            confirmed,
        } => {
            let res = client
                .release_index(&ReleaseIndexQuery {
                    species,
                    family,
                    confirmed,
                    org,
                    include_private,
                })
                .await?;
            emit(&res, as_json, zoo_render::render_release_index, out)?;
        }
        ZooCommand::Audit {
            species,
            gen,
            artifact,
            sha256,
            gate_program,
            gates_passed,
            gates_total,
            decode_tok_s,
            peak_vram_gib,
            hf_match,
            checks,
            track,
        } => {
            let parsed_checks = parse_json_object(checks.as_deref(), "--checks")?;
            let req = RecordAuditRequest {
                org,
                artifact,
                sha256,
                gate_program,
                gates_passed,
                gates_total,
                decode_tok_s,
                peak_vram_gib,
                hf_match,
                checks: parsed_checks,
                track,
            };
            let res = client.record_audit(&species, &gen, &req).await?;
            emit(&res, as_json, zoo_render::render_audit, out)?;
        }
        ZooCommand::Confirm {
            species,
            gen,
            artifact,
            sha256,
            note,
            revoke,
        } => {
            let req = ConfirmAuditRequest {
                org,
                artifact,
                sha256,
                note,
                revoke: revoke.then_some(true),
            };
            let res = client.confirm_audit(&species, &gen, &req).await?;
            emit(&res, as_json, zoo_render::render_audit, out)?;
        }
    }
    Ok(())
}

/// One-shot binary `POST /v1/zap` (`0x0010` Subscribe) cursor replay catch-up.
pub(crate) async fn replay_to_writer(
    client: &ZooClient<Http>,
    query: &ZooStreamQuery,
    as_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    let replay = client.subscribe_zap_replay(query).await?;
    if replay.events.is_empty() && !as_json {
        writeln!(
            out,
            "[zap replay] topic={} sub_id={} latest_seq={} (0 events)",
            replay.topic, replay.sub_id, replay.latest_seq
        )?;
        out.flush()?;
        return Ok(());
    }
    for ev in &replay.events {
        writeln!(out, "{}", zoo_render::render_zap_event(ev, as_json))?;
    }
    out.flush()?;
    Ok(())
}

/// Full-duplex binary ZAP v2 WebSocket stream (`GET /v1/ws`) until EOF or Ctrl-C.
/// Zero polling, zero sleep; tracks durable `seq` cursor and acks each event (`0x0012`).
pub(crate) async fn stream_to_writer(
    client: &ZooClient<Http>,
    query: &ZooStreamQuery,
    as_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    let mut stream = client.open_zap_stream(query, STREAM_CONNECT_TIMEOUT).await?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = stream.close().await;
                break;
            }
            next = stream.next_event() => {
                match next.context("reading Zoo ZAP v2 event")? {
                    Some(ev) => {
                        writeln!(out, "{}", zoo_render::render_zap_event(&ev, as_json))?;
                        out.flush()?;
                    }
                    None => break,
                }
            }
        }
    }
    Ok(())
}
