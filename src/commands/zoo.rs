//! `hanzo zoo` — pure-Rust CLI for the canonical `/v1/zoo/*` Open Intelligence
//! surface covering all 10 canonical AI species, live status & 12-gate
//! certification tracking, model lineage, artifacts, receipts, releases,
//! research hypotheses/experiments/runs/evaluations/benchmarks/datasets/memory/papers,
//! autonomous fleet, network/commons/contributions/verifications/rewards/chain,
//! HTTP SSE watching (`/v1/zoo/stream`), and native binary ZAP v2 realtime
//! streaming (`/v1/zap` & `/v1/ws`).

use std::io::Write;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use hanzo_client::zoo_types::{
    ClaimLeaseRequest, CommonsQuery, ConfirmAuditRequest, DatasetsQuery, FamiliesQuery,
    MemoryBanksQuery, ModelsQuery, PostUpdateRequest, RecordAuditRequest, ReleaseIndexQuery,
    ReleaseLeaseRequest, RenewLeaseRequest, ResourceQuery, RunsQuery, ScopeQuery,
    UpdateGenerationRequest, UpdatesQuery, ZooFleetQuery, ZooLineageView, ZooSseQuery,
    ZooStreamQuery, ZooUpdatePostRequest,
};
use hanzo_client::{Error as ClientError, Http, ZooClient};
use serde::Serialize;
use serde_json::{json, Value};

use crate::commands::product::Seam;
use crate::commands::zoo_open_render;
use crate::commands::zoo_render;
use crate::commands::zoo_types::{
    parse_json_object, parse_metrics_json, LineageDirection, UpdatesAction, ZooArgs, ZooCommand,
};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

#[cfg(test)]
#[path = "zoo_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "zoo_stream_tests.rs"]
mod stream_tests;

#[cfg(test)]
#[path = "zoo_open_tests.rs"]
mod open_tests;

const STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

fn build_client(
    seam: &Seam,
    explicit_org: Option<&str>,
    cfg_org: Option<&str>,
) -> Result<ZooClient<Http>> {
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

/// Fail closed before sending any network request when an authenticated write
/// or private read is invoked without a Bearer token.
fn require_auth(client: &ZooClient<Http>, op: &str) -> Result<()> {
    if !client.has_token() {
        bail!(
            "authentication required for `{op}` — run `hanzo auth login` or set HANZO_API_TOKEN"
        );
    }
    Ok(())
}

fn api_error_detail(body: &Value) -> String {
    if let Some(obj) = body.as_object() {
        for key in ["detail", "message", "msg", "title"] {
            if let Some(s) = obj
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return s.to_string();
            }
        }
        match obj.get("error") {
            Some(Value::String(s)) if !s.trim().is_empty() => return s.trim().to_string(),
            Some(Value::Object(e)) => {
                if let Some(s) = e
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return s.to_string();
                }
            }
            _ => {}
        }
    }
    match body {
        Value::Null => "empty error response".to_string(),
        Value::String(s) if !s.trim().is_empty() => s.trim().to_string(),
        other => other.to_string(),
    }
}

fn map_zoo_err(err: ClientError, target: &str) -> anyhow::Error {
    match err {
        ClientError::Api { status, body } => {
            let detail = api_error_detail(&body);
            match status {
                401 => anyhow!(
                    "HTTP 401 Unauthorized ({target}): {detail} — run `hanzo auth login` or set HANZO_API_TOKEN"
                ),
                403 => anyhow!("HTTP 403 Forbidden ({target}): {detail}"),
                404 => anyhow!("HTTP 404 Not Found ({target}): {detail}"),
                500..=599 => anyhow!("HTTP {status} Server Error ({target}): {detail}"),
                _ => anyhow!("HTTP {status} ({target}): {detail}"),
            }
        }
        other => anyhow!("{target}: {other}"),
    }
}

fn is_not_found(err: &ClientError) -> bool {
    matches!(err, ClientError::Api { status: 404, .. })
}

fn validate_zoo_segment(s: &str) -> Result<String> {
    hanzo_client::zoo::validate_zoo_segment(s).map_err(|e| anyhow!("{e}"))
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
    if include_private {
        require_auth(client, "hanzo zoo --include-private")?;
    }
    let scope = ScopeQuery {
        org: org.clone(),
        include_private,
    };

    let cmd = args.command.unwrap_or(ZooCommand::Overview);
    match cmd {
        ZooCommand::Overview
        | ZooCommand::Status
        | ZooCommand::Families { .. }
        | ZooCommand::Generations { .. }
        | ZooCommand::Family { .. }
        | ZooCommand::Gen { .. }
        | ZooCommand::Models { .. }
        | ZooCommand::Show { .. }
        | ZooCommand::Model { .. }
        | ZooCommand::Runs { .. }
        | ZooCommand::Datasets { .. }
        | ZooCommand::Commons { .. }
        | ZooCommand::MemoryBanks { .. }
        | ZooCommand::Federated
        | ZooCommand::Chain
        | ZooCommand::Health
        | ZooCommand::ReleaseIndex { .. }
        | ZooCommand::Dashboard { .. } => {
            Box::pin(execute_catalog_read(client, cmd, scope, org, include_private, as_json, out))
                .await
        }
        ZooCommand::Lineage(_)
        | ZooCommand::Artifacts { .. }
        | ZooCommand::Gates { .. }
        | ZooCommand::Receipts(_)
        | ZooCommand::Releases(_)
        | ZooCommand::Hypotheses(_)
        | ZooCommand::Experiments(_)
        | ZooCommand::Evaluations(_)
        | ZooCommand::Benchmarks(_)
        | ZooCommand::Papers(_)
        | ZooCommand::Fleet(_)
        | ZooCommand::Network(_)
        | ZooCommand::Contributions(_)
        | ZooCommand::Verifications(_)
        | ZooCommand::Rewards(_)
        | ZooCommand::Watch(_) => {
            Box::pin(execute_open_surface(client, cmd, scope, org, include_private, as_json, out))
                .await
        }
        ZooCommand::Updates { .. }
        | ZooCommand::Stream { .. }
        | ZooCommand::UpdateGen { .. }
        | ZooCommand::PostUpdate { .. }
        | ZooCommand::Claim { .. }
        | ZooCommand::Renew { .. }
        | ZooCommand::Release { .. }
        | ZooCommand::Audit { .. }
        | ZooCommand::Confirm { .. } => {
            Box::pin(execute_writes_and_streams(
                client,
                cmd,
                org,
                include_private,
                as_json,
                out,
            ))
            .await
        }
    }
}

async fn execute_catalog_read(
    client: &ZooClient<Http>,
    cmd: ZooCommand,
    scope: ScopeQuery,
    org: Option<String>,
    include_private: bool,
    as_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    match cmd {
        ZooCommand::Overview => {
            let res = client
                .overview(&scope)
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/overview"))?;
            emit(&res, as_json, zoo_render::render_overview, out)?;
        }
        ZooCommand::Status => {
            let res = client
                .home(&scope)
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo"))?;
            emit(&res, as_json, zoo_open_render::render_status, out)?;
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
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/families"))?;
            emit(&res, as_json, zoo_render::render_families, out)?;
        }
        ZooCommand::Generations { gen } => {
            if let Some(gen_id) = gen {
                let target = format!("GET /v1/zoo/generations/{gen_id}");
                let res = client
                    .frontier_generation(&gen_id, &scope)
                    .await
                    .map_err(|e| map_zoo_err(e, &target))?;
                emit(
                    &res,
                    as_json,
                    zoo_open_render::render_frontier_generation,
                    out,
                )?;
            } else {
                let res = client
                    .generations(&scope)
                    .await
                    .map_err(|e| map_zoo_err(e, "GET /v1/zoo/generations"))?;
                emit(&res, as_json, zoo_open_render::render_generations, out)?;
            }
        }
        ZooCommand::Family { species } => {
            let target = format!("GET /v1/zoo/families/{species}");
            let res = client
                .family(&species, &scope)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
            emit(&res, as_json, zoo_render::render_family_detail, out)?;
        }
        ZooCommand::Gen { species, gen } => {
            let target = format!("GET /v1/zoo/families/{species}/generations/{gen}");
            let res = client
                .generation(&species, &gen, &scope)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
            emit(&res, as_json, zoo_render::render_generation_detail, out)?;
        }
        ZooCommand::Models {
            family,
            tier,
            status,
            query,
        } => {
            let res = client
                .models(&ModelsQuery {
                    family,
                    tier,
                    status,
                    q: query,
                    org,
                    include_private,
                })
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/models"))?;
            emit(&res, as_json, zoo_render::render_models, out)?;
        }
        ZooCommand::Show { id } | ZooCommand::Model { id } => {
            let target = format!("GET /v1/zoo/models/{id}");
            let res = client
                .model(&id, &scope)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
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
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/runs"))?;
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
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/datasets"))?;
            emit(&res, as_json, zoo_render::render_datasets, out)?;
        }
        ZooCommand::Commons {
            id,
            kind,
            compatible_model,
            query,
        } => {
            if let Some(id) = id {
                let target = format!("GET /v1/zoo/commons/{id}");
                let res = client
                    .commons_by_id(&id, &scope)
                    .await
                    .map_err(|e| map_zoo_err(e, &target))?;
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
                    .await
                    .map_err(|e| map_zoo_err(e, "GET /v1/zoo/commons"))?;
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
                let target = format!("GET /v1/zoo/memory-banks/{id}");
                let res = client
                    .memory_bank(&id, &scope)
                    .await
                    .map_err(|e| map_zoo_err(e, &target))?;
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
                    .await
                    .map_err(|e| map_zoo_err(e, "GET /v1/zoo/memory-banks"))?;
                emit(&res, as_json, zoo_render::render_memory_banks, out)?;
            }
        }
        ZooCommand::Federated => {
            let res = client
                .federated(&scope)
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/federated"))?;
            emit(&res, as_json, zoo_render::render_federated, out)?;
        }
        ZooCommand::Chain => {
            let res = client
                .chain()
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/chain"))?;
            emit(&res, as_json, zoo_render::render_chain, out)?;
        }
        ZooCommand::Health => {
            let res = client
                .health()
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/health"))?;
            emit(&res, as_json, zoo_render::render_health, out)?;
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
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/release-index"))?;
            emit(&res, as_json, zoo_render::render_release_index, out)?;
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
        _ => unreachable!(),
    }
    Ok(())
}

async fn execute_open_surface(
    client: &ZooClient<Http>,
    cmd: ZooCommand,
    scope: ScopeQuery,
    org: Option<String>,
    include_private: bool,
    as_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    match cmd {
        ZooCommand::Lineage(l) => {
            let l = *l;
            let id = l.id;
            let target = format!("GET /v1/zoo/specimens/{id}");
            let specimen = client
                .specimen(&id, &scope)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
            let ancestors =
                if matches!(l.direction, LineageDirection::All | LineageDirection::Ancestors) {
                    let anc_target = format!("GET /v1/zoo/specimens/{id}/ancestors");
                    Some(
                        client
                            .specimen_ancestors(&id, &scope)
                            .await
                            .map_err(|e| map_zoo_err(e, &anc_target))?,
                    )
                } else {
                    None
                };
            let descendants = if matches!(
                l.direction,
                LineageDirection::All | LineageDirection::Descendants
            ) {
                let desc_target = format!("GET /v1/zoo/specimens/{id}/descendants");
                Some(
                    client
                        .specimen_descendants(&id, l.relation.as_deref(), &scope)
                        .await
                        .map_err(|e| map_zoo_err(e, &desc_target))?,
                )
            } else {
                None
            };
            let view = ZooLineageView {
                specimen,
                ancestors,
                descendants,
            };
            emit(&view, as_json, zoo_open_render::render_lineage, out)?;
        }
        ZooCommand::Artifacts { id } => {
            let safe_id = validate_zoo_segment(&id)?;
            let path = format!("/v1/zoo/models/{safe_id}/artifacts");
            let query = ResourceQuery {
                org: org.clone(),
                include_private,
                ..Default::default()
            };
            let val = match client.resource_get(&path, &query).await {
                Ok(v) => v,
                Err(err) if is_not_found(&err) => {
                    let fallback_target = format!("GET /v1/zoo/models/{id}");
                    let detail = client
                        .model(&id, &scope)
                        .await
                        .map_err(|e| map_zoo_err(e, &fallback_target))?;
                    let mut items: Vec<Value> = detail
                        .model
                        .formats
                        .iter()
                        .map(|f| {
                            json!({
                                "id": f.format,
                                "title": if f.label.is_empty() { &f.hf_repo } else { &f.label },
                                "status": if f.certified { "certified" } else { "pending" },
                                "role": f.role,
                                "hf_repo": f.hf_repo,
                                "checkpoint_sha256": f.checkpoint_sha256,
                                "gates_passed": f.gates_passed,
                                "gates_total": f.gates_total,
                                "updated_at": f.updated_at,
                            })
                        })
                        .collect();
                    if items.is_empty() {
                        for repo in &detail.model.hf_repos {
                            items.push(json!({
                                "id": repo,
                                "title": repo,
                                "status": detail.model.status,
                                "model": detail.model.id,
                            }));
                        }
                    }
                    json!({
                        "visibility": detail.visibility,
                        "model_id": detail.model.id,
                        "total": items.len(),
                        "artifacts": items,
                        "hf_repos": detail.model.hf_repos,
                        "shared_memory_banks": detail.model.shared_memory_banks,
                    })
                }
                Err(err) => return Err(map_zoo_err(err, &format!("GET {path}"))),
            };
            let title = format!("Zoo Model Artifacts ({id})");
            emit(
                &val,
                as_json,
                |v| zoo_open_render::render_resource_value(&title, v),
                out,
            )?;
        }
        ZooCommand::Gates { id, format } => {
            let target = format!("GET /v1/zoo/models/{id}");
            let res = client
                .model(&id, &scope)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
            emit(
                &res,
                as_json,
                |d| zoo_open_render::render_model_gates(d, format.as_deref()),
                out,
            )?;
        }
        ZooCommand::Receipts(r) => {
            let r = *r;
            let path = match &r.id {
                Some(rid) => format!("/v1/zoo/receipts/{}", validate_zoo_segment(rid)?),
                None => "/v1/zoo/receipts".to_string(),
            };
            let query = ResourceQuery {
                species: r.species.clone(),
                family: r.family.clone(),
                confirmed: r.confirmed,
                limit: r.limit,
                org: org.clone(),
                include_private,
                ..Default::default()
            };
            match client.resource_get(&path, &query).await {
                Ok(val) => {
                    let title = match &r.id {
                        Some(rid) => format!("Zoo Receipt ({rid})"),
                        None => "Zoo Verification Receipts".to_string(),
                    };
                    emit(
                        &val,
                        as_json,
                        |v| zoo_open_render::render_resource_value(&title, v),
                        out,
                    )?;
                }
                Err(err) if is_not_found(&err) => {
                    if let Some(rid) = r.id {
                        let fallback_target = format!("GET /v1/zoo/models/{rid}");
                        let detail = client
                            .model(&rid, &scope)
                            .await
                            .map_err(|e| map_zoo_err(e, &fallback_target))?;
                        let mut receipts: Vec<Value> = Vec::new();
                        for f in &detail.model.formats {
                            for g in &f.gates {
                                if !g.receipt_ref.is_empty() {
                                    receipts.push(json!({
                                        "id": g.receipt_ref,
                                        "title": format!("{}:{} {}", f.format, g.gate, g.name),
                                        "status": g.status,
                                        "model": detail.model.id,
                                        "receipt_ref": g.receipt_ref,
                                        "updated_at": g.updated_at,
                                    }));
                                }
                            }
                        }
                        for c in &detail.model.published_claims {
                            if !c.receipt_ref.is_empty() {
                                receipts.push(json!({
                                    "id": c.id,
                                    "title": c.label,
                                    "status": c.track,
                                    "model": detail.model.id,
                                    "receipt_ref": c.receipt_ref,
                                    "updated_at": c.published_at,
                                }));
                            }
                        }
                        let val = json!({
                            "visibility": detail.visibility,
                            "model_id": detail.model.id,
                            "total": receipts.len(),
                            "receipts": receipts,
                        });
                        let title = format!("Zoo Receipts ({rid})");
                        emit(
                            &val,
                            as_json,
                            |v| zoo_open_render::render_resource_value(&title, v),
                            out,
                        )?;
                    } else {
                        let idx = client
                            .release_index(&ReleaseIndexQuery {
                                species: r.species,
                                family: r.family,
                                confirmed: r.confirmed,
                                org,
                                include_private,
                            })
                            .await
                            .map_err(|e| map_zoo_err(e, "GET /v1/zoo/release-index"))?;
                        emit(&idx, as_json, zoo_render::render_release_index, out)?;
                    }
                }
                Err(err) => return Err(map_zoo_err(err, &format!("GET {path}"))),
            }
        }
        ZooCommand::Releases(r) => {
            let r = *r;
            let query = ResourceQuery {
                species: r.species.clone(),
                family: r.family.clone(),
                confirmed: r.confirmed,
                limit: r.limit,
                org: org.clone(),
                include_private,
                ..Default::default()
            };
            match client.resource_get("/v1/zoo/releases", &query).await {
                Ok(val) => {
                    emit(
                        &val,
                        as_json,
                        |v| zoo_open_render::render_resource_value("Zoo Releases", v),
                        out,
                    )?;
                }
                Err(err) if is_not_found(&err) => {
                    let idx = client
                        .release_index(&ReleaseIndexQuery {
                            species: r.species,
                            family: r.family,
                            confirmed: r.confirmed,
                            org,
                            include_private,
                        })
                        .await
                        .map_err(|e| map_zoo_err(e, "GET /v1/zoo/release-index"))?;
                    emit(&idx, as_json, zoo_render::render_release_index, out)?;
                }
                Err(err) => return Err(map_zoo_err(err, "GET /v1/zoo/releases")),
            }
        }
        ZooCommand::Hypotheses(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/hypotheses",
                q.id.as_deref(),
                "Zoo Hypotheses",
                ResourceQuery {
                    q: q.query,
                    status: q.status,
                    domain: q.domain,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Experiments(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/experiments",
                q.id.as_deref(),
                "Zoo Experiments",
                ResourceQuery {
                    q: q.query,
                    status: q.status,
                    domain: q.domain,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Evaluations(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/evaluations",
                q.id.as_deref(),
                "Zoo Evaluations",
                ResourceQuery {
                    q: q.query,
                    model: q.model,
                    benchmark: q.benchmark,
                    status: q.status,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Benchmarks(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/benchmarks",
                q.id.as_deref(),
                "Zoo Benchmarks",
                ResourceQuery {
                    q: q.query,
                    domain: q.domain,
                    model: q.model,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Papers(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/papers",
                q.id.as_deref(),
                "Zoo Research Papers",
                ResourceQuery {
                    q: q.query,
                    domain: q.domain,
                    status: q.status,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Fleet(f) => {
            let f = *f;
            require_auth(client, "hanzo zoo fleet")?;
            let res = client
                .fleet(&ZooFleetQuery {
                    status: f.status,
                    target_model: f.model,
                    machine_id: f.machine,
                    phase: f.phase,
                    org,
                })
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/fleet"))?;
            emit(&res, as_json, zoo_open_render::render_fleet, out)?;
        }
        ZooCommand::Network(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/network",
                q.id.as_deref(),
                "Zoo Open Intelligence Network",
                ResourceQuery {
                    q: q.query,
                    status: q.status,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Contributions(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/contributions",
                q.id.as_deref(),
                "Zoo Contributions",
                ResourceQuery {
                    q: q.query,
                    status: q.status,
                    contributor: q.contributor,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Verifications(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/verifications",
                q.id.as_deref(),
                "Zoo Verifications",
                ResourceQuery {
                    q: q.query,
                    status: q.status,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Rewards(q) => {
            let q = *q;
            exec_resource(
                client,
                "/v1/zoo/rewards",
                q.id.as_deref(),
                "Zoo Rewards",
                ResourceQuery {
                    q: q.query,
                    status: q.status,
                    recipient: q.recipient,
                    limit: q.limit,
                    cursor: q.cursor,
                    org,
                    include_private,
                    ..Default::default()
                },
                as_json,
                out,
            )
            .await?;
        }
        ZooCommand::Watch(w) => {
            let w = *w;
            let query = ZooSseQuery {
                species: w.species,
                family: w.family,
                event: w.event,
                last_event_id: w.last_event_id,
                org,
                include_private,
            };
            watch_sse_to_writer(client, &query, w.limit, as_json, out).await?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

async fn execute_writes_and_streams(
    client: &ZooClient<Http>,
    cmd: ZooCommand,
    org: Option<String>,
    include_private: bool,
    as_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    match cmd {
        ZooCommand::Updates {
            action: Some(UpdatesAction::Post(post)),
            ..
        } => {
            let post = *post;
            require_auth(client, "hanzo zoo updates post")?;
            if let (Some(sp), Some(g)) = (post.species.as_deref(), post.gen.as_deref()) {
                let parsed_metrics = parse_metrics_json(post.metrics.as_deref())?;
                let req = PostUpdateRequest {
                    org,
                    kind: post.kind.as_str().to_string(),
                    title: post.title,
                    body: (!post.message.is_empty()).then_some(post.message),
                    metrics: parsed_metrics,
                    commit_sha: post.commit,
                    receipt_url: post.receipt,
                    visibility: post.visibility.map(|v| v.as_str().to_string()),
                };
                let target = format!("POST /v1/zoo/families/{sp}/generations/{g}/updates");
                let res = client
                    .post_update(sp, g, &req)
                    .await
                    .map_err(|e| map_zoo_err(e, &target))?;
                emit(&res, as_json, zoo_render::render_post_update, out)?;
            } else {
                let req = ZooUpdatePostRequest {
                    family: post.family,
                    model_slug: post.model,
                    kind: Some(post.kind.as_str().to_string()),
                    title: post.title,
                    message: post.message,
                    receipt_ref: post.receipt,
                    visibility: post.visibility.map(|v| v.as_str().to_string()),
                };
                let res = client
                    .post_zoo_update(&req)
                    .await
                    .map_err(|e| map_zoo_err(e, "POST /v1/zoo/updates"))?;
                emit(&res, as_json, zoo_open_render::render_zoo_update_entry, out)?;
            }
        }
        ZooCommand::Updates {
            action: None,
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
                .await
                .map_err(|e| map_zoo_err(e, "GET /v1/zoo/updates"))?;
            emit(&res, as_json, zoo_render::render_updates, out)?;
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
            require_auth(client, "hanzo zoo gen-update")?;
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
            let target = format!("PUT /v1/zoo/families/{species}/generations/{gen}");
            let res = client
                .update_generation(&species, &gen, &req)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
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
            require_auth(client, "hanzo zoo post-update")?;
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
            let target = format!("POST /v1/zoo/families/{species}/generations/{gen}/updates");
            let res = client
                .post_update(&species, &gen, &req)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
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
            require_auth(client, "hanzo zoo claim")?;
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
            let target = format!("POST /v1/zoo/families/{species}/generations/{gen}/claim");
            let res = client
                .claim_lease(&species, &gen, &req)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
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
            require_auth(client, "hanzo zoo renew")?;
            let req = RenewLeaseRequest {
                org,
                fencing_token,
                holder,
                ttl_seconds: ttl,
                work,
                job_id,
                track,
            };
            let target = format!("POST /v1/zoo/families/{species}/generations/{gen}/renew");
            let res = client
                .renew_lease(&species, &gen, &req)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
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
            require_auth(client, "hanzo zoo release")?;
            let req = ReleaseLeaseRequest {
                org,
                fencing_token,
                holder,
                track,
                force: force.then_some(true),
            };
            let target = format!("POST /v1/zoo/families/{species}/generations/{gen}/release");
            let res = client
                .release_lease(&species, &gen, &req)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
            emit(&res, as_json, zoo_render::render_lease, out)?;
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
            require_auth(client, "hanzo zoo audit")?;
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
            let target = format!("POST /v1/zoo/families/{species}/generations/{gen}/audits");
            let res = client
                .record_audit(&species, &gen, &req)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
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
            require_auth(client, "hanzo zoo confirm")?;
            let req = ConfirmAuditRequest {
                org,
                artifact,
                sha256,
                note,
                revoke: revoke.then_some(true),
            };
            let target = format!("POST /v1/zoo/families/{species}/generations/{gen}/confirm");
            let res = client
                .confirm_audit(&species, &gen, &req)
                .await
                .map_err(|e| map_zoo_err(e, &target))?;
            emit(&res, as_json, zoo_render::render_audit, out)?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

async fn exec_resource(
    client: &ZooClient<Http>,
    base_path: &str,
    id: Option<&str>,
    title: &str,
    query: ResourceQuery,
    as_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    let path = match id {
        Some(item_id) => format!("{base_path}/{}", validate_zoo_segment(item_id)?),
        None => base_path.to_string(),
    };
    let target = format!("GET {path}");
    let val = client
        .resource_get(&path, &query)
        .await
        .map_err(|e| map_zoo_err(e, &target))?;
    let heading = match id {
        Some(item_id) => format!("{title} ({item_id})"),
        None => title.to_string(),
    };
    emit(
        &val,
        as_json,
        |v| zoo_open_render::render_resource_value(&heading, v),
        out,
    )
}

/// Stream HTTP Server-Sent Events from `GET /v1/zoo/stream` until EOF, `--limit`, or Ctrl-C.
pub(crate) async fn watch_sse_to_writer(
    client: &ZooClient<Http>,
    query: &ZooSseQuery,
    limit: usize,
    as_json: bool,
    out: &mut impl Write,
) -> Result<()> {
    let mut stream = client
        .open_sse_stream(query, STREAM_CONNECT_TIMEOUT)
        .await
        .map_err(|e| map_zoo_err(e, "GET /v1/zoo/stream"))?;

    let mut count = 0usize;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            next = stream.next_event() => {
                match next.map_err(|e| map_zoo_err(e, "GET /v1/zoo/stream"))? {
                    Some(ev) => {
                        writeln!(out, "{}", zoo_open_render::render_sse_event(&ev, as_json))?;
                        out.flush()?;
                        count += 1;
                        if limit > 0 && count >= limit {
                            break;
                        }
                    }
                    None => break,
                }
            }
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
    let replay = client
        .subscribe_zap_replay(query)
        .await
        .map_err(|e| map_zoo_err(e, "POST /v1/zap"))?;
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
    let mut stream = client
        .open_zap_stream(query, STREAM_CONNECT_TIMEOUT)
        .await
        .map_err(|e| map_zoo_err(e, "GET /v1/ws"))?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = stream.close().await;
                break;
            }
            next = stream.next_event() => {
                match next.map_err(|e| map_zoo_err(e, "GET /v1/ws"))? {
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

#[cfg(test)]
mod path_security_tests {
    use super::*;
    use crate::commands::zoo_types::{ZooDomainListArgs, ZooReceiptsArgs};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn zoo_cli_rejects_dot_segment_and_traversal_ids_before_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let client = ZooClient::new().base(format!("http://{addr}"));

        for bad_id in [".", "..", "../../admin", "a/b", "a\\b", "a%2fb", "a?b", "a#b", ""] {
            let mut buf = Vec::new();
            let show_args = ZooArgs {
                json: true,
                zoo_org: None,
                include_private: false,
                command: Some(ZooCommand::Show {
                    id: bad_id.to_string(),
                }),
            };
            assert!(
                execute(&client, show_args, &mut buf).await.is_err(),
                "zoo show {bad_id:?} must fail closed"
            );

            let art_args = ZooArgs {
                json: true,
                zoo_org: None,
                include_private: false,
                command: Some(ZooCommand::Artifacts {
                    id: bad_id.to_string(),
                }),
            };
            assert!(
                execute(&client, art_args, &mut buf).await.is_err(),
                "zoo artifacts {bad_id:?} must fail closed"
            );

            let rcpt_args = ZooArgs {
                json: true,
                zoo_org: None,
                include_private: false,
                command: Some(ZooCommand::Receipts(Box::new(ZooReceiptsArgs {
                    id: Some(bad_id.to_string()),
                    species: None,
                    family: None,
                    confirmed: None,
                    limit: None,
                }))),
            };
            assert!(
                execute(&client, rcpt_args, &mut buf).await.is_err(),
                "zoo receipts {bad_id:?} must fail closed"
            );

            let hyp_args = ZooArgs {
                json: true,
                zoo_org: None,
                include_private: false,
                command: Some(ZooCommand::Hypotheses(Box::new(ZooDomainListArgs {
                    id: Some(bad_id.to_string()),
                    status: None,
                    domain: None,
                    query: None,
                    limit: None,
                    cursor: None,
                }))),
            };
            assert!(
                execute(&client, hyp_args, &mut buf).await.is_err(),
                "zoo hypotheses {bad_id:?} must fail closed"
            );
        }

        srv.abort();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "zero HTTP requests may be issued for dot-segment or traversal IDs"
        );
    }
}
