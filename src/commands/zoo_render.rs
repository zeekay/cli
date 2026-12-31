//! Clean human-readable table and detail renderers for `hanzo zoo`.

use colored::*;
use hanzo_client::zoo_types::{
    AuditOut, ChainOut, CommonsArtifact, CommonsOut, DatasetsOut, FamiliesOut, FamilyDetailOut,
    FederatedOut, GenerationDetailOut, GenerationLease, GenerationRecord, HealthOut, LeaseOut,
    MemoryBank, MemoryBanksOut, ModelDetailOut, ModelsOut, OverviewOut, PostUpdateOut,
    ReleaseAuditRecord, ReleaseIndexOut, RunsOut, UpdatesOut, ZooZapEvent,
};
use serde_json::Value;

pub(crate) fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(&format!("{:<width$}", h, width = widths[i]));
    }
    out.push('\n');
    for (i, w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(&"-".repeat(*w));
    }
    out.push('\n');
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let w = widths.get(i).copied().unwrap_or(cell.len());
            out.push_str(&format!("{:<width$}", cell, width = w));
        }
        out.push('\n');
    }
    out
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
    let clean = s.replace('\n', " ");
    let count = clean.chars().count();
    if count <= max {
        clean
    } else if max <= 1 {
        "…".to_string()
    } else {
        let head: String = clean.chars().take(max - 1).collect();
        format!("{head}…")
    }
}

pub(crate) fn dash_if_empty(s: &str) -> String {
    if s.trim().is_empty() {
        "-".to_string()
    } else {
        s.to_string()
    }
}

fn gate_badge(g: &GenerationRecord) -> String {
    let total = g.gate.gate_total;
    if total == 0 {
        return "-".to_string();
    }
    let cert = if g.gate.certified { " CERT" } else { "" };
    format!(
        "BF16 {}/{} Q {}/{}{}",
        g.gate.bf16_gates_passed, total, g.gate.quant_gates_passed, total, cert
    )
}

pub fn render_overview(ov: &OverviewOut) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} ({})\n",
        "Global AI Zoo Overview".bold(),
        ov.visibility
    ));
    out.push_str(&format!(
        "  Models: {}  |  Studies: {}  |  Runs: {}  |  Datasets: {}\n",
        ov.models.total, ov.studies_total, ov.runs_total, ov.datasets_total
    ));
    out.push_str(&format!(
        "  Discoveries: +{} confirmed, {} falsifications (scientific credit: {})\n",
        ov.confirmed_improvements, ov.falsifications, ov.scientific_credit
    ));
    out.push_str(&format!(
        "  Memory Banks: {} ({} public)  |  Commons: {} ({} public)  |  Federated: {} ({} rounds)\n",
        ov.memory_banks.total,
        ov.memory_banks.public_count,
        ov.memory_banks.commons_total,
        ov.memory_banks.commons_public,
        dash_if_empty(&ov.federated.mode),
        ov.federated.recorded_rounds
    ));
    out.push_str(&format!(
        "  Chain ({}): Zoo #{} (quorum={}) | Hanzo #{} (quorum={}) | Q-Chain #{} | Quasar quorum={}\n",
        dash_if_empty(&ov.chain.status),
        ov.chain.zoo_height,
        ov.chain.zoo_has_quorum,
        ov.chain.hanzo_height,
        ov.chain.hanzo_has_quorum,
        ov.chain.qchain_height,
        ov.chain.quasar_has_quorum
    ));
    if !ov.realtime.protocol.is_empty() {
        out.push_str(&format!(
            "  Realtime: {} ({}, {}) | public={} private={}\n",
            ov.realtime.protocol,
            dash_if_empty(&ov.realtime.endpoint),
            dash_if_empty(&ov.realtime.ws_endpoint),
            dash_if_empty(&ov.realtime.subjects.public),
            dash_if_empty(&ov.realtime.subjects.private)
        ));
    }
    if !ov.models.by_family.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = ov
            .models
            .by_family
            .iter()
            .map(|(k, v)| vec![k.clone(), v.to_string()])
            .collect();
        out.push_str(&render_table(&["FAMILY", "MODELS"], &rows));
    }
    if !ov.satori_milestones.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = ov
            .satori_milestones
            .iter()
            .map(|m| {
                vec![
                    m.id.clone(),
                    m.status.clone(),
                    m.evidence_runs.to_string(),
                    truncate(&m.title, 48),
                ]
            })
            .collect();
        out.push_str(&render_table(&["SATORI", "STATUS", "RUNS", "MILESTONE"], &rows));
    }
    out
}

pub fn render_families(fams: &FamiliesOut) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} ({} species, {} generations, {} public, {} dual-12/12 certified, visibility={})\n\n",
        "Global AI Species".bold(),
        fams.summary.species_total,
        fams.summary.generations_total,
        fams.summary.public_weights,
        fams.summary.certified_dual_12,
        fams.visibility
    ));
    let rows: Vec<Vec<String>> = fams
        .data
        .iter()
        .map(|f| {
            let stages = if f.readiness.stage_counts.is_empty() {
                "-".to_string()
            } else {
                f.readiness
                    .stage_counts
                    .iter()
                    .map(|(k, v)| format!("{k}:{v}"))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let gates = if f.readiness.gates_total > 0 {
                format!(
                    "BF16 {}/{} Q {}/{}",
                    f.readiness.bf16_gates_passed,
                    f.readiness.gates_total,
                    f.readiness.quant_gates_passed,
                    f.readiness.gates_total
                )
            } else {
                "-".to_string()
            };
            let formats = if f.readiness.formats.is_empty() {
                "-".to_string()
            } else {
                truncate(&f.readiness.formats.join(", "), 28)
            };
            let blockers: usize = f.generations.iter().map(|g| g.blockers.len()).sum();
            vec![
                f.id.clone(),
                f.name.clone(),
                format!(
                    "{} ({} pub / {} cert)",
                    f.readiness.generations_total,
                    f.readiness.public_generations,
                    f.readiness.certified_generations
                ),
                stages,
                gates,
                formats,
                blockers.to_string(),
            ]
        })
        .collect();
    out.push_str(&render_table(
        &[
            "SPECIES",
            "NAME",
            "GENS",
            "STAGES",
            "DUAL GATES",
            "FORMATS",
            "BLOCKERS",
        ],
        &rows,
    ));
    out
}

fn lease_badge(g: &GenerationRecord) -> String {
    if let Some(l) = &g.lease {
        let track = if l.track.is_empty() {
            String::new()
        } else {
            format!("[{}]", l.track)
        };
        return format!("{}#{} {track}", l.holder, l.fencing_token)
            .trim()
            .to_string();
    }
    if let Some(l) = g.leases.first() {
        let extra = if g.leases.len() > 1 {
            format!(" +{}", g.leases.len() - 1)
        } else {
            String::new()
        };
        return format!("{}#{}{}", l.holder, l.fencing_token, extra);
    }
    "-".to_string()
}

fn format_lease_line(l: &GenerationLease) -> String {
    let track = if l.track.is_empty() {
        "exclusive"
    } else {
        l.track.as_str()
    };
    let mut parts = vec![
        format!("holder={}", dash_if_empty(&l.holder)),
        format!("token=#{}", l.fencing_token),
        format!("track={track}"),
        format!("expires={}", dash_if_empty(&l.expires_at)),
    ];
    if !l.work.is_empty() {
        parts.push(format!("work={}", l.work));
    }
    if !l.node.is_empty() {
        parts.push(format!("node={}", l.node));
    }
    if !l.job_id.is_empty() {
        parts.push(format!("job={}", l.job_id));
    }
    parts.join("  |  ")
}

pub fn render_family_detail(detail: &FamilyDetailOut) -> String {
    let f = &detail.family;
    let mut out = String::new();
    out.push_str(&format!(
        "{} [{}] — {}\n",
        f.name.bold(),
        f.id,
        f.tagline
    ));
    if !f.description.is_empty() {
        out.push_str(&format!("{}\n", f.description));
    }
    out.push_str(&format!(
        "Visibility: {}  |  Category: {}  |  Experiments: {}  |  Runs: {}  |  Updates: {}\n\n",
        detail.visibility,
        dash_if_empty(&f.category),
        detail.experiments_count,
        detail.recent_runs.len(),
        detail.recent_updates.len()
    ));
    let rows: Vec<Vec<String>> = f
        .generations
        .iter()
        .map(|g| {
            let fmts = if g.formats.is_empty() {
                "-".to_string()
            } else {
                let list: Vec<&str> = g.formats.iter().map(|fv| fv.format.as_str()).collect();
                truncate(&list.join(", "), 24)
            };
            let blockers = if g.blockers.is_empty() {
                "none".to_string()
            } else {
                truncate(&g.blockers.join("; "), 28)
            };
            vec![
                g.id.clone(),
                g.name.clone(),
                g.stage.clone(),
                gate_badge(g),
                truncate(&lease_badge(g), 22),
                fmts,
                blockers,
            ]
        })
        .collect();
    out.push_str(&render_table(
        &[
            "GEN",
            "NAME",
            "STAGE",
            "12/12 GATES",
            "LEASE",
            "FORMATS",
            "BLOCKERS",
        ],
        &rows,
    ));
    out
}

pub fn render_generation_detail(detail: &GenerationDetailOut) -> String {
    let g = &detail.generation;
    let mut out = String::new();
    out.push_str(&format!(
        "{} ({}/{}) — stage={} visibility={} sha256={}\n",
        g.title.bold(),
        detail.species,
        g.id,
        g.stage,
        g.visibility,
        if g.sha256_verified { "verified" } else { "pending" }
    ));
    out.push_str(&format!(
        "  Architecture: {}  |  Params: {}  |  Owner: {}  |  License: {}\n",
        dash_if_empty(&g.architecture),
        dash_if_empty(&g.params_summary),
        dash_if_empty(&g.owner),
        dash_if_empty(&g.license)
    ));
    out.push_str(&format!(
        "  Gates ({}): {}  |  Next: {}\n",
        dash_if_empty(&g.gate.program),
        gate_badge(g),
        dash_if_empty(&g.next_milestone)
    ));
    if let Some(l) = &g.lease {
        out.push_str(&format!("  Active Lease: {}\n", format_lease_line(l)));
    }
    for l in &g.leases {
        if g.lease
            .as_ref()
            .is_some_and(|primary| primary.fencing_token == l.fencing_token && primary.track == l.track)
        {
            continue;
        }
        out.push_str(&format!("  Track Lease:  {}\n", format_lease_line(l)));
    }
    if !g.summary.is_empty() {
        out.push_str(&format!("  Summary: {}\n", g.summary));
    }
    if !g.blockers.is_empty() {
        out.push_str("  Blockers:\n");
        for b in &g.blockers {
            out.push_str(&format!("    - {b}\n"));
        }
    }
    if !g.formats.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = g
            .formats
            .iter()
            .map(|fv| {
                vec![
                    fv.name.clone(),
                    fv.format.clone(),
                    dash_if_empty(&fv.precision),
                    dash_if_empty(&fv.size),
                    fv.status.clone(),
                    if fv.sha256_ready { "yes" } else { "no" }.to_string(),
                    dash_if_empty(&fv.hf_repo),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["VARIANT", "FORMAT", "PREC", "SIZE", "STATUS", "SHA256", "HF REPO"],
            &rows,
        ));
    }
    if !detail.recent_updates.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = detail
            .recent_updates
            .iter()
            .take(10)
            .map(|u| {
                vec![
                    truncate(&u.created_at, 19),
                    u.kind.clone(),
                    u.actor.clone(),
                    truncate(&u.title, 48),
                ]
            })
            .collect();
        out.push_str(&render_table(&["AT", "KIND", "ACTOR", "UPDATE"], &rows));
    }
    out
}

pub fn render_updates(updates: &UpdatesOut) -> String {
    if updates.data.is_empty() {
        return format!("No status updates (visibility={}).\n", updates.visibility);
    }
    let rows: Vec<Vec<String>> = updates
        .data
        .iter()
        .map(|u| {
            vec![
                truncate(&u.created_at, 19),
                format!("{}/{}", u.species, u.generation),
                u.kind.clone(),
                dash_if_empty(&u.actor),
                truncate(&u.title, 52),
            ]
        })
        .collect();
    render_table(&["AT", "TARGET", "KIND", "ACTOR", "TITLE"], &rows)
}

pub fn render_post_update(out: &PostUpdateOut) -> String {
    let u = &out.update;
    format!(
        "Posted {} update {} on {}/{}: {} (visibility={}, actor={})\n",
        u.kind, u.id, u.species, u.generation, u.title, u.visibility, u.actor
    )
}

pub fn render_models(models: &ModelsOut) -> String {
    if models.data.is_empty() {
        return format!("No models found (visibility={}).\n", models.visibility);
    }
    let rows: Vec<Vec<String>> = models
        .data
        .iter()
        .map(|m| {
            vec![
                m.id.clone(),
                m.family.clone(),
                m.status.clone(),
                dash_if_empty(&m.tier),
                m.benchmarks.len().to_string(),
                m.recent_runs.len().to_string(),
            ]
        })
        .collect();
    render_table(
        &["ID", "FAMILY", "STATUS", "TIER", "BENCHMARKS", "RUNS"],
        &rows,
    )
}

pub fn render_model_detail(detail: &ModelDetailOut) -> String {
    let m = &detail.model;
    let mut out = String::new();
    out.push_str(&format!(
        "{} ({}) — family={} status={} certified={} visibility={}\n",
        m.name.bold(),
        m.id,
        m.family,
        m.status,
        m.certified,
        detail.visibility
    ));
    out.push_str(&format!(
        "  Architecture: {}  |  Context: {}  |  License: {}\n",
        dash_if_empty(&m.architecture),
        m.context_length,
        dash_if_empty(&m.license)
    ));
    if let Some(gs) = &m.gates_summary {
        out.push_str(&format!(
            "  Gates: master {}/{}  |  quant {}/{}  |  formats certified {}/{}  |  paired={}\n",
            gs.master_passed,
            gs.master_total,
            gs.quant_passed,
            gs.quant_total,
            gs.formats_certified,
            gs.formats_total,
            gs.paired_certified
        ));
    }
    if !m.hf_repos.is_empty() {
        out.push_str(&format!("  HF Repos: {}\n", m.hf_repos.join(", ")));
    }
    if !m.blockers.is_empty() {
        out.push_str(&format!("  Blockers: {}\n", m.blockers.join("; ")));
    }
    if !m.formats.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = m
            .formats
            .iter()
            .map(|f| {
                vec![
                    dash_if_empty(&f.format),
                    dash_if_empty(&f.role),
                    format!("{}/{}", f.gates_passed, f.gates_total),
                    if f.certified { "yes" } else { "no" }.to_string(),
                    truncate(&dash_if_empty(&f.checkpoint_sha256), 14),
                    dash_if_empty(&f.hf_repo),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["FORMAT", "ROLE", "GATES", "CERTIFIED", "SHA256", "HF REPO"],
            &rows,
        ));
    }
    if !m.benchmarks.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = m
            .benchmarks
            .iter()
            .map(|(k, b)| {
                vec![
                    k.clone(),
                    format!("{:.2} {}", b.score, b.unit),
                    b.metric.clone(),
                    if b.verified { "yes" } else { "no" }.to_string(),
                    dash_if_empty(&b.run_id),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["BENCHMARK", "SCORE", "METRIC", "VERIFIED", "RUN"],
            &rows,
        ));
    }
    out
}

pub fn render_runs(runs: &RunsOut) -> String {
    if runs.data.is_empty() {
        return format!("No runs found (visibility={}).\n", runs.visibility);
    }
    let rows: Vec<Vec<String>> = runs
        .data
        .iter()
        .map(|r| {
            vec![
                r.id.clone(),
                r.model.clone(),
                dash_if_empty(&r.study),
                r.benchmark.clone(),
                r.outcome.clone(),
                r.completion.clone(),
            ]
        })
        .collect();
    let mut out = render_table(
        &["ID", "MODEL", "STUDY", "BENCHMARK", "OUTCOME", "COMPLETION"],
        &rows,
    );
    if !runs.next_cursor.is_empty() {
        out.push_str(&format!("Next cursor: {}\n", runs.next_cursor));
    }
    out
}

pub fn render_datasets(ds: &DatasetsOut) -> String {
    if ds.data.is_empty() {
        return format!("No datasets found (visibility={}).\n", ds.visibility);
    }
    let rows: Vec<Vec<String>> = ds
        .data
        .iter()
        .map(|d| {
            vec![
                d.id.clone(),
                truncate(&d.name, 34),
                d.domain.clone(),
                d.item_count.to_string(),
                d.decontamination_status.clone(),
                d.visibility.clone(),
            ]
        })
        .collect();
    render_table(
        &["ID", "NAME", "DOMAIN", "ITEMS", "DECONTAM", "VISIBILITY"],
        &rows,
    )
}

pub fn render_commons(commons: &CommonsOut) -> String {
    if commons.data.is_empty() {
        return format!("No commons artifacts found (visibility={}).\n", commons.visibility);
    }
    let rows: Vec<Vec<String>> = commons
        .data
        .iter()
        .map(|a| {
            vec![
                a.id.clone(),
                a.kind.clone(),
                truncate(&a.name, 32),
                a.scope.clone(),
                a.verification_status.clone(),
                a.creator.clone(),
            ]
        })
        .collect();
    render_table(
        &["ID", "KIND", "NAME", "SCOPE", "VERIFICATION", "CREATOR"],
        &rows,
    )
}

pub fn render_commons_artifact(a: &CommonsArtifact) -> String {
    format!(
        "{} ({}) — kind={} scope={} verification={}\n  Creator: {}  |  Models: {}  |  Privacy: {}\n  {}\n",
        a.name.bold(),
        a.id,
        a.kind,
        a.scope,
        a.verification_status,
        a.creator,
        if a.compatible_models.is_empty() {
            "-".to_string()
        } else {
            a.compatible_models.join(", ")
        },
        a.privacy_guarantee,
        a.description
    )
}

pub fn render_memory_banks(banks: &MemoryBanksOut) -> String {
    if banks.data.is_empty() {
        return format!("No memory banks found (visibility={}).\n", banks.visibility);
    }
    let rows: Vec<Vec<String>> = banks
        .data
        .iter()
        .map(|b| {
            vec![
                b.id.clone(),
                truncate(&b.name, 30),
                b.kind.clone(),
                b.scope.clone(),
                b.entry_count.to_string(),
                if b.verified { "yes" } else { "no" }.to_string(),
            ]
        })
        .collect();
    render_table(
        &["ID", "NAME", "KIND", "SCOPE", "ENTRIES", "VERIFIED"],
        &rows,
    )
}

pub fn render_memory_bank(b: &MemoryBank) -> String {
    format!(
        "{} ({}) — kind={} scope={} entries={} verified={}\n  Schema: {}  |  Models: {}  |  Privacy: {}\n  {}\n",
        b.name.bold(),
        b.id,
        b.kind,
        b.scope,
        b.entry_count,
        b.verified,
        dash_if_empty(&b.schema_version),
        if b.compatible_models.is_empty() {
            "-".to_string()
        } else {
            b.compatible_models.join(", ")
        },
        b.privacy_guarantee,
        b.description
    )
}

pub fn render_federated(fed: &FederatedOut) -> String {
    let mut out = format!(
        "{} — mode={} rounds={} visibility={}\n  Aggregation: {} (verified={}, rejected={}, pending={})\n  Governance: {}\n",
        "Federated DSO Training".bold(),
        fed.mode,
        fed.total_rounds,
        fed.visibility,
        dash_if_empty(&fed.aggregation.algorithm),
        fed.aggregation.verified_receipts,
        fed.aggregation.rejected_receipts,
        fed.aggregation.pending_receipts,
        fed.governance_url
    );
    if !fed.specifications.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = fed
            .specifications
            .iter()
            .map(|s| vec![s.id.clone(), truncate(&s.title, 40), s.url.clone()])
            .collect();
        out.push_str(&render_table(&["SPEC", "TITLE", "URL"], &rows));
    }
    out
}

pub fn render_chain(chain: &ChainOut) -> String {
    let mut out = format!(
        "{} — status={} cached={}\n",
        "Zoo & Hanzo Chain State".bold(),
        chain.status,
        chain.cached
    );
    if let Some(z) = &chain.zoo_mainnet {
        out.push_str(&format!(
            "  Zoo Mainnet (chain_id={}): height={} quorum={} ({}/{} peers)\n",
            z.chain_id, z.height, z.has_quorum, z.peers_connected, z.peers_expected
        ));
    }
    if let Some(h) = &chain.hanzo_mainnet {
        out.push_str(&format!(
            "  Hanzo Mainnet (chain_id={}): height={} quorum={} ({}/{} peers)\n",
            h.chain_id, h.height, h.has_quorum, h.peers_connected, h.peers_expected
        ));
    }
    if let Some(q) = &chain.qchain {
        out.push_str(&format!(
            "  Q-Chain: height={} epoch={}\n",
            q.height, q.epoch
        ));
    }
    if let Some(qs) = &chain.quasar {
        out.push_str(&format!(
            "  Quasar: height={} quorum={} alive={}/{} root={}\n",
            qs.height,
            qs.has_quorum,
            qs.committee_members_alive,
            qs.quorum_threshold,
            dash_if_empty(&qs.state_root)
        ));
    }
    if !chain.poai_anchors.is_empty() {
        out.push_str(&format!("  PoAI Anchors: {}\n", chain.poai_anchors.len()));
    }
    out
}

pub fn render_health(health: &HealthOut) -> String {
    let rows = vec![
        vec![
            "research".to_string(),
            health.upstreams.research.status.clone(),
            format!("{}ms", health.upstreams.research.latency_ms),
            dash_if_empty(&health.upstreams.research.detail),
        ],
        vec![
            "models".to_string(),
            health.upstreams.models.status.clone(),
            format!("{}ms", health.upstreams.models.latency_ms),
            dash_if_empty(&health.upstreams.models.detail),
        ],
        vec![
            "chain".to_string(),
            health.upstreams.chain.status.clone(),
            format!("{}ms", health.upstreams.chain.latency_ms),
            dash_if_empty(&health.upstreams.chain.detail),
        ],
    ];
    format!(
        "Zoo Health: ok={} subsystem={}\n\n{}",
        health.ok,
        health.subsystem,
        render_table(&["UPSTREAM", "STATUS", "LATENCY", "DETAIL"], &rows)
    )
}

pub fn render_lease(out: &LeaseOut) -> String {
    if let Some(l) = &out.lease {
        let action = if out.released {
            "Released lease"
        } else {
            "Lease active"
        };
        return format!(
            "{} on {}/{}: {}\n",
            action.bold(),
            dash_if_empty(&l.species),
            dash_if_empty(&l.generation),
            format_lease_line(l)
        );
    }
    if out.released {
        return format!(
            "Lease released (ok={}, token=#{})\n",
            out.ok, out.fencing_token
        );
    }
    format!("Lease ok={} token=#{}\n", out.ok, out.fencing_token)
}

fn check_cell(a: &ReleaseAuditRecord, keys: &[&str]) -> String {
    for key in keys {
        if let Some(v) = a.checks.get(*key) {
            return match v {
                Value::String(s) if !s.trim().is_empty() => truncate(s.trim(), 12),
                Value::Bool(b) => if *b { "PASS" } else { "FAIL" }.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Object(obj) => obj
                    .get("status")
                    .or_else(|| obj.get("result"))
                    .and_then(Value::as_str)
                    .map(|s| truncate(s, 12))
                    .unwrap_or_else(|| "set".to_string()),
                _ => "-".to_string(),
            };
        }
    }
    "-".to_string()
}

fn format_perf(a: &ReleaseAuditRecord) -> String {
    match (a.decode_tok_s, a.peak_vram_gib) {
        (Some(tps), Some(vram)) => format!("{tps:.1}t/s {vram:.1}G"),
        (Some(tps), None) => format!("{tps:.1}t/s"),
        (None, Some(vram)) => format!("{vram:.1}G"),
        (None, None) => check_cell(a, &["perf", "speed"]),
    }
}

fn format_hf_sha(a: &ReleaseAuditRecord) -> String {
    let digest = if !a.hf_sha256.is_empty() {
        &a.hf_sha256
    } else {
        &a.sha256
    };
    let short: String = digest.chars().take(10).collect();
    match a.hf_match {
        Some(true) => format!("{short} OK"),
        Some(false) => format!("{short} DIFF"),
        None if !short.is_empty() => short,
        None => "-".to_string(),
    }
}

pub fn render_release_index(idx: &ReleaseIndexOut) -> String {
    let mut out = format!(
        "{} ({} weights, {} confirmed, {} HF matched, visibility={})\n\n",
        "Release Audit Matrix".bold(),
        idx.total,
        idx.summary.confirmed,
        idx.summary.hf_matched,
        idx.visibility
    );
    if idx.data.is_empty() {
        out.push_str("No release audits recorded.\n");
        return out;
    }
    let rows: Vec<Vec<String>> = idx
        .data
        .iter()
        .map(|a| {
            let repo = if !a.hf_repo.is_empty() {
                a.hf_repo.clone()
            } else {
                a.artifact
                    .split_once(':')
                    .map(|(_, r)| r.to_string())
                    .unwrap_or_else(|| a.artifact.clone())
            };
            let fmt = if !a.format.is_empty() {
                a.format.clone()
            } else {
                a.artifact
                    .split_once(':')
                    .map(|(f, _)| f.to_string())
                    .unwrap_or_else(|| "-".to_string())
            };
            let bench = {
                let c = check_cell(a, &["bench", "benchmark", "eval"]);
                if c != "-" {
                    c
                } else if a.gates_total > 0 {
                    format!("{}/{}", a.gates_passed, a.gates_total)
                } else {
                    "-".to_string()
                }
            };
            let confirmed = if a.confirmed {
                if a.confirmed_by.is_empty() {
                    "YES".to_string()
                } else {
                    format!("YES ({})", truncate(&a.confirmed_by, 12))
                }
            } else {
                "no".to_string()
            };
            vec![
                format!("{}/{}", a.species, a.generation),
                truncate(&repo, 30),
                truncate(&fmt, 14),
                check_cell(a, &["identity", "gate3_identity"]),
                check_cell(a, &["propaganda", "gate2_propaganda"]),
                check_cell(a, &["privacy", "gate4_privacy"]),
                check_cell(a, &["safety", "alignment"]),
                bench,
                format_perf(a),
                format_hf_sha(a),
                confirmed,
            ]
        })
        .collect();
    out.push_str(&render_table(
        &[
            "SPECIES/GEN",
            "REPO",
            "FORMAT",
            "IDENTITY",
            "PROPAGANDA",
            "PRIVACY",
            "SAFETY",
            "BENCH",
            "PERF",
            "HF SHA",
            "CONFIRMED",
        ],
        &rows,
    ));
    out
}

pub fn render_audit(out: &AuditOut) -> String {
    let a = &out.audit;
    let status = if a.confirmed { "CONFIRMED" } else { "recorded" };
    format!(
        "Audit {status} for {}/{} artifact={} sha256={} gates={}/{} perf={} hf={}\n",
        a.species,
        a.generation,
        dash_if_empty(&a.artifact),
        truncate(&a.sha256, 16),
        a.gates_passed,
        a.gates_total,
        format_perf(a),
        format_hf_sha(a)
    )
}

pub fn render_zap_event(ev: &ZooZapEvent, as_json: bool) -> String {
    if as_json {
        return serde_json::to_string(ev).unwrap_or_else(|_| ev.raw_payload.clone());
    }
    let seq_part = format!(" #{}", ev.seq);
    let sp = if !ev.species.is_empty() {
        ev.species.as_str()
    } else if !ev.family.is_empty() {
        ev.family.as_str()
    } else {
        ev.data["species"]
            .as_str()
            .or_else(|| ev.data["family"].as_str())
            .unwrap_or("-")
    };
    let gen = if !ev.generation.is_empty() {
        ev.generation.as_str()
    } else {
        ev.data["generation"]
            .as_str()
            .or_else(|| ev.data["id"].as_str())
            .unwrap_or("-")
    };
    match ev.event.as_str() {
        "snapshot" => {
            let vis = ev.data["visibility"].as_str().unwrap_or(&ev.visibility);
            let fam_count = ev.data["families"].as_array().map(Vec::len).unwrap_or(0);
            let upd_count = ev.data["updates"].as_array().map(Vec::len).unwrap_or(0);
            format!("[snapshot{seq_part}] visibility={vis} species={fam_count} updates={upd_count}")
        }
        "generation_updated" => {
            let stage = ev.data["stage"].as_str().unwrap_or("-");
            let bf16 = ev.data["gate"]["bf16_gates_passed"].as_i64().unwrap_or(0);
            let quant = ev.data["gate"]["quant_gates_passed"].as_i64().unwrap_or(0);
            let total = ev.data["gate"]["gate_total"].as_i64().unwrap_or(12);
            format!(
                "[generation_updated{seq_part}] {sp}/{gen} stage={stage} gates=BF16:{bf16}/{total},Q:{quant}/{total}"
            )
        }
        "status_update" | "update_posted" => {
            let kind = ev.data["kind"].as_str().unwrap_or("note");
            let title = ev.data["title"].as_str().unwrap_or("");
            format!("[{}{seq_part}] {sp}/{gen} ({kind}) {title}", ev.event)
        }
        "lease_claimed" | "lease_renewed" | "lease_released" => {
            let holder = ev.data["holder"].as_str().unwrap_or("-");
            let token = ev.data["fencing_token"].as_u64().unwrap_or(0);
            let track = ev.data["track"].as_str().unwrap_or("");
            let track_part = if track.is_empty() {
                String::new()
            } else {
                format!(" track={track}")
            };
            format!("[{}{seq_part}] {sp}/{gen} holder={holder} token=#{token}{track_part}", ev.event)
        }
        "audit_updated" | "audit_confirmed" => {
            let artifact = ev.data["artifact"].as_str().unwrap_or("-");
            let confirmed = ev.data["confirmed"].as_bool().unwrap_or(false);
            format!("[{}{seq_part}] {sp}/{gen} artifact={artifact} confirmed={confirmed}", ev.event)
        }
        other => format!("[{other}{seq_part}] {}", ev.raw_payload),
    }
}
