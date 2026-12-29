//! Clean human-readable renderers for Open Intelligence `/v1/zoo/*` views:
//! `status`, `generations`, `lineage`, `artifacts`, `gates`, `fleet`,
//! `updates post`, generic Open Intelligence collections/details, and SSE `watch`.

use colored::*;
use hanzo_client::zoo_types::{
    FrontierGenerationDetailOut, ModelDetailOut, ZooFleetOut, ZooGenerationSummary,
    ZooGenerationsOut, ZooHomeOut, ZooLineageView, ZooSseEvent, ZooUpdateEntry,
};
use serde_json::{Map, Value};

use crate::commands::zoo_render::{dash_if_empty, render_table, truncate};

pub fn render_status(home: &ZooHomeOut) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} (visibility={})\n",
        "Zoo Open Intelligence Status".bold(),
        dash_if_empty(&home.visibility)
    ));
    if !home.generated_at.is_empty() {
        out.push_str(&format!("  Generated:   {}\n", home.generated_at));
    }
    if !home.gate_policy.is_empty() {
        out.push_str(&format!(
            "  Gate Policy: {} ({} live gate specs)\n",
            home.gate_policy,
            home.gate_specs.len()
        ));
    }
    out.push_str(&format!(
        "  KPIs:        {} core models ({} gens, {} dual-certified) | {} specialists ({} families) | {} species | {} blockers | {} active jobs\n",
        home.kpis.core_models_total,
        home.kpis.core_generations,
        home.kpis.dual_format_certified,
        home.kpis.specialist_models_total,
        home.kpis.specialist_families,
        home.kpis.global_species_total,
        home.kpis.open_blockers,
        home.kpis.active_jobs
    ));
    if !home.gpu.status.is_empty() || home.gpu.active_jobs > 0 || home.gpu.queued_jobs > 0 {
        let hw = if home.gpu.hardware_classes.is_empty() {
            "-".to_string()
        } else {
            home.gpu.hardware_classes.join(", ")
        };
        out.push_str(&format!(
            "  GPU Fleet:   {} (active={}, queued={}, classes={})\n",
            dash_if_empty(&home.gpu.status),
            home.gpu.active_jobs,
            home.gpu.queued_jobs,
            truncate(&hw, 48)
        ));
    }
    if !home.realtime.protocol.is_empty() {
        out.push_str(&format!(
            "  Realtime:    {} ({}, {})\n",
            home.realtime.protocol,
            dash_if_empty(&home.realtime.endpoint),
            dash_if_empty(&home.realtime.ws_endpoint)
        ));
    }
    if !home.generations.is_empty() {
        out.push('\n');
        out.push_str(&render_generation_summaries("CORE GEN", &home.generations));
    }
    if !home.specialists.is_empty() {
        out.push('\n');
        out.push_str(&render_generation_summaries("SPECIALIST", &home.specialists));
    }
    if !home.recent_updates.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = home
            .recent_updates
            .iter()
            .take(8)
            .map(|u| {
                let target = if !u.model_slug.is_empty() {
                    u.model_slug.clone()
                } else {
                    dash_if_empty(&u.family)
                };
                vec![
                    truncate(&u.created_at, 19),
                    target,
                    dash_if_empty(&u.kind),
                    dash_if_empty(&u.actor),
                    truncate(&u.title, 48),
                ]
            })
            .collect();
        out.push_str(&render_table(&["AT", "TARGET", "KIND", "ACTOR", "UPDATE"], &rows));
    }
    out
}

fn render_generation_summaries(first_col: &str, items: &[ZooGenerationSummary]) -> String {
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|g| {
            let gates = if g.gates_total > 0 {
                format!("{}/{}", g.gates_passed, g.gates_total)
            } else {
                "-".to_string()
            };
            vec![
                g.id.clone(),
                g.name.clone(),
                dash_if_empty(&g.status),
                format!("{}/{}", g.models_certified, g.models_total),
                format!("{}/{}", g.formats_passed, g.formats_total),
                gates,
                g.open_blockers.to_string(),
                truncate(&dash_if_empty(&g.availability), 28),
            ]
        })
        .collect();
    render_table(
        &[
            first_col,
            "NAME",
            "STATUS",
            "CERT/MODELS",
            "FORMATS",
            "GATES",
            "BLOCKERS",
            "AVAILABILITY",
        ],
        &rows,
    )
}

pub fn render_generations(gens: &ZooGenerationsOut) -> String {
    let mut out = format!(
        "{} ({} total, visibility={})\n",
        "Zoo Model Generations".bold(),
        gens.total,
        dash_if_empty(&gens.visibility)
    );
    if !gens.core.is_empty() {
        out.push('\n');
        out.push_str(&render_generation_summaries("CORE GEN", &gens.core));
    }
    if !gens.specialists.is_empty() {
        out.push('\n');
        out.push_str(&render_generation_summaries("SPECIALIST", &gens.specialists));
    }
    if gens.core.is_empty() && gens.specialists.is_empty() {
        out.push_str("No generations reported.\n");
    }
    out
}

pub fn render_frontier_generation(detail: &FrontierGenerationDetailOut) -> String {
    let g = &detail.generation;
    let mut out = format!(
        "{} ({}) — kind={} status={} visibility={}\n",
        g.name.bold(),
        g.id,
        dash_if_empty(&g.kind),
        dash_if_empty(&g.status),
        dash_if_empty(&detail.visibility)
    );
    if !g.description.is_empty() {
        out.push_str(&format!("  {}\n", g.description));
    }
    out.push_str(&format!(
        "  Models: {}/{} certified  |  Formats: {}/{} passed  |  Gates: {}/{}  |  Blockers: {}\n",
        g.models_certified,
        g.models_total,
        g.formats_passed,
        g.formats_total,
        g.gates_passed,
        g.gates_total,
        g.open_blockers
    ));
    if !detail.models.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = detail
            .models
            .iter()
            .map(|m| {
                let cert = if m.certified { "CERT" } else { "pending" };
                vec![
                    m.id.clone(),
                    truncate(&m.name, 34),
                    dash_if_empty(&m.status),
                    cert.to_string(),
                    m.formats.len().to_string(),
                    m.blockers.len().to_string(),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["MODEL", "NAME", "STATUS", "CERTIFIED", "FORMATS", "BLOCKERS"],
            &rows,
        ));
    }
    if !detail.updates.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = detail
            .updates
            .iter()
            .take(10)
            .map(|u| {
                vec![
                    truncate(&u.created_at, 19),
                    dash_if_empty(&u.kind),
                    dash_if_empty(&u.actor),
                    truncate(&u.title, 48),
                ]
            })
            .collect();
        out.push_str(&render_table(&["AT", "KIND", "ACTOR", "UPDATE"], &rows));
    }
    out
}

pub fn render_lineage(view: &ZooLineageView) -> String {
    let s = &view.specimen;
    let mut out = format!(
        "{} ({}) — family={} status={} relation={} visibility={}\n",
        s.name.bold(),
        s.id,
        dash_if_empty(&s.family),
        dash_if_empty(&s.status),
        dash_if_empty(&s.derivation_relation),
        dash_if_empty(&s.visibility)
    );
    out.push_str(&format!(
        "  Architecture: {}  |  Params: {}  |  License: {} (compatible={}, derivation_allowed={})\n",
        dash_if_empty(&s.architecture),
        dash_if_empty(&s.parameter_label),
        dash_if_empty(&s.license),
        s.lineage_policy.license_compatible,
        s.lineage_policy.derivation_allowed
    ));
    if !s.weights.uri.is_empty() || !s.weights.format.is_empty() || !s.weights.artifact_sha256.is_empty()
    {
        out.push_str(&format!(
            "  Weights: format={} precision={} sha256={} uri={}\n",
            dash_if_empty(&s.weights.format),
            dash_if_empty(&s.weights.precision),
            truncate(&dash_if_empty(&s.weights.artifact_sha256), 16),
            dash_if_empty(&s.weights.uri)
        ));
    }
    if let Some(anc) = &view.ancestors {
        let total = anc.total.max(anc.ancestors.len());
        out.push_str(&format!(
            "\nAncestors ({total} total, max_depth={}):\n",
            anc.max_depth
        ));
        if anc.ancestors.is_empty() {
            out.push_str("  None.\n");
        } else {
            let rows: Vec<Vec<String>> = anc
                .ancestors
                .iter()
                .map(|a| {
                    vec![
                        a.depth.to_string(),
                        a.id.clone(),
                        dash_if_empty(&a.kind),
                        dash_if_empty(&a.relation),
                        dash_if_empty(&a.family),
                        truncate(&a.direct_parent_of.join(", "), 32),
                    ]
                })
                .collect();
            out.push_str(&render_table(
                &["DEPTH", "ANCESTOR", "KIND", "RELATION", "FAMILY", "PARENT OF"],
                &rows,
            ));
        }
    }
    if let Some(desc) = &view.descendants {
        let total = desc.total.max(desc.descendants.len());
        out.push_str(&format!("\nDescendants ({total} total):\n"));
        if desc.descendants.is_empty() {
            out.push_str("  None.\n");
        } else {
            let rows: Vec<Vec<String>> = desc
                .descendants
                .iter()
                .map(|d| {
                    vec![
                        d.depth.to_string(),
                        d.id.clone(),
                        dash_if_empty(&d.relation),
                        dash_if_empty(&d.parent_id),
                        dash_if_empty(&d.family),
                        dash_if_empty(&d.license),
                    ]
                })
                .collect();
            out.push_str(&render_table(
                &["DEPTH", "DESCENDANT", "RELATION", "PARENT", "FAMILY", "LICENSE"],
                &rows,
            ));
        }
    }
    out
}

pub fn render_model_gates(detail: &ModelDetailOut, format_filter: Option<&str>) -> String {
    let m = &detail.model;
    let mut out = format!(
        "{} ({}) — status={} certified={} visibility={}\n",
        "Model Certification Gates".bold(),
        m.id,
        dash_if_empty(&m.status),
        m.certified,
        dash_if_empty(&detail.visibility)
    );
    if let Some(prov) = &detail.provenance {
        if !prov.gate_policy.is_empty() {
            out.push_str(&format!("  Policy:  {}\n", prov.gate_policy));
        }
    }
    if let Some(gs) = &m.gates_summary {
        out.push_str(&format!(
            "  Summary: master {}/{}  |  quant {}/{}  |  formats certified {}/{}  |  paired_certified={}\n",
            gs.master_passed,
            gs.master_total,
            gs.quant_passed,
            gs.quant_total,
            gs.formats_certified,
            gs.formats_total,
            gs.paired_certified
        ));
    }

    let filter = format_filter.map(str::trim).filter(|s| !s.is_empty());
    let formats: Vec<_> = m
        .formats
        .iter()
        .filter(|f| {
            filter.is_none_or(|want| {
                f.format.eq_ignore_ascii_case(want) || f.label.eq_ignore_ascii_case(want)
            })
        })
        .collect();

    if formats.is_empty() {
        out.push_str("  No live format gate records returned by /v1/zoo.\n");
        return out;
    }

    for fmt in formats {
        out.push_str(&format!(
            "\nFormat: {} [role={} certified={} passed={}/{} sha256={} repo={}]\n",
            dash_if_empty(&fmt.format).bold(),
            dash_if_empty(&fmt.role),
            fmt.certified,
            fmt.gates_passed,
            fmt.gates_total,
            truncate(&dash_if_empty(&fmt.checkpoint_sha256), 16),
            dash_if_empty(&fmt.hf_repo)
        ));
        if fmt.gates.is_empty() {
            out.push_str("  (no per-gate checks recorded yet)\n");
            continue;
        }
        let rows: Vec<Vec<String>> = fmt
            .gates
            .iter()
            .map(|g| {
                let score = g
                    .score
                    .map(|v| format!("{v:.3}"))
                    .unwrap_or_else(|| "-".to_string());
                vec![
                    dash_if_empty(&g.gate),
                    dash_if_empty(&g.name),
                    dash_if_empty(&g.status),
                    score,
                    truncate(&dash_if_empty(&g.receipt_ref), 28),
                    truncate(&dash_if_empty(&g.detail), 36),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["GATE", "NAME", "STATUS", "SCORE", "RECEIPT", "DETAIL"],
            &rows,
        ));
    }
    out
}

pub fn render_fleet(fleet: &ZooFleetOut) -> String {
    let mut out = format!(
        "{} (org={} visibility={})\n",
        "Zoo Autonomous Science Fleet".bold(),
        dash_if_empty(&fleet.org),
        dash_if_empty(&fleet.visibility)
    );
    out.push_str(&format!(
        "  Active Agents: {}  |  Stale: {}  |  Idle Machines: {}  |  Active Models: {}  |  Alerts: {}\n",
        fleet.summary.active_agents,
        fleet.summary.stale_agents,
        fleet.summary.idle_machines,
        fleet.summary.active_models,
        fleet.summary.alerts_count
    ));
    if !fleet.agents.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = fleet
            .agents
            .iter()
            .map(|a| {
                let step = if a.step_total > 0 {
                    format!("{}/{}", a.step_current, a.step_total)
                } else {
                    "-".to_string()
                };
                vec![
                    a.agent_id.clone(),
                    dash_if_empty(&a.machine_id),
                    dash_if_empty(&a.target_model),
                    dash_if_empty(&a.phase),
                    step,
                    dash_if_empty(&a.status),
                    truncate(&dash_if_empty(&a.last_metric), 28),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["AGENT", "MACHINE", "MODEL", "PHASE", "STEP", "STATUS", "METRIC"],
            &rows,
        ));
    } else {
        out.push_str("\nNo active fleet agents.\n");
    }
    if !fleet.alerts.is_empty() {
        out.push('\n');
        let rows: Vec<Vec<String>> = fleet
            .alerts
            .iter()
            .map(|al| {
                vec![
                    dash_if_empty(&al.severity),
                    dash_if_empty(&al.kind),
                    dash_if_empty(&al.target_model),
                    truncate(&al.message, 56),
                ]
            })
            .collect();
        out.push_str(&render_table(
            &["SEVERITY", "ALERT", "MODEL", "MESSAGE"],
            &rows,
        ));
    }
    out
}

pub fn render_zoo_update_entry(u: &ZooUpdateEntry) -> String {
    let target = if !u.model_slug.is_empty() {
        u.model_slug.as_str()
    } else if !u.family.is_empty() {
        u.family.as_str()
    } else {
        "zoo"
    };
    format!(
        "Posted {} update {} on {target}: {} (visibility={}, actor={})\n",
        dash_if_empty(&u.kind),
        dash_if_empty(&u.id),
        u.title,
        dash_if_empty(&u.visibility),
        dash_if_empty(&u.actor)
    )
}

pub fn render_sse_event(ev: &ZooSseEvent, as_json: bool) -> String {
    if as_json {
        return serde_json::to_string(ev).unwrap_or_else(|_| ev.raw_data.clone());
    }
    let id_part = if ev.id.is_empty() {
        String::new()
    } else {
        format!(" #{}", ev.id)
    };
    if let Some(obj) = ev.data.as_object() {
        let target = first_str(obj, &["model_slug", "model", "species", "family", "id"]);
        let summary = first_str(obj, &["title", "message", "status", "detail"]);
        if !target.is_empty() || !summary.is_empty() {
            return format!(
                "[{}{id_part}] {} {}",
                ev.event,
                dash_if_empty(&target),
                summary
            )
            .trim_end()
            .to_string();
        }
    }
    format!("[{}{id_part}] {}", ev.event, ev.raw_data)
}

/// Generic clean human-readable table / detail renderer for Open Intelligence
/// `/v1/zoo/*` JSON envelopes (`hypotheses`, `experiments`, `evaluations`,
/// `benchmarks`, `papers`, `network`, `contributions`, `verifications`,
/// `rewards`, `releases`, `receipts`, `artifacts`).
pub fn render_resource_value(title: &str, val: &Value) -> String {
    let mut out = String::new();
    let vis = val
        .get("visibility")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if let Some(items) = extract_items(val) {
        let total = val
            .get("total")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(items.len());
        if vis.is_empty() {
            out.push_str(&format!("{} ({} total)\n", title.bold(), total));
        } else {
            out.push_str(&format!(
                "{} ({} total, visibility={})\n",
                title.bold(),
                total,
                vis
            ));
        }
        if items.is_empty() {
            out.push_str("No records found.\n");
            return out;
        }
        out.push('\n');
        out.push_str(&render_json_items_table(items));
        if let Some(cursor) = val
            .get("next_cursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("Next cursor: {cursor}\n"));
        }
        return out;
    }

    // Single object / detail record.
    out.push_str(&format!("{}\n", title.bold()));
    if let Some(obj) = val.as_object() {
        let mut scalar_rows = Vec::new();
        for (k, v) in obj {
            match v {
                Value::Null => {}
                Value::String(s) if !s.is_empty() => {
                    scalar_rows.push(vec![k.clone(), truncate(s, 72)]);
                }
                Value::Bool(b) => scalar_rows.push(vec![k.clone(), b.to_string()]),
                Value::Number(n) => scalar_rows.push(vec![k.clone(), n.to_string()]),
                Value::Array(arr) => {
                    scalar_rows.push(vec![k.clone(), format!("{} item(s)", arr.len())]);
                }
                Value::Object(sub) => {
                    scalar_rows.push(vec![k.clone(), format!("{} field(s)", sub.len())]);
                }
                _ => {}
            }
        }
        if scalar_rows.is_empty() {
            out.push_str("  (empty)\n");
        } else {
            out.push_str(&render_table(&["FIELD", "VALUE"], &scalar_rows));
        }
    } else {
        out.push_str(&format!("  {val}\n"));
    }
    out
}

fn extract_items(val: &Value) -> Option<&Vec<Value>> {
    if let Some(arr) = val.as_array() {
        return Some(arr);
    }
    let obj = val.as_object()?;
    for key in [
        "data",
        "items",
        "artifacts",
        "receipts",
        "releases",
        "hypotheses",
        "experiments",
        "evaluations",
        "benchmarks",
        "papers",
        "nodes",
        "peers",
        "contributions",
        "verifications",
        "rewards",
        "formats",
    ] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            return Some(arr);
        }
    }
    None
}

fn render_json_items_table(items: &[Value]) -> String {
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|item| {
            if let Some(obj) = item.as_object() {
                let id = first_str(obj, &["id", "artifact_key", "artifact", "slug", "format", "tx", "claim", "hash"]);
                let name = first_str(obj, &["title", "name", "label", "hf_repo", "benchmark", "model", "kind"]);
                let status = first_str(obj, &["status", "state", "outcome", "verdict", "verification_status", "role"]);
                let scope = first_str(obj, &["domain", "model", "family", "species", "contributor", "recipient", "author", "actor"]);
                let metric = first_metric(obj);
                let when = first_str(obj, &["updated_at", "created_at", "published_at", "measured_at", "settled_at", "when"]);
                vec![
                    truncate(&dash_if_empty(&id), 24),
                    truncate(&dash_if_empty(&name), 32),
                    truncate(&dash_if_empty(&status), 14),
                    truncate(&dash_if_empty(&scope), 20),
                    truncate(&dash_if_empty(&metric), 20),
                    truncate(&dash_if_empty(&when), 19),
                ]
            } else {
                vec![
                    "-".to_string(),
                    truncate(&item.to_string(), 48),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                ]
            }
        })
        .collect();
    render_table(
        &["ID", "NAME", "STATUS", "SCOPE", "DETAIL", "AT"],
        &rows,
    )
}

fn first_str(obj: &Map<String, Value>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = obj
            .get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
    }
    String::new()
}

fn first_metric(obj: &Map<String, Value>) -> String {
    for k in ["score", "amount", "reward", "value", "sha256", "checkpoint_sha256", "receipt_ref", "uri", "summary"] {
        if let Some(v) = obj.get(k) {
            match v {
                Value::Number(n) => return n.to_string(),
                Value::String(s) if !s.trim().is_empty() => return s.trim().to_string(),
                Value::Bool(b) => return b.to_string(),
                _ => {}
            }
        }
    }
    if let (Some(p), Some(t)) = (
        obj.get("gates_passed").and_then(Value::as_i64),
        obj.get("gates_total").and_then(Value::as_i64),
    ) {
        return format!("gates {p}/{t}");
    }
    String::new()
}
