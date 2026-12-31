//! High-level ergonomic Science verbs (`compare`, `evolve`, `frontier`, `radar`,
//! `report`, `run`, `reproduce`, `promote`) backed strictly by live `/v1/science`,
//! `/v1/research`, and `/v1/flow` endpoints.
//!
//! Zero hardcoded fake scores, zero Python bridges, strict fail-closed epistemic,
//! provenance, confinement, and non-regression gates.

use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use clap::Args;
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::commands::eval::wilson_interval;
use crate::commands::product::{enc, Seam};
use crate::commands::science::{
    dispatch_gpu_queue, reconcile_runs_locally, send_with_fallback, should_fallback_science_error,
    GpuQueueDispatchOptions, STUDY_MODES,
};
use crate::commands::watch::DEFAULT_FLOW_NAMESPACE;
use crate::config::Config;
use crate::runtime::{self, ExecFlags};

// ── CLI Arg Structs ──────────────────────────────────────────────────────────

#[derive(Args, Debug, Clone)]
pub struct FrontierArgs {
    /// Model or candidate identifier (e.g. `zen7`)
    pub model: String,
    /// Optional study filter
    #[arg(long)]
    pub study: Option<String>,
    /// Emit structured JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct RadarArgs {
    /// Model or candidate identifier (e.g. `zen7`)
    pub model: String,
    /// Optional study filter
    #[arg(long)]
    pub study: Option<String>,
    /// Emit structured JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct ReportArgs {
    /// Model or candidate identifier (e.g. `zen7`)
    pub model: String,
    /// Optional study filter
    #[arg(long)]
    pub study: Option<String>,
    /// Emit structured JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct ReproduceArgs {
    /// Run ID to fetch pinned provenance from and replay
    pub run_id: String,
    /// Unified execution, resource, and placement flags
    #[command(flatten)]
    pub exec: ExecFlags,
}

#[derive(Args, Debug, Clone)]
pub struct PromoteArgs {
    /// Candidate model or checkpoint ID to evaluate for promotion
    pub candidate: String,
    /// Optional study ID scoping the qualification review
    #[arg(long)]
    pub study: Option<String>,
    /// Optional required benchmark IDs (comma-separated)
    #[arg(long = "benchmarks", value_delimiter = ',')]
    pub benchmarks: Vec<String>,
    /// Protected dimensions that must show zero regression (comma-separated)
    #[arg(long = "protect", value_delimiter = ',')]
    pub protect: Vec<String>,
    /// Optional baseline model/candidate for non-regression check
    #[arg(long)]
    pub baseline: Option<String>,
    /// Emit structured JSON
    #[arg(long)]
    pub json: bool,
}

// ── Pure-Rust Epistemic & Statistical Primitives ─────────────────────────────

/// Exact two-sided McNemar test p-value from discordant pair counts `(b, c)`.
/// Uses log-space binomial probabilities `2 * sum_{i=0}^{min(b,c)} C(n, i) * 0.5^n`
/// so large `n` never overflows f64.
pub fn exact_mcnemar_p(b: usize, c: usize) -> f64 {
    let n = b + c;
    if n == 0 {
        return 1.0;
    }
    let k = b.min(c);
    let mut ln_fact = vec![0.0f64; n + 1];
    for i in 1..=n {
        ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
    }
    let ln_half_n = -(n as f64) * std::f64::consts::LN_2;
    let mut tail = 0.0f64;
    for i in 0..=k {
        let ln_p = ln_fact[n] - ln_fact[i] - ln_fact[n - i] + ln_half_n;
        tail += ln_p.exp();
    }
    (2.0 * tail).clamp(0.0, 1.0)
}

pub fn is_valid_hex_sha256(raw: &str) -> bool {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    hex.len() == 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && !hex.to_ascii_lowercase().ends_with("000000000000000000000000")
}

fn str_path<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s);
        }
        if let Some(p) = v.get("provenance").and_then(|p| p.get(*k)).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            return Some(p);
        }
    }
    None
}

pub fn is_retracted_run(run: &Value) -> bool {
    if run.get("retracted").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    for k in ["status", "state", "visibility", "qualification_tier"] {
        if let Some(s) = run.get(k).and_then(Value::as_str) {
            if s.trim().eq_ignore_ascii_case("retracted") {
                return true;
            }
        }
    }
    false
}

fn run_model_label(run: &Value) -> String {
    str_path(
        run,
        &[
            "candidate",
            "candidate_id",
            "model",
            "agent_model",
            "model_id",
            "checkpoint",
        ],
    )
    .unwrap_or("")
    .to_string()
}

fn run_matches_model(run: &Value, model: &str) -> bool {
    let want = model.trim();
    if want.is_empty() {
        return false;
    }
    for k in [
        "id",
        "run_id",
        "candidate",
        "candidate_id",
        "model",
        "agent_model",
        "model_id",
        "checkpoint",
    ] {
        if let Some(v) = run.get(k).and_then(Value::as_str) {
            if v.trim().eq_ignore_ascii_case(want) {
                return true;
            }
        }
    }
    false
}

fn run_benchmark(run: &Value) -> Option<String> {
    str_path(run, &["benchmark", "benchmark_id", "suite", "dimension"])
        .map(str::to_string)
}

fn run_score(run: &Value) -> Option<f64> {
    for k in ["score", "accuracy", "pass_rate", "value"] {
        if let Some(v) = run.get(k).and_then(Value::as_f64).filter(|x| x.is_finite()) {
            return Some(if v > 1.0 && v <= 100.0 { v / 100.0 } else { v });
        }
        if let Some(v) = run
            .get("metrics")
            .and_then(|m| m.get(k))
            .and_then(Value::as_f64)
            .filter(|x| x.is_finite())
        {
            return Some(if v > 1.0 && v <= 100.0 { v / 100.0 } else { v });
        }
    }
    let passed = run
        .get("passed")
        .or_else(|| run.get("correct"))
        .or_else(|| run.pointer("/metrics/passed"))
        .and_then(Value::as_u64);
    let total = run
        .get("answered")
        .or_else(|| run.get("questions"))
        .or_else(|| run.get("n"))
        .or_else(|| run.pointer("/metrics/answered"))
        .or_else(|| run.pointer("/metrics/questions"))
        .and_then(Value::as_u64);
    match (passed, total) {
        (Some(p), Some(t)) if t > 0 && p <= t => Some((p as f64) / (t as f64)),
        _ => None,
    }
}

fn run_n_and_passed(run: &Value) -> (usize, Option<usize>) {
    let n = run
        .get("answered")
        .or_else(|| run.get("questions"))
        .or_else(|| run.get("n"))
        .or_else(|| run.pointer("/metrics/answered"))
        .or_else(|| run.pointer("/metrics/questions"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let passed = run
        .get("passed")
        .or_else(|| run.get("correct"))
        .or_else(|| run.pointer("/metrics/passed"))
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .or_else(|| {
            let s = run_score(run)?;
            (n > 0 && (0.0..=1.0).contains(&s)).then(|| (s * n as f64).round() as usize)
        });
    (n, passed)
}

pub fn run_has_verified_provenance(run: &Value) -> bool {
    if run.get("provenance_verified").and_then(Value::as_bool) == Some(false) {
        return false;
    }
    let has_model_sha = str_path(
        run,
        &["model_sha256", "base_model_sha256", "checkpoint_sha256"],
    )
    .is_some_and(is_valid_hex_sha256);
    let has_data_sha = str_path(run, &["dataset_sha256", "dataset_digest"])
        .is_some_and(is_valid_hex_sha256);
    let has_commit = str_path(run, &["harness_commit", "commit", "git_commit", "git_ref"])
        .is_some();
    if has_model_sha && has_data_sha && has_commit {
        return true;
    }
    run.get("provenance_verified").and_then(Value::as_bool) == Some(true)
}

fn run_is_complete(run: &Value) -> bool {
    let completion = run
        .get("completion")
        .or_else(|| run.pointer("/metrics/completion"))
        .or_else(|| run.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if completion.eq_ignore_ascii_case("partial")
        || completion.eq_ignore_ascii_case("pending")
        || completion.eq_ignore_ascii_case("failed")
        || completion.eq_ignore_ascii_case("retracted")
    {
        return false;
    }
    let q = run
        .get("questions")
        .or_else(|| run.pointer("/metrics/questions"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let a = run
        .get("answered")
        .or_else(|| run.pointer("/metrics/answered"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if q > 0 && a < q {
        return false;
    }
    completion.eq_ignore_ascii_case("complete")
        || completion.eq_ignore_ascii_case("completed")
        || (q > 0 && a >= q)
}

fn extract_runs_array(val: &Value) -> Vec<Value> {
    val.get("data")
        .or_else(|| val.get("runs"))
        .or_else(|| val.pointer("/upstream/data"))
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .cloned()
        .unwrap_or_default()
}

pub async fn fetch_research_runs(seam: &Seam, study: Option<&str>) -> Result<Vec<Value>> {
    let mut q = Vec::new();
    if let Some(s) = study.map(str::trim).filter(|s| !s.is_empty()) {
        q.push(("study".to_string(), s.to_string()));
    }
    let val = send_with_fallback(
        seam,
        Method::GET,
        "/v1/research/runs",
        &q,
        None,
        "/v1/science/runs",
        &q,
        None,
        "fetch research runs",
    )
    .await?;
    Ok(extract_runs_array(&val))
}

// ── Evolve Validation ────────────────────────────────────────────────────────

fn validate_dim_name(raw: &str, flag: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        bail!("invalid {flag} dimension {raw:?}; expected non-empty alphanumeric/slug identifier");
    }
    Ok(s.to_ascii_lowercase())
}

/// Validate `--target` and `--protect` dimensions for `hanzo science evolve`.
/// Strictly fails closed on empty `--target`, malformed dimension names, or overlap.
pub fn validate_evolve_dimensions(
    targets: &[String],
    protects: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    if targets.is_empty() {
        bail!("--target is required and must list at least one optimization dimension (e.g. --target math,code)");
    }
    let mut clean_targets = Vec::new();
    let mut target_set = BTreeSet::new();
    for raw in targets {
        let dim = validate_dim_name(raw, "--target")?;
        if target_set.insert(dim.clone()) {
            clean_targets.push(dim);
        }
    }
    if clean_targets.is_empty() {
        bail!("--target must not be empty");
    }

    let mut clean_protects = Vec::new();
    let mut protect_set = BTreeSet::new();
    for raw in protects {
        let dim = validate_dim_name(raw, "--protect")?;
        if target_set.contains(&dim) {
            bail!(
                "dimension {dim:?} cannot appear in both --target and --protect (conflicting objective)"
            );
        }
        if protect_set.insert(dim.clone()) {
            clean_protects.push(dim);
        }
    }
    Ok((clean_targets, clean_protects))
}

// ── 1. `hanzo science compare <a_model_or_run> <b_model_or_run>` ─────────────

#[allow(clippy::too_many_arguments)]
pub async fn run_compare(
    seam: &Seam,
    pos_a: Option<String>,
    pos_b: Option<String>,
    study: Option<String>,
    baseline: Option<String>,
    candidate: Option<String>,
    benchmark: Option<String>,
    model_a: Option<String>,
    model_b: Option<String>,
    as_json: bool,
) -> Result<()> {
    let a = pos_a
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let b = pos_b
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let eff_model_a = model_a.or_else(|| a.clone());
    let eff_model_b = model_b.or_else(|| b.clone());
    let eff_baseline = baseline.or(a);
    let eff_candidate = candidate.or(b);

    let mut q = Vec::new();
    if let Some(v) = &study {
        q.push(("study".to_string(), v.clone()));
    }
    if let Some(v) = &eff_baseline {
        q.push(("baseline".to_string(), v.clone()));
    }
    if let Some(v) = &eff_candidate {
        q.push(("candidate".to_string(), v.clone()));
    }
    if let Some(v) = &benchmark {
        q.push(("benchmark".to_string(), v.clone()));
    }
    if let Some(v) = &eff_model_a {
        q.push(("model_a".to_string(), v.clone()));
    }
    if let Some(v) = &eff_model_b {
        q.push(("model_b".to_string(), v.clone()));
    }

    let (fb_path, fb_q) =
        if let (Some(bm), Some(ma), Some(mb)) = (&benchmark, &eff_model_a, &eff_model_b) {
            (
                "/v1/benchmark/compare",
                vec![
                    ("benchmark".to_string(), bm.clone()),
                    ("a".to_string(), ma.clone()),
                    ("b".to_string(), mb.clone()),
                ],
            )
        } else {
            ("/v1/research/compare", q.clone())
        };

    let server_val = send_with_fallback(
        seam,
        Method::GET,
        "/v1/science/compare",
        &q,
        None,
        fb_path,
        &fb_q,
        None,
        "compare science runs",
    )
    .await;

    let live_token = seam.current_token().unwrap_or_default();
    let mut out = match server_val {
        Ok(mut v) => {
            enrich_compare_stats(&mut v);
            v
        }
        Err(e) if should_fallback_science_error(&live_token, &e) => {
            let Some(arm_a) = eff_model_a.as_deref() else {
                return Err(e);
            };
            let Some(arm_b) = eff_model_b.as_deref() else {
                return Err(e);
            };
            let runs = fetch_research_runs(seam, study.as_deref()).await?;
            compute_local_compare(arm_a, arm_b, benchmark.as_deref(), &runs)
        }
        Err(e) => return Err(e),
    };

    enrich_compare_stats(&mut out);

    if as_json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if let Some(p) = out.get("mcnemar_p").and_then(Value::as_f64) {
        let delta = out
            .get("delta_b_minus_a")
            .and_then(Value::as_f64)
            .map(|d| format!(" delta={:+.2}%", d * 100.0))
            .unwrap_or_default();
        println!("Compare complete:{delta} McNemar exact p={p:.6}");
    } else {
        println!("{}", serde_json::to_string_pretty(&out)?);
    }
    Ok(())
}

fn enrich_compare_stats(val: &mut Value) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    // If discordant pair counts (b, c) are present and mcnemar_p is missing, compute exact McNemar!
    if obj.get("mcnemar_p").is_none() {
        let b = obj
            .get("discordant_a_only")
            .or_else(|| obj.get("b"))
            .or_else(|| obj.get("mcnemar").and_then(|m| m.get("b")))
            .and_then(Value::as_u64);
        let c = obj
            .get("discordant_b_only")
            .or_else(|| obj.get("c"))
            .or_else(|| obj.get("mcnemar").and_then(|m| m.get("c")))
            .and_then(Value::as_u64);
        if let (Some(bv), Some(cv)) = (b, c) {
            let p = exact_mcnemar_p(bv as usize, cv as usize);
            obj.insert("mcnemar_p".to_string(), json!(p));
            obj.insert(
                "mcnemar".to_string(),
                json!({
                    "method": "exact-binomial-two-sided",
                    "b": bv,
                    "c": cv,
                    "p_value": p,
                }),
            );
        }
    }
}

pub fn compute_local_compare(
    arm_a: &str,
    arm_b: &str,
    benchmark: Option<&str>,
    runs: &[Value],
) -> Value {
    let valid: Vec<&Value> = runs.iter().filter(|r| !is_retracted_run(r)).collect();
    let pick = |arm: &str| -> Option<&Value> {
        valid.iter().copied().find(|r| {
            run_matches_model(r, arm)
                && benchmark.is_none_or(|bm| {
                    run_benchmark(r).is_some_and(|b| b.eq_ignore_ascii_case(bm))
                })
        })
    };
    let ra = pick(arm_a);
    let rb = pick(arm_b);

    let arm_summary = |label: &str, r: Option<&Value>| -> Value {
        let Some(run) = r else {
            return json!({ "label": label, "found": false });
        };
        let (n, passed) = run_n_and_passed(run);
        let ci = passed.and_then(|k| wilson_interval(k, n));
        json!({
            "label": label,
            "found": true,
            "run_id": str_path(run, &["id", "run_id"]),
            "benchmark": run_benchmark(run),
            "score": run_score(run),
            "n": n,
            "passed": passed,
            "wilson_ci_95": ci,
        })
    };

    // If both runs carry per-item boolean outcomes (`items`), compute exact paired McNemar!
    let paired = match (
        ra.and_then(|r| r.get("items").and_then(Value::as_array)),
        rb.and_then(|r| r.get("items").and_then(Value::as_array)),
    ) {
        (Some(ia), Some(ib)) => {
            let map_a: BTreeMap<&str, bool> = ia
                .iter()
                .filter_map(|x| {
                    Some((
                        x.get("id").and_then(Value::as_str)?,
                        x.get("passed").and_then(Value::as_bool)?,
                    ))
                })
                .collect();
            let (mut n_paired, mut b_only_a, mut c_only_b) = (0usize, 0usize, 0usize);
            for item in ib {
                if let (Some(id), Some(pb)) = (
                    item.get("id").and_then(Value::as_str),
                    item.get("passed").and_then(Value::as_bool),
                ) {
                    if let Some(&pa) = map_a.get(id) {
                        n_paired += 1;
                        if pa && !pb {
                            b_only_a += 1;
                        } else if !pa && pb {
                            c_only_b += 1;
                        }
                    }
                }
            }
            if n_paired > 0 {
                let p = exact_mcnemar_p(b_only_a, c_only_b);
                Some(json!({
                    "method": "exact-binomial-two-sided",
                    "paired_n": n_paired,
                    "b": b_only_a,
                    "c": c_only_b,
                    "p_value": p,
                }))
            } else {
                None
            }
        }
        _ => None,
    };

    let delta = match (ra.and_then(run_score), rb.and_then(run_score)) {
        (Some(sa), Some(sb)) => Some(sb - sa),
        _ => None,
    };

    json!({
        "a": arm_summary(arm_a, ra),
        "b": arm_summary(arm_b, rb),
        "delta_b_minus_a": delta,
        "mcnemar": paired,
        "mcnemar_p": paired.as_ref().and_then(|m| m.get("p_value")).cloned(),
    })
}

// ── 2. `hanzo science frontier <model>` ──────────────────────────────────────

pub fn build_frontier_report(model: &str, runs: &[Value]) -> Value {
    let mut retracted_excluded = 0usize;
    let mut by_bench: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for r in runs {
        if is_retracted_run(r) {
            retracted_excluded += 1;
            continue;
        }
        if let Some(bm) = run_benchmark(r) {
            by_bench.entry(bm).or_default().push(r);
        }
    }

    let mut rows = Vec::new();
    for (bench, group) in by_bench {
        let mut sota: Option<(f64, String, Option<String>)> = None;
        let mut best_model: Option<(f64, &Value)> = None;

        for r in &group {
            let Some(score) = run_score(r) else {
                continue;
            };
            let label = run_model_label(r);
            let rid = str_path(r, &["id", "run_id"]).map(str::to_string);
            if sota.as_ref().is_none_or(|(s, _, _)| score > *s) {
                sota = Some((score, label, rid));
            }
            if run_matches_model(r, model)
                && best_model.as_ref().is_none_or(|(s, _)| score > *s)
            {
                best_model = Some((score, *r));
            }
        }

        if let Some((model_score, mr)) = best_model {
            let (sota_score, sota_model, sota_run_id) =
                sota.unwrap_or((model_score, model.to_string(), None));
            let (n, passed) = run_n_and_passed(mr);
            let ci = passed.and_then(|k| wilson_interval(k, n));
            let gap = model_score - sota_score;
            rows.push(json!({
                "benchmark": bench,
                "model_score": model_score,
                "frontier_score": sota_score,
                "frontier_model": sota_model,
                "frontier_run_id": sota_run_id,
                "gap": gap,
                "n": n,
                "passed": passed,
                "wilson_ci_95": ci,
                "run_id": str_path(mr, &["id", "run_id"]),
                "provenance_verified": run_has_verified_provenance(mr),
            }));
        }
    }

    json!({
        "model": model,
        "source": "/v1/research/runs",
        "retracted_excluded": retracted_excluded,
        "benchmarks": rows,
    })
}

pub async fn run_frontier(seam: &Seam, args: FrontierArgs, default_json: bool) -> Result<()> {
    let runs = fetch_research_runs(seam, args.study.as_deref()).await?;
    let report = build_frontier_report(args.model.trim(), &runs);
    if args.json || default_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let rows = report["benchmarks"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        println!(
            "No non-retracted benchmark runs found for `{}` in /v1/research/runs.",
            args.model.trim()
        );
        return Ok(());
    }
    println!(
        "{:<24} {:>8} {:>10} {:>10} {:>6}  FRONTIER MODEL",
        "BENCHMARK", "MODEL", "FRONTIER", "GAP", "N"
    );
    for r in rows {
        let bm = r["benchmark"].as_str().unwrap_or("-");
        let ms = r["model_score"].as_f64().unwrap_or(0.0) * 100.0;
        let fs = r["frontier_score"].as_f64().unwrap_or(0.0) * 100.0;
        let gap = r["gap"].as_f64().unwrap_or(0.0) * 100.0;
        let n = r["n"].as_u64().unwrap_or(0);
        let fm = r["frontier_model"].as_str().unwrap_or("-");
        println!("{bm:<24} {ms:>7.1}% {fs:>9.1}% {gap:>+9.1}% {n:>6}  {fm}");
    }
    Ok(())
}

// ── 3. `hanzo science radar <model>` ─────────────────────────────────────────

pub fn build_radar_report(model: &str, runs: &[Value]) -> Value {
    let mut all_benchmarks: BTreeSet<String> = BTreeSet::new();
    let mut best_for_model: BTreeMap<String, (f64, &Value)> = BTreeMap::new();
    let mut retracted_excluded = 0usize;

    for r in runs {
        if is_retracted_run(r) {
            retracted_excluded += 1;
            continue;
        }
        let Some(bm) = run_benchmark(r) else {
            continue;
        };
        all_benchmarks.insert(bm.clone());
        if run_matches_model(r, model) {
            if let Some(score) = run_score(r) {
                if best_for_model.get(&bm).is_none_or(|(s, _)| score > *s) {
                    best_for_model.insert(bm, (score, r));
                }
            }
        }
    }

    let mut dimensions = Vec::new();
    for bm in &all_benchmarks {
        if let Some((score, r)) = best_for_model.get(bm) {
            let (n, passed) = run_n_and_passed(r);
            let ci = passed.and_then(|k| wilson_interval(k, n));
            dimensions.push(json!({
                "dimension": bm,
                "measured": true,
                "score": score,
                "n": n,
                "passed": passed,
                "wilson_ci_95": ci,
                "run_id": str_path(r, &["id", "run_id"]),
            }));
        } else {
            dimensions.push(json!({
                "dimension": bm,
                "measured": false,
                "score": Value::Null,
                "n": 0,
                "passed": Value::Null,
                "wilson_ci_95": Value::Null,
                "run_id": Value::Null,
            }));
        }
    }

    let total = all_benchmarks.len();
    let covered = best_for_model.len();
    let coverage = if total == 0 {
        0.0
    } else {
        (covered as f64) / (total as f64)
    };

    json!({
        "model": model,
        "source": "/v1/research/runs",
        "covered_dimensions": covered,
        "total_dimensions": total,
        "coverage": coverage,
        "retracted_excluded": retracted_excluded,
        "dimensions": dimensions,
    })
}

pub async fn run_radar(seam: &Seam, args: RadarArgs, default_json: bool) -> Result<()> {
    let runs = fetch_research_runs(seam, args.study.as_deref()).await?;
    let radar = build_radar_report(args.model.trim(), &runs);
    if args.json || default_json {
        println!("{}", serde_json::to_string_pretty(&radar)?);
        return Ok(());
    }
    let dims = radar["dimensions"].as_array().cloned().unwrap_or_default();
    if dims.is_empty() {
        println!(
            "No benchmark dimensions recorded for `{}` in /v1/research/runs.",
            args.model.trim()
        );
        return Ok(());
    }
    let covered = radar["covered_dimensions"].as_u64().unwrap_or(0);
    let total = radar["total_dimensions"].as_u64().unwrap_or(0);
    println!(
        "Radar: {} (coverage {}/{}, {:.0}%)",
        args.model.trim(),
        covered,
        total,
        radar["coverage"].as_f64().unwrap_or(0.0) * 100.0
    );
    for d in dims {
        let name = d["dimension"].as_str().unwrap_or("-");
        if d["measured"].as_bool() == Some(true) {
            let score = d["score"].as_f64().unwrap_or(0.0).clamp(0.0, 1.0);
            let filled = (score * 20.0).round() as usize;
            let bar = format!(
                "{}{}",
                "█".repeat(filled.min(20)),
                "░".repeat(20usize.saturating_sub(filled))
            );
            let n = d["n"].as_u64().unwrap_or(0);
            let ci_txt = match (
                d.pointer("/wilson_ci_95/lo").and_then(Value::as_f64),
                d.pointer("/wilson_ci_95/hi").and_then(Value::as_f64),
            ) {
                (Some(lo), Some(hi)) => {
                    format!(", 95% CI [{:.1}%, {:.1}%]", lo * 100.0, hi * 100.0)
                }
                _ => String::new(),
            };
            println!("  {name:<22} [{bar}] {:>5.1}%  (n={n}{ci_txt})", score * 100.0);
        } else {
            println!("  {name:<22} [····················]   unmeasured");
        }
    }
    Ok(())
}

// ── 4. `hanzo science report <model>` ────────────────────────────────────────

pub fn build_scientific_report(model: &str, runs: &[Value]) -> Value {
    let mut retracted_ids = Vec::new();
    let mut matched = Vec::new();

    for r in runs {
        if !run_matches_model(r, model) {
            continue;
        }
        if is_retracted_run(r) {
            if let Some(id) = str_path(r, &["id", "run_id"]) {
                retracted_ids.push(id.to_string());
            } else {
                retracted_ids.push("unknown".to_string());
            }
            continue;
        }
        matched.push(r);
    }

    let mut model_shas = BTreeSet::new();
    let mut dataset_shas = BTreeSet::new();
    let mut commits = BTreeSet::new();
    let mut all_complete = !matched.is_empty();
    let mut all_provenance = !matched.is_empty();
    let mut all_qualifying_mode = !matched.is_empty();

    let mut benchmark_entries = Vec::new();
    for r in &matched {
        if let Some(s) = str_path(
            r,
            &["model_sha256", "base_model_sha256", "checkpoint_sha256"],
        ) {
            model_shas.insert(s.to_string());
        }
        if let Some(s) = str_path(r, &["dataset_sha256", "dataset_digest"]) {
            dataset_shas.insert(s.to_string());
        }
        if let Some(s) = str_path(r, &["harness_commit", "commit", "git_commit"]) {
            commits.insert(s.to_string());
        }
        let complete = run_is_complete(r);
        let prov = run_has_verified_provenance(r);
        let mode = str_path(r, &["mode"]).unwrap_or("");
        let tier_hint = str_path(r, &["qualification_tier"]).unwrap_or("");
        let qual_mode = matches!(mode, "confirmatory" | "replication" | "qualification")
            || tier_hint == "qualified_verified";
        if !complete {
            all_complete = false;
        }
        if !prov {
            all_provenance = false;
        }
        if !qual_mode {
            all_qualifying_mode = false;
        }
        let (n, passed) = run_n_and_passed(r);
        let ci = passed.and_then(|k| wilson_interval(k, n));
        benchmark_entries.push(json!({
            "run_id": str_path(r, &["id", "run_id"]),
            "study": str_path(r, &["study", "study_id"]),
            "benchmark": run_benchmark(r),
            "mode": mode,
            "complete": complete,
            "provenance_verified": prov,
            "score": run_score(r),
            "n": n,
            "passed": passed,
            "wilson_ci_95": ci,
        }));
    }

    let qualification_tier = if matched.is_empty() {
        "no_runs"
    } else if all_complete && all_provenance && all_qualifying_mode {
        "qualified_verified"
    } else if all_complete && all_provenance {
        "candidate"
    } else {
        "unverified"
    };

    json!({
        "model": model,
        "generated_at": Utc::now().to_rfc3339(),
        "source": "/v1/research/runs",
        "qualification_tier": qualification_tier,
        "provenance_verified": all_provenance && !matched.is_empty(),
        "retracted_excluded": retracted_ids.len(),
        "retracted_run_ids": retracted_ids,
        "provenance_pins": {
            "model_sha256": model_shas.into_iter().collect::<Vec<_>>(),
            "dataset_sha256": dataset_shas.into_iter().collect::<Vec<_>>(),
            "harness_commit": commits.into_iter().collect::<Vec<_>>(),
        },
        "run_count": benchmark_entries.len(),
        "runs": benchmark_entries,
    })
}

pub async fn run_report(seam: &Seam, args: ReportArgs, default_json: bool) -> Result<()> {
    let runs = fetch_research_runs(seam, args.study.as_deref()).await?;
    let report = build_scientific_report(args.model.trim(), &runs);
    if args.json || default_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "Scientific Report: {} — tier={} (runs={}, retracted_excluded={}, provenance_verified={})",
        args.model.trim(),
        report["qualification_tier"].as_str().unwrap_or("unknown"),
        report["run_count"].as_u64().unwrap_or(0),
        report["retracted_excluded"].as_u64().unwrap_or(0),
        report["provenance_verified"].as_bool().unwrap_or(false),
    );
    if let Some(arr) = report["runs"].as_array() {
        for r in arr {
            let bm = r["benchmark"].as_str().unwrap_or("-");
            let score = r["score"]
                .as_f64()
                .map(|s| format!("{:.1}%", s * 100.0))
                .unwrap_or_else(|| "n/a".into());
            let n = r["n"].as_u64().unwrap_or(0);
            let ci_txt = match (
                r.pointer("/wilson_ci_95/lo").and_then(Value::as_f64),
                r.pointer("/wilson_ci_95/hi").and_then(Value::as_f64),
            ) {
                (Some(lo), Some(hi)) => {
                    format!(" 95% CI [{:.1}%, {:.1}%]", lo * 100.0, hi * 100.0)
                }
                _ => String::new(),
            };
            println!("  - {bm:<22} {score:>6} (n={n}{ci_txt})");
        }
    }
    Ok(())
}

// ── 5. `hanzo science reproduce <run>` ───────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PinnedProvenance {
    pub run_id: String,
    pub commit: String,
    pub model_sha256: String,
    pub dataset_sha256: String,
    pub benchmark: Option<String>,
    pub study: Option<String>,
    pub model: Option<String>,
    pub config: Value,
}

pub fn extract_pinned_provenance(run_id: &str, run: &Value) -> Result<PinnedProvenance> {
    if is_retracted_run(run) {
        bail!("cannot reproduce retracted run {run_id:?}");
    }
    let commit = str_path(run, &["harness_commit", "commit", "git_commit", "git_ref"])
        .ok_or_else(|| anyhow!("run {run_id:?} is missing pinned commit / harness_commit — refusing unpinned reproduction"))?
        .to_string();
    let model_sha256 = str_path(
        run,
        &["model_sha256", "base_model_sha256", "checkpoint_sha256"],
    )
    .ok_or_else(|| anyhow!("run {run_id:?} is missing pinned model_sha256 — refusing unpinned reproduction"))?;
    if !is_valid_hex_sha256(model_sha256) {
        bail!("run {run_id:?} has invalid pinned model_sha256 {model_sha256:?}");
    }
    let dataset_sha256 = str_path(run, &["dataset_sha256", "dataset_digest"])
        .ok_or_else(|| anyhow!("run {run_id:?} is missing pinned dataset_sha256 — refusing unpinned reproduction"))?;
    if !is_valid_hex_sha256(dataset_sha256) {
        bail!("run {run_id:?} has invalid pinned dataset_sha256 {dataset_sha256:?}");
    }
    Ok(PinnedProvenance {
        run_id: str_path(run, &["id", "run_id"])
            .unwrap_or(run_id)
            .to_string(),
        commit,
        model_sha256: model_sha256.to_string(),
        dataset_sha256: dataset_sha256.to_string(),
        benchmark: run_benchmark(run),
        study: str_path(run, &["study", "study_id"]).map(str::to_string),
        model: {
            let m = run_model_label(run);
            (!m.is_empty()).then_some(m)
        },
        config: run
            .get("config")
            .cloned()
            .unwrap_or_else(|| json!({ "command": str_path(run, &["command"]) })),
    })
}

async fn fetch_single_run(seam: &Seam, run_id: &str) -> Result<Value> {
    let direct_path = format!("/v1/research/runs/{}", enc(run_id));
    if let Ok(v) = seam
        .send_json(Method::GET, &direct_path, &[], None, "fetch pinned run")
        .await
    {
        if let Some(d) = v.get("data").filter(|d| d.is_object()) {
            return Ok(d.clone());
        }
        if v.is_object() && v.get("error").is_none() {
            return Ok(v);
        }
    }
    let q = vec![("id".to_string(), run_id.to_string())];
    let list = send_with_fallback(
        seam,
        Method::GET,
        "/v1/research/runs",
        &q,
        None,
        "/v1/science/runs",
        &q,
        None,
        "fetch pinned run by id",
    )
    .await?;
    extract_runs_array(&list)
        .into_iter()
        .find(|r| str_path(r, &["id", "run_id"]) == Some(run_id))
        .ok_or_else(|| anyhow!("run {run_id:?} not found in /v1/research/runs"))
}

pub async fn run_reproduce(
    cfg: &mut Config,
    seam: &Seam,
    args: ReproduceArgs,
    default_json: bool,
) -> Result<()> {
    let run_id = args.run_id.trim();
    if run_id.is_empty() {
        bail!("run ID is required for `hanzo science reproduce`");
    }
    let as_json = args.exec.json || default_json;
    let raw = fetch_single_run(seam, run_id).await?;
    let pinned = extract_pinned_provenance(run_id, &raw)?;

    let req = args
        .exec
        .to_request("science.reproduce", pinned.model.clone(), false)?;
    let (plan, _) = runtime::resolve_placement_live(cfg, &req).await?;

    if args.exec.dry_run {
        let out = json!({
            "dry_run": true,
            "operation": "science.reproduce",
            "pinned": pinned,
            "placement": plan,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    let replay_cmd = format!(
        "hanzo science reproduce {} --commit {} --model-sha256 {} --dataset-sha256 {}",
        pinned.run_id, pinned.commit, pinned.model_sha256, pinned.dataset_sha256
    );
    let out = dispatch_gpu_queue(
        seam,
        &GpuQueueDispatchOptions {
            command: replay_cmd,
            target: plan.dispatch_target(),
            min_memory_gb: plan.vram_gib.map(|v| v as f64),
            max_compute_seconds: plan.timeout_secs,
            activity_type: Some("research.reproduce".to_string()),
            namespace: Some(DEFAULT_FLOW_NAMESPACE.to_string()),
            study_id: pinned.study.clone(),
            wait: plan.watch && !plan.detach,
            wait_timeout_seconds: plan.timeout_secs,
            ..Default::default()
        },
    )
    .await?;

    let receipt = runtime::receipt_from_dispatch(&plan, &out);
    let _ = runtime::jobs::record_last_run(
        &receipt.run_id,
        DEFAULT_FLOW_NAMESPACE,
        Some(&plan.display_target),
        "science.reproduce",
    );
    let reply = json!({
        "reproduce_of": pinned.run_id,
        "pinned": pinned,
        "receipt": receipt,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&reply)?);
    } else {
        println!(
            "Reproducing {} as {} (commit={}, model_sha={}, dataset_sha={})",
            pinned.run_id,
            receipt.run_id,
            pinned.commit,
            &pinned.model_sha256[..16.min(pinned.model_sha256.len())],
            &pinned.dataset_sha256[..16.min(pinned.dataset_sha256.len())]
        );
    }
    Ok(())
}

// ── 6. `hanzo science promote <candidate>` (STRICTLY FAIL-CLOSED) ────────────

/// Evaluate qualification review / runs and **FAIL CLOSED** unless:
/// 1. `qualification_tier == "qualified_verified"` (and `passed == true`)
/// 2. `provenance_verified == true`
/// 3. Zero regression on all protected dimensions.
pub fn enforce_promotion_gates(
    candidate: &str,
    verdict: &Value,
    protected_dims: &[String],
) -> Result<Value> {
    let passed = verdict
        .get("passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tier = verdict
        .get("qualification_tier")
        .and_then(Value::as_str)
        .unwrap_or("unverified");
    let prov = verdict
        .get("provenance_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut reasons = Vec::new();
    if !passed || tier != "qualified_verified" {
        reasons.push(format!(
            "qualification gate failed: tier={tier:?}, passed={passed} (requires `qualified_verified` and passed=true)"
        ));
    }
    if !prov {
        reasons.push(
            "provenance gate failed: provenance_verified is false or missing cryptographic SHAs"
                .to_string(),
        );
    }

    // Check explicit regressions array from review response
    if let Some(regs) = verdict.get("regressions").and_then(Value::as_array) {
        for r in regs {
            let dim = r
                .get("dimension")
                .or_else(|| r.get("benchmark"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let delta = r.get("delta").and_then(Value::as_f64).unwrap_or(-1.0);
            if delta < 0.0 || r.get("regressed").and_then(Value::as_bool) == Some(true) {
                reasons.push(format!(
                    "protected dimension regression on {dim:?} (delta={delta:+.4})"
                ));
            }
        }
    }

    // Check protected_deltas map if present
    if let Some(deltas) = verdict.get("protected_deltas").and_then(Value::as_object) {
        for (dim, val) in deltas {
            if let Some(d) = val.as_f64() {
                if d < 0.0 {
                    reasons.push(format!(
                        "protected dimension regression on {dim:?} (delta={d:+.4})"
                    ));
                }
            }
        }
        for req_dim in protected_dims {
            if let Some(d) = deltas.get(req_dim).and_then(Value::as_f64) {
                if d < 0.0 {
                    reasons.push(format!(
                        "protected dimension {req_dim:?} regressed (delta={d:+.4})"
                    ));
                }
            }
        }
    }

    if !reasons.is_empty() {
        bail!(
            "promotion REFUSED (fail-closed) for candidate {candidate:?}: {}",
            reasons.join("; ")
        );
    }

    Ok(json!({
        "promoted": true,
        "candidate": candidate,
        "qualification_tier": tier,
        "provenance_verified": true,
        "protected_dimensions": protected_dims,
        "review": verdict,
    }))
}

pub async fn run_promote(seam: &Seam, args: PromoteArgs, default_json: bool) -> Result<()> {
    let candidate = args.candidate.trim();
    if candidate.is_empty() {
        bail!("candidate ID is required for `hanzo science promote`");
    }
    let clean_protect: Vec<String> = args
        .protect
        .iter()
        .map(|d| validate_dim_name(d, "--protect"))
        .collect::<Result<Vec<_>>>()?;

    let body = json!({
        "candidate_id": candidate,
        "study_id": args.study,
        "expected_benchmarks": args.benchmarks,
        "protected_dimensions": clean_protect,
        "baseline": args.baseline,
        "required_mode": "qualification",
        "action": "promote",
    });

    let live_token = seam.current_token().unwrap_or_default();
    let verdict = match seam
        .send_json(
            Method::POST,
            "/v1/science/review",
            &[],
            Some(body),
            "qualification gate for promotion",
        )
        .await
    {
        Ok(v) => v,
        Err(e) if should_fallback_science_error(&live_token, &e) => {
            // Fail-closed local reconciliation over `/v1/research/runs`
            let runs = fetch_research_runs(seam, args.study.as_deref()).await?;
            let report = build_scientific_report(candidate, &runs);
            let mut protected_deltas = serde_json::Map::new();
            let mut regressions = Vec::new();

            if let Some(base) = args.baseline.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let mut cand_scores = BTreeMap::new();
                let mut base_scores = BTreeMap::new();
                for r in runs.iter().filter(|r| !is_retracted_run(r)) {
                    let Some(bm) = run_benchmark(r) else { continue };
                    let Some(sc) = run_score(r) else { continue };
                    let bm_l = bm.to_ascii_lowercase();
                    if run_matches_model(r, candidate) {
                        cand_scores.insert(bm_l.clone(), sc);
                    }
                    if run_matches_model(r, base) {
                        base_scores.insert(bm_l, sc);
                    }
                }
                for dim in &clean_protect {
                    if let (Some(&cs), Some(&bs)) = (cand_scores.get(dim), base_scores.get(dim)) {
                        let d = cs - bs;
                        protected_deltas.insert(dim.clone(), json!(d));
                        if d < 0.0 {
                            regressions.push(json!({"dimension": dim, "delta": d, "regressed": true}));
                        }
                    } else {
                        regressions.push(json!({"dimension": dim, "delta": -1.0, "regressed": true, "reason": "missing_measurement"}));
                    }
                }
            }

            let passed = if let (Some(st), false) = (args.study.as_deref(), args.benchmarks.is_empty()) {
                let local = reconcile_runs_locally(st, candidate, "qualification", &args.benchmarks, &runs)?;
                local.passed && report["qualification_tier"] == json!("qualified_verified")
            } else {
                report["qualification_tier"] == json!("qualified_verified")
            };

            json!({
                "passed": passed,
                "qualification_tier": report["qualification_tier"],
                "provenance_verified": report["provenance_verified"],
                "protected_deltas": protected_deltas,
                "regressions": regressions,
                "report": report,
            })
        }
        Err(e) => return Err(e),
    };

    let promoted = enforce_promotion_gates(candidate, &verdict, &clean_protect)?;
    if args.json || default_json {
        println!("{}", serde_json::to_string_pretty(&promoted)?);
    } else {
        println!(
            "PROMOTED {} (tier=qualified_verified, provenance_verified=true, protected_regressions=0)",
            candidate
        );
    }
    Ok(())
}

// ── Helper for `STUDY_MODES` validation in science_run ───────────────────────

pub fn ensure_valid_study_mode(mode: &str) -> Result<()> {
    if !STUDY_MODES.contains(&mode.trim()) {
        bail!(
            "invalid study mode {mode:?}; must be one of: {}",
            STUDY_MODES.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SHA: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

    #[test]
    fn exact_mcnemar_matches_binomial_truth() {
        assert_eq!(exact_mcnemar_p(0, 0), 1.0);
        assert_eq!(exact_mcnemar_p(5, 5), 1.0);
        // 2 * (0.5)^10 = 2 / 1024 = 0.001953125
        let p = exact_mcnemar_p(10, 0);
        assert!((p - 0.001_953_125).abs() < 1e-12, "got {p}");
        assert_eq!(exact_mcnemar_p(0, 10), p);
    }

    #[test]
    fn evolve_dimension_validation_fails_closed() {
        assert!(validate_evolve_dimensions(&[], &[]).is_err());
        assert!(validate_evolve_dimensions(&["".into()], &[]).is_err());
        assert!(validate_evolve_dimensions(&["math".into()], &["math".into()]).is_err());
        let (t, p) = validate_evolve_dimensions(
            &["Math".into(), "code".into()],
            &["safety".into(), "reasoning".into()],
        )
        .unwrap();
        assert_eq!(t, vec!["math", "code"]);
        assert_eq!(p, vec!["safety", "reasoning"]);
    }

    #[test]
    fn frontier_radar_and_report_exclude_retracted_and_never_fake_scores() {
        let runs = vec![
            json!({
                "id": "r-zen-math",
                "candidate": "zen7",
                "benchmark": "aime_2025",
                "mode": "qualification",
                "completion": "complete",
                "questions": 30,
                "answered": 30,
                "passed": 24,
                "model_sha256": VALID_SHA,
                "dataset_sha256": VALID_SHA,
                "harness_commit": "abc1234",
            }),
            json!({
                "id": "r-sota-math",
                "candidate": "frontier-x",
                "benchmark": "aime_2025",
                "mode": "qualification",
                "completion": "complete",
                "questions": 30,
                "answered": 30,
                "passed": 27,
            }),
            json!({
                "id": "r-retracted-fake",
                "candidate": "zen7",
                "benchmark": "gpqa_diamond",
                "status": "retracted",
                "score": 0.99,
            }),
        ];

        let frontier = build_frontier_report("zen7", &runs);
        assert_eq!(frontier["retracted_excluded"], json!(1));
        assert_eq!(frontier["benchmarks"].as_array().unwrap().len(), 1);
        let row = &frontier["benchmarks"][0];
        assert_eq!(row["benchmark"], json!("aime_2025"));
        assert!((row["model_score"].as_f64().unwrap() - 0.8).abs() < 1e-9);
        assert!((row["frontier_score"].as_f64().unwrap() - 0.9).abs() < 1e-9);
        assert!((row["gap"].as_f64().unwrap() - (-0.1)).abs() < 1e-9);

        let radar = build_radar_report("zen7", &runs);
        assert_eq!(radar["covered_dimensions"], json!(1));
        assert_eq!(radar["total_dimensions"], json!(1));

        let rep = build_scientific_report("zen7", &runs);
        assert_eq!(rep["qualification_tier"], json!("qualified_verified"));
        assert_eq!(rep["retracted_excluded"], json!(1));
        assert_eq!(rep["provenance_verified"], json!(true));
        assert!(rep["runs"][0]["wilson_ci_95"].is_object());

        // Unknown model gets zero fabricated scores
        let empty = build_frontier_report("nonexistent-model", &runs);
        assert!(empty["benchmarks"].as_array().unwrap().is_empty());
    }

    #[test]
    fn promote_gate_fails_closed_on_unverified_or_regressed_candidate() {
        // Unverified tier -> refused
        assert!(enforce_promotion_gates(
            "cand-1",
            &json!({"passed": true, "qualification_tier": "candidate", "provenance_verified": true}),
            &[]
        )
        .is_err());

        // Missing provenance -> refused
        assert!(enforce_promotion_gates(
            "cand-1",
            &json!({"passed": true, "qualification_tier": "qualified_verified", "provenance_verified": false}),
            &[]
        )
        .is_err());

        // Protected dimension regression -> refused
        assert!(enforce_promotion_gates(
            "cand-1",
            &json!({
                "passed": true,
                "qualification_tier": "qualified_verified",
                "provenance_verified": true,
                "protected_deltas": { "safety": -0.02 }
            }),
            &["safety".into()]
        )
        .is_err());

        // Qualified + verified + zero regression -> promoted
        let ok = enforce_promotion_gates(
            "cand-1",
            &json!({
                "passed": true,
                "qualification_tier": "qualified_verified",
                "provenance_verified": true,
                "protected_deltas": { "safety": 0.01 }
            }),
            &["safety".into()]
        )
        .unwrap();
        assert_eq!(ok["promoted"], json!(true));
    }

    #[test]
    fn reproduce_refuses_unpinned_or_retracted_runs() {
        assert!(extract_pinned_provenance("r1", &json!({"id": "r1"})).is_err());
        assert!(extract_pinned_provenance(
            "r1",
            &json!({
                "id": "r1",
                "status": "retracted",
                "harness_commit": "abc",
                "model_sha256": VALID_SHA,
                "dataset_sha256": VALID_SHA
            })
        )
        .is_err());
        let p = extract_pinned_provenance(
            "r1",
            &json!({
                "id": "r1",
                "harness_commit": "abc1234",
                "model_sha256": VALID_SHA,
                "dataset_sha256": VALID_SHA,
                "benchmark": "aime_2025",
                "candidate": "zen7"
            }),
        )
        .unwrap();
        assert_eq!(p.commit, "abc1234");
        assert_eq!(p.model_sha256, VALID_SHA);
    }
}
