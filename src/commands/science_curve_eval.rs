//! Direct-engine fail-closed 4-suite evaluator, Wilson 95% CI, exact McNemar p,
//! streaming SSE token latency/throughput reader, and WAL fallback spool.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::Args;
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{find_checkpoint, validate_suite, PromotionGate, CURVE_SUITES, EXCLUSION_MANIFEST};
use crate::commands::product::{enc, Seam};

const GATEWAY_HOSTS: &[&str] = &[
    "api.hanzo.ai",
    "gateway.hanzo.ai",
    "router.hanzo.ai",
    "cloud.hanzo.ai",
    "llm.hanzo.ai",
    "ai.hanzo.ai",
    "api.openai.com",
    "api.anthropic.com",
];
const ALIAS_MODELS: &[&str] = &["zen7", "zen", "auto", "default"];

#[derive(Args, Debug, Clone)]
pub struct CurveEvalArgs {
    #[arg(long)]
    pub checkpoint: String,
    #[arg(long)]
    pub suite: String,
    #[arg(long = "engine-url")]
    pub engine_url: String,
    #[arg(long = "expected-sha256")]
    pub expected_sha256: String,
    #[arg(long)]
    pub model: String,
    #[arg(long, default_value = "zen-sota-curve")]
    pub study: String,
    #[arg(long)]
    pub items: PathBuf,
    #[arg(long = "baseline-results")]
    pub baseline_results: Option<PathBuf>,
    #[arg(long = "canary-drift-pp")]
    pub canary_drift_pp: Option<f64>,
    #[arg(long = "max-tokens", default_value_t = 1024)]
    pub max_tokens: u32,
    #[arg(long, default_value_t = 0.0)]
    pub temperature: f64,
    #[arg(long = "top-p", default_value_t = 1.0)]
    pub top_p: f64,
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    #[arg(long = "timeout-secs", default_value_t = 120)]
    pub timeout_secs: u64,
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MatchedArmSpec {
    pub prompt_digest: String,
    pub max_tokens: u32,
    pub temperature: f64,
    pub top_p: f64,
    pub seed: u64,
    pub tools_digest: String,
    pub timeout_secs: u64,
}

impl MatchedArmSpec {
    pub fn verify_matched(&self, o: &Self) -> Result<()> {
        let finite = [self.temperature, o.temperature, self.top_p, o.top_p];
        if !finite.into_iter().all(f64::is_finite) {
            bail!("matched arm parameters must be finite");
        }
        let checks = [
            (self.prompt_digest == o.prompt_digest, "prompt_digest"),
            (self.max_tokens == o.max_tokens, "max_tokens"),
            (
                self.temperature.to_bits() == o.temperature.to_bits(),
                "temperature",
            ),
            (self.top_p.to_bits() == o.top_p.to_bits(), "top_p"),
            (self.seed == o.seed, "seed"),
            (self.tools_digest == o.tools_digest, "tools_digest"),
            (self.timeout_secs == o.timeout_secs, "timeout_secs"),
        ];
        let diffs: Vec<&str> = checks
            .into_iter()
            .filter(|(ok, _)| !ok)
            .map(|(_, k)| k)
            .collect();
        if !diffs.is_empty() {
            bail!("paired arm parameter mismatch: {}", diffs.join(", "));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineIdentity {
    pub base_model_sha256: String,
    pub engine_build: String,
    pub model_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalItem {
    pub id: String,
    pub prompt: String,
    pub expected: String,
    #[serde(default)]
    pub tools: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SampleMeasurement {
    pub id: String,
    pub passed: bool,
    pub ttft_ms: f64,
    pub throughput_tok_s: f64,
    pub wall_ms: f64,
    pub tokens: u64,
    pub request_id: String,
    pub output: String,
}

pub(crate) fn jstr<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .unwrap_or("")
}

pub(crate) fn jrows<'a>(v: &'a Value, keys: &[&str]) -> &'a [Value] {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_array))
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

pub(crate) async fn fetch_promotion_gate(
    seam: &Seam,
    study: &str,
    drift: Option<f64>,
) -> Result<PromotionGate> {
    let q = [format!("study={}", enc(study)), "candidate=zen7_10k".into()];
    let resp = seam
        .send_json(
            Method::GET,
            "/v1/science/runs",
            &q,
            None,
            "fetch zen7_10k runs",
        )
        .await
        .unwrap_or_default();
    let (mut suites, mut measured) = (HashSet::new(), drift);
    for r in jrows(&resp, &["data", "runs"]) {
        if jstr(r, &["candidate_id", "candidate"]) == "zen7_10k" {
            let b = jstr(r, &["benchmark_id", "benchmark"]);
            if CURVE_SUITES.contains(&b) {
                suites.insert(b.to_string());
            }
            measured =
                measured.or_else(|| r.get("protected_canary_drift_pp").and_then(Value::as_f64));
        }
    }
    let mut evaluated_suites: Vec<String> = suites.into_iter().collect();
    evaluated_suites.sort();
    Ok(PromotionGate {
        zen7_10k_evaluated: !evaluated_suites.is_empty(),
        evaluated_suites,
        protected_canary_drift_pp: measured,
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn normalize_sha256_64(raw: &str, field: &str) -> Result<String> {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{field} must be a 64-hex SHA-256 digest (got {raw:?})");
    }
    Ok(hex.to_ascii_lowercase())
}

/// Fail-closed DirectEngineOnly check: refuses `api.hanzo.ai`, gateway hosts, and model aliases.
pub fn validate_direct_engine_target(engine_url: &str, model: &str) -> Result<String> {
    let base = engine_url.trim().trim_end_matches('/');
    let rest = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"));
    let Some(rest) = rest else {
        bail!("DirectEngineOnly: invalid URL {engine_url:?}");
    };
    let hp = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    let host = match hp.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => hp.split(':').next().unwrap_or(""),
    }
    .to_ascii_lowercase();
    if host.is_empty()
        || GATEWAY_HOSTS.contains(&host.as_str())
        || host.ends_with(".api.hanzo.ai")
        || host.ends_with(".gateway.hanzo.ai")
    {
        bail!("DirectEngineOnly: refusing gateway host {host:?}");
    }
    let m = model.trim().to_ascii_lowercase();
    if m.is_empty() || ALIAS_MODELS.contains(&m.as_str()) || m.contains("api.hanzo.ai") {
        bail!("DirectEngineOnly: refusing gateway/fallback model alias {model:?}");
    }
    Ok(base.to_string())
}

fn direct_client(base: &str, timeout: Duration) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    let local = ["http://127.0.0.1", "http://localhost", "http://[::1]"];
    if local.iter().any(|p| base.starts_with(p)) {
        b = b.no_proxy();
    }
    b.build().context("building direct engine HTTP client")
}

/// Pre-flight `GET {engine_url}/v1/learning/identity` 64-hex `base_model_sha256` verification.
pub async fn verify_engine_identity(
    engine_url: &str,
    expected_sha256: &str,
    bearer: Option<&str>,
) -> Result<EngineIdentity> {
    let base = validate_direct_engine_target(engine_url, "pinned-checkpoint")?;
    let expected = normalize_sha256_64(expected_sha256, "expected_sha256")?;
    let url = format!("{base}/v1/learning/identity");
    let mut req = direct_client(&base, Duration::from_secs(15))?.get(&url);
    if let Some(t) = bearer.filter(|t| !t.is_empty()) {
        req = req.bearer_auth(t);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("identity probe failed at {url}"))?;
    if !resp.status().is_success() {
        bail!(
            "identity probe {url} returned HTTP {}",
            resp.status().as_u16()
        );
    }
    let body: Value = resp
        .json()
        .await
        .with_context(|| format!("invalid JSON from {url}"))?;
    let got = normalize_sha256_64(
        jstr(&body, &["base_model_sha256"]),
        "engine base_model_sha256",
    )?;
    if got != expected {
        bail!("checkpoint SHA mismatch at {url}: expected {expected}, got {got}");
    }
    Ok(EngineIdentity {
        base_model_sha256: got,
        engine_build: jstr(&body, &["engine_build", "build"]).to_string(),
        model_id: jstr(&body, &["model_id", "model"]).to_string(),
    })
}

/// Exact Wilson score 95% confidence interval (`z = 1.959963984540054`).
pub fn wilson_ci_95(passed: usize, total: usize) -> (f64, f64) {
    if total == 0 {
        return (0.0, 1.0);
    }
    const Z: f64 = 1.959_963_984_540_054;
    let (n, z2) = (total as f64, Z * Z);
    let p = (passed as f64 / n).clamp(0.0, 1.0);
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (Z * ((p * (1.0 - p) / n) + (z2 / (4.0 * n * n))).sqrt()) / denom;
    ((center - half).max(0.0), (center + half).min(1.0))
}

/// Exact two-sided McNemar binomial p-value for discordant pairs `(n10, n01)`.
pub fn mcnemar_exact_p(n10: usize, n01: usize) -> f64 {
    let m = n10.saturating_add(n01);
    if m == 0 {
        return 1.0;
    }
    let mut log_term = -(m as f64) * std::f64::consts::LN_2;
    let mut tail = log_term.exp();
    for i in 1..=n10.min(n01) {
        log_term += ((m - i + 1) as f64).ln() - (i as f64).ln();
        tail += log_term.exp();
    }
    (2.0 * tail).min(1.0)
}

fn parse_delta(line: &str) -> Option<(Option<String>, Option<u64>, String)> {
    let data = line.strip_prefix("data:").map(str::trim)?;
    if data.is_empty() || data == "[DONE]" {
        return None;
    }
    let v: Value = serde_json::from_str(data).ok()?;
    let id = v.get("id").and_then(Value::as_str).map(str::to_string);
    let usage = v
        .pointer("/usage/completion_tokens")
        .and_then(Value::as_u64);
    let ptrs = [
        "/choices/0/delta/content",
        "/choices/0/delta/reasoning_content",
        "/choices/0/text",
    ];
    let text = ptrs
        .into_iter()
        .find_map(|p| v.pointer(p).and_then(Value::as_str))
        .unwrap_or("");
    Some((id, usage, text.to_string()))
}

async fn stream_chat_completion(
    client: &reqwest::Client,
    base: &str,
    bearer: Option<&str>,
    model: &str,
    item: &EvalItem,
    spec: &MatchedArmSpec,
) -> Result<SampleMeasurement> {
    let mut body = json!({
        "model": model,
        "stream": true,
        "stream_options": { "include_usage": true },
        "max_tokens": spec.max_tokens,
        "temperature": spec.temperature,
        "top_p": spec.top_p,
        "seed": spec.seed,
        "messages": [{ "role": "user", "content": item.prompt }],
    });
    if let Some(tools) = &item.tools {
        body["tools"] = tools.clone();
    }
    let start = Instant::now();
    let mut req = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&body);
    if let Some(t) = bearer.filter(|t| !t.is_empty()) {
        req = req.bearer_auth(t);
    }
    let mut resp = req.send().await.context("sending streaming completion")?;
    if resp.status().is_redirection() {
        bail!(
            "DirectEngineOnly: refusing HTTP {} redirect from {base}",
            resp.status().as_u16()
        );
    }
    if !resp.status().is_success() {
        bail!("engine completion returned HTTP {}", resp.status().as_u16());
    }
    let mut req_id = resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let (mut buf, mut out, mut ttft, mut toks, mut usage) =
        (String::new(), String::new(), None, 0u64, None);
    let deadline = start + Duration::from_secs(spec.timeout_secs.max(1));
    while let Some(chunk) = tokio::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        resp.chunk(),
    )
    .await??
    {
        buf.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim_end_matches('\r').to_string();
            buf.drain(..=nl);
            if let Some((id, u, text)) = parse_delta(&line) {
                if let Some(i) = id.filter(|_| req_id.is_empty()) {
                    req_id = i;
                }
                usage = u.or(usage);
                if !text.is_empty() {
                    ttft.get_or_insert_with(|| start.elapsed().as_secs_f64() * 1000.0);
                    toks += 1;
                    out.push_str(&text);
                }
            }
        }
    }
    let wall_ms = start.elapsed().as_secs_f64() * 1000.0;
    let tokens = usage.unwrap_or(toks);
    let exp = item.expected.trim();
    if exp.is_empty() {
        bail!("curve eval item `{}` has empty expected answer", item.id);
    }
    let Some(measured_ttft_ms) = ttft else {
        bail!(
            "curve eval item `{}` produced zero streamed tokens (refusing to fabricate TTFT)",
            item.id
        );
    };
    Ok(SampleMeasurement {
        id: item.id.clone(),
        passed: !out.trim().is_empty() && (out.trim() == exp || out.contains(exp)),
        ttft_ms: measured_ttft_ms,
        throughput_tok_s: if wall_ms > 0.0 && tokens > 0 {
            tokens as f64 / (wall_ms / 1000.0)
        } else {
            0.0
        },
        wall_ms,
        tokens,
        request_id: req_id,
        output: out,
    })
}

pub(crate) async fn file_run_or_spool(
    seam: &Seam,
    run_id: &str,
    payload: &Value,
    wal_dir: &Path,
) -> Result<Value> {
    let res = seam
        .send_json(
            Method::POST,
            "/v1/science/runs",
            &[],
            Some(payload.clone()),
            "file curve run",
        )
        .await;
    match res {
        Ok(resp) => Ok(json!({ "filed": true, "response": resp, "run": payload })),
        Err(err) => {
            let is_4xx = crate::commands::product::http_status_error(&err)
                .is_some_and(|h| (400..500).contains(&h.status));
            if is_4xx {
                return Err(err);
            }
            std::fs::create_dir_all(wal_dir)?;
            let path = wal_dir.join(format!("curve-{run_id}.json"));
            let bytes = serde_json::to_vec_pretty(payload)?;
            std::fs::write(&path, &bytes)?;
            Ok(json!({
                "filed": false,
                "spooled_wal": path.display().to_string(),
                "sha256": sha256_hex(&bytes),
                "error": err.to_string(),
                "run": payload,
            }))
        }
    }
}

pub(crate) async fn eval_curve(seam: &Seam, args: &CurveEvalArgs, wal_dir: &Path) -> Result<Value> {
    let target = find_checkpoint(&args.checkpoint)?;
    let suite = validate_suite(&args.suite)?;
    let base = validate_direct_engine_target(&args.engine_url, &args.model)?;
    if target.gated_by_10k {
        fetch_promotion_gate(seam, &args.study, args.canary_drift_pp)
            .await?
            .check(target.id)?;
    }
    let bearer = seam.current_token().ok();
    let identity = verify_engine_identity(&base, &args.expected_sha256, bearer.as_deref()).await?;
    let raw = std::fs::read_to_string(&args.items)?;
    let (mut items, mut p_acc, mut t_acc) = (Vec::new(), Vec::new(), Vec::new());
    for (i, line) in raw
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        let item: EvalItem =
            serde_json::from_str(line.trim()).with_context(|| format!("line {}", i + 1))?;
        if item.expected.trim().is_empty() {
            bail!(
                "line {}: curve eval item `{}` has empty expected answer",
                i + 1,
                item.id
            );
        }
        p_acc.extend_from_slice(item.id.as_bytes());
        p_acc.extend_from_slice(item.prompt.as_bytes());
        if let Some(t) = &item.tools {
            t_acc.extend_from_slice(t.to_string().as_bytes());
        }
        items.push(item);
    }
    if items.is_empty() {
        bail!("items file '{}' is empty", args.items.display());
    }
    let arm_spec = MatchedArmSpec {
        prompt_digest: sha256_hex(&p_acc),
        max_tokens: args.max_tokens,
        temperature: args.temperature,
        top_p: args.top_p,
        seed: args.seed,
        tools_digest: sha256_hex(&t_acc),
        timeout_secs: args.timeout_secs,
    };
    let baseline: Option<BTreeMap<String, bool>> = match &args.baseline_results {
        Some(path) => {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
            arm_spec.verify_matched(&serde_json::from_value(v["arm_spec"].clone())?)?;
            let pairs = jrows(&v, &["samples"])
                .iter()
                .filter_map(|s| Some((s.get("id")?.as_str()?.into(), s.get("passed")?.as_bool()?)));
            Some(pairs.collect())
        }
        None => None,
    };
    let client = direct_client(&base, Duration::from_secs(args.timeout_secs.max(5)))?;
    let mut samples = Vec::with_capacity(items.len());
    for item in &items {
        samples.push(
            stream_chat_completion(
                &client,
                &base,
                bearer.as_deref(),
                &args.model,
                item,
                &arm_spec,
            )
            .await?,
        );
    }
    let (n, passed) = (samples.len(), samples.iter().filter(|s| s.passed).count());
    let (ci_lo, ci_hi) = wilson_ci_95(passed, n);
    let mcnemar = baseline.map(|bm| {
        let (n10, n01) = samples
            .iter()
            .fold((0, 0), |(a, b), s| match (bm.get(&s.id), s.passed) {
                (Some(false), true) => (a + 1, b),
                (Some(true), false) => (a, b + 1),
                _ => (a, b),
            });
        json!({ "n10": n10, "n01": n01, "p_value": mcnemar_exact_p(n10, n01) })
    });
    let mut ttfts: Vec<f64> = samples.iter().map(|s| s.ttft_ms).collect();
    ttfts.sort_by(f64::total_cmp);
    let run_id = format!(
        "{}-{}-{}-{}",
        args.study,
        target.id,
        suite,
        Utc::now().timestamp_millis()
    );
    let receipt = json!({
        "run_id": run_id,
        "study_id": args.study,
        "benchmark_id": suite,
        "candidate_id": target.id,
        "mode": "confirmatory",
        "trainable": false,
        "exclusion_manifest": EXCLUSION_MANIFEST,
        "engine_identity": identity,
        "arm_spec": arm_spec,
        "n": n,
        "passed": passed,
        "pass_rate": passed as f64 / n as f64,
        "wilson_95_ci": [ci_lo, ci_hi],
        "mcnemar": mcnemar,
        "ttft_ms_p50": ttfts[ttfts.len() / 2],
        "throughput_tok_s_mean": samples.iter().map(|s| s.throughput_tok_s).sum::<f64>() / n as f64,
        "wall_ms_total": samples.iter().map(|s| s.wall_ms).sum::<f64>(),
        "samples": samples,
    });
    if let Some(out_path) = &args.out {
        std::fs::write(out_path, serde_json::to_vec_pretty(&receipt)?)?;
    }
    file_run_or_spool(seam, &run_id, &receipt, wal_dir).await
}
