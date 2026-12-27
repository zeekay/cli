//! `hanzo model bench` — Pure-Rust wrapper around `hanzo-engine bench` with automatic
//! unified-memory `--pa-context-len` safety guard and SHA-256-sealed Science receipt
//! recording.

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use clap::Args;
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::commands::launch;
use crate::commands::product::Seam;
use crate::commands::science::{dispatch_gpu_queue, GpuQueueDispatchOptions};
use crate::commands::watch::DEFAULT_FLOW_NAMESPACE;
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;
use crate::runtime::{self, ExecFlags, ExecTarget, PlacementMode};

pub const BENCH_RECEIPT_SCHEMA: &str = "hanzo.model-bench-receipt/v1";

const ENGINE_ENV: &str = "HANZO_ENGINE_BIN";
const ENGINE_BINS: &[&str] = &["hanzo-engine"];

#[derive(Args, Debug, Clone)]
pub struct ModelBenchArgs {
    /// Model ID, alias, or local checkpoint path
    #[arg(value_name = "MODEL")]
    pub target: Option<String>,

    /// Model format (`plain`, `gguf`, `ggml`)
    #[arg(long)]
    pub format: Option<String>,

    /// Quantized GGUF/GGML filename(s) (semicolon-separated)
    #[arg(short = 'f', long = "quantized-file")]
    pub quantized_file: Option<String>,

    /// Local tokenizer.json path
    #[arg(short = 't', long = "tokenizer")]
    pub tokenizer: Option<PathBuf>,

    /// Prefill prompt length(s) (default: 512)
    #[arg(long = "prompt-len", default_value_t = 512)]
    pub prompt_len: u32,

    /// Decode generation length(s) (default: 128)
    #[arg(long = "gen-len", default_value_t = 128)]
    pub gen_len: u32,

    /// Benchmark repetitions (default: 5)
    #[arg(long, default_value_t = 5)]
    pub repetitions: u32,

    /// Concurrent requests per repetition (default: 1)
    #[arg(long, default_value_t = 1)]
    pub concurrency: u32,

    /// PagedAttention context length (auto-guarded on unified-memory hosts)
    #[arg(long = "pa-context-len")]
    pub pa_context_len: Option<u64>,

    /// Override detected unified memory capacity in GiB (for safety-guard calculation)
    #[arg(long = "unified-memory-gb")]
    pub unified_memory_gb: Option<u64>,

    /// Disable automatic unified-memory `--pa-context-len` safety clamping
    #[arg(long = "no-pa-guard")]
    pub no_pa_guard: bool,

    /// Write raw `hanzo-engine bench` JSON output here
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// Write SHA-256-sealed Science benchmark receipt here (defaults to `~/.hanzo/science/receipts/`)
    #[arg(long = "receipt-out", value_name = "FILE")]
    pub receipt_out: Option<PathBuf>,

    /// Science study ID to attach the benchmark receipt to
    #[arg(long)]
    pub study: Option<String>,

    /// Queue benchmark remotely on the Science idle-only GPU pool
    #[arg(long)]
    pub remote: bool,

    /// Unified execution, resource, and placement flags
    #[command(flatten)]
    pub exec: ExecFlags,

    /// Extra arguments passed through to `hanzo-engine bench`
    #[arg(last = true, allow_hyphen_values = true)]
    pub passthrough: Vec<String>,
}

/// Host unified-memory detection result used for PagedAttention safety guarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedMemoryInfo {
    pub is_unified: bool,
    pub total_gib: Option<u64>,
    pub source: String,
}

/// Outcome of applying the unified-memory `--pa-context-len` guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaGuardOutcome {
    pub effective_pa_context_len: Option<u64>,
    pub safe_cap: Option<u64>,
    pub guarded: bool,
    pub note: Option<String>,
}

/// SHA-256-sealed Science benchmark receipt (`hanzo.model-bench-receipt/v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelBenchReceipt {
    pub schema: String,
    pub model: String,
    pub engine_bin: String,
    pub engine_argv: Vec<String>,
    pub unified_memory: UnifiedMemoryInfo,
    pub pa_guard: PaGuardOutcome,
    pub prompt_len: u32,
    pub gen_len: u32,
    pub repetitions: u32,
    pub concurrency: u32,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub study_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_bench_json: Option<Value>,
    pub receipt_sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Compute a safe PagedAttention context-length ceiling for a unified-memory host.
pub fn safe_pa_context_cap(total_gib: u64) -> u64 {
    match total_gib {
        0..=32 => 4_096,
        33..=64 => 8_192,
        65..=128 => 16_384,
        129..=256 => 32_768,
        _ => 65_536,
    }
}

/// Detect whether this host uses unified memory (Apple Silicon, DGX Spark / GB10, Strix Halo).
pub fn detect_unified_memory(override_gib: Option<u64>) -> UnifiedMemoryInfo {
    if let Some(gib) = override_gib {
        return UnifiedMemoryInfo {
            is_unified: true,
            total_gib: Some(gib),
            source: "cli-override".to_string(),
        };
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let total_gib = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|bytes| bytes / (1024 * 1024 * 1024));
        return UnifiedMemoryInfo {
            is_unified: true,
            total_gib,
            source: "apple-silicon-sysctl".to_string(),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let mem_gib = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
            s.lines().find_map(|line| {
                let rest = line.strip_prefix("MemTotal:")?;
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                Some(kb / (1024 * 1024))
            })
        });
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_unified = cfg!(target_arch = "aarch64")
            || cpuinfo.contains("strix halo")
            || cpuinfo.contains("gb10")
            || cpuinfo.contains("grace");
        return UnifiedMemoryInfo {
            is_unified,
            total_gib: mem_gib,
            source: if is_unified {
                "linux-unified-meminfo".to_string()
            } else {
                "linux-discrete".to_string()
            },
        };
    }

    #[allow(unreachable_code)]
    UnifiedMemoryInfo {
        is_unified: false,
        total_gib: None,
        source: "unknown".to_string(),
    }
}

/// Apply automatic unified-memory `--pa-context-len` safety guarding.
pub fn guard_pa_context_len(
    requested: Option<u64>,
    mem: &UnifiedMemoryInfo,
    no_pa_guard: bool,
    passthrough: &[String],
) -> PaGuardOutcome {
    let passthrough_sets_pa = passthrough
        .iter()
        .any(|a| a == "--pa-context-len" || a.starts_with("--pa-context-len="));
    if no_pa_guard || !mem.is_unified {
        return PaGuardOutcome {
            effective_pa_context_len: requested,
            safe_cap: None,
            guarded: false,
            note: None,
        };
    }
    let gib = mem.total_gib.unwrap_or(64);
    let cap = safe_pa_context_cap(gib);
    if passthrough_sets_pa && requested.is_none() {
        return PaGuardOutcome {
            effective_pa_context_len: None,
            safe_cap: Some(cap),
            guarded: false,
            note: Some(format!(
                "passthrough sets --pa-context-len directly (unified memory {gib} GiB safe cap={cap})"
            )),
        };
    }
    match requested {
        None => PaGuardOutcome {
            effective_pa_context_len: Some(cap),
            safe_cap: Some(cap),
            guarded: true,
            note: Some(format!(
                "unified-memory guard ({gib} GiB via {}): auto-set --pa-context-len {cap}",
                mem.source
            )),
        },
        Some(req) if req > cap => PaGuardOutcome {
            effective_pa_context_len: Some(cap),
            safe_cap: Some(cap),
            guarded: true,
            note: Some(format!(
                "unified-memory guard ({gib} GiB): clamped --pa-context-len {req} -> {cap} (pass --no-pa-guard to override)"
            )),
        },
        Some(req) => PaGuardOutcome {
            effective_pa_context_len: Some(req),
            safe_cap: Some(cap),
            guarded: false,
            note: None,
        },
    }
}

/// Build the pure-Rust `hanzo-engine bench` argv.
pub fn build_bench_argv(
    args: &ModelBenchArgs,
    model: &str,
    pa_guard: &PaGuardOutcome,
    json_out: &Path,
) -> Vec<String> {
    let mut argv = vec![
        "bench".to_string(),
        "-m".to_string(),
        model.to_string(),
        "--prompt-len".to_string(),
        args.prompt_len.to_string(),
        "--gen-len".to_string(),
        args.gen_len.to_string(),
        "--repetitions".to_string(),
        args.repetitions.to_string(),
        "--concurrency".to_string(),
        args.concurrency.to_string(),
        "--json".to_string(),
        json_out.display().to_string(),
    ];
    if let Some(ref fmt) = args.format {
        argv.push("--format".to_string());
        argv.push(fmt.trim().to_string());
    }
    if let Some(ref f) = args.quantized_file {
        argv.push("-f".to_string());
        argv.push(f.trim().to_string());
    }
    if let Some(ref tok) = args.tokenizer {
        argv.push("-t".to_string());
        argv.push(tok.display().to_string());
    }
    if let Some(pa_ctx) = pa_guard.effective_pa_context_len {
        argv.push("--pa-context-len".to_string());
        argv.push(pa_ctx.to_string());
    }
    argv.extend(args.passthrough.iter().cloned());
    argv
}

pub fn seal_bench_receipt(mut receipt: ModelBenchReceipt) -> Result<ModelBenchReceipt> {
    receipt.receipt_sha256 = String::new();
    let canon = serde_json::to_vec(&receipt)?;
    receipt.receipt_sha256 = format!("sha256:{}", sha256_hex(&canon));
    Ok(receipt)
}

fn default_receipt_path() -> PathBuf {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    crate::paths::hanzo_home()
        .join("science")
        .join("receipts")
        .join(format!("bench-{ts}.json"))
}

pub fn build_remote_bench_command(
    args: &ModelBenchArgs,
    model: &str,
    pa_ctx: Option<u64>,
) -> String {
    let mut cmd = format!(
        "hanzo model bench {} --prompt-len {} --gen-len {} --repetitions {} --concurrency {}",
        model.trim(),
        args.prompt_len,
        args.gen_len,
        args.repetitions,
        args.concurrency,
    );
    if let Some(ref fmt) = args.format {
        cmd.push_str(&format!(" --format {}", fmt.trim()));
    }
    if let Some(pa) = pa_ctx {
        cmd.push_str(&format!(" --pa-context-len {pa}"));
    }
    if let Some(ref study) = args.study {
        cmd.push_str(&format!(" --study {}", study.trim()));
    }
    cmd
}

async fn try_record_cloud_receipt(cfg: &mut Config, receipt: &ModelBenchReceipt) -> Option<String> {
    let study_id = receipt.study_id.as_deref()?;
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await.ok()?;
    let path = format!("/v1/research/studies/{study_id}/artifacts");
    let body = json!({
        "kind": "benchmark_receipt",
        "schema": BENCH_RECEIPT_SCHEMA,
        "sha256": receipt.receipt_sha256,
        "payload": receipt,
    });
    let resp = seam
        .send_json(
            Method::POST,
            &path,
            &[],
            Some(body),
            "recording benchmark receipt",
        )
        .await
        .ok()?;
    resp.get("id")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or(Some(path))
}

pub async fn run(cfg: &mut Config, args: ModelBenchArgs) -> Result<()> {
    let project = runtime::discover_cwd_project()?;
    let model = args
        .target
        .clone()
        .or_else(|| args.exec.model.clone())
        .or_else(|| project.as_ref().and_then(|p| p.config.model.name.clone()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("model ID or checkpoint path is required (e.g. `hanzo model bench zen7`)")
        })?;

    let mut eff_exec = args.exec.clone();
    let wants_remote = args.remote
        || eff_exec.gpu.is_some()
        || matches!(
            eff_exec.on,
            Some(ExecTarget::Cloud) | Some(ExecTarget::Node(_))
        );
    if wants_remote && eff_exec.on.is_none() {
        eff_exec.on = Some(ExecTarget::Cloud);
    }

    if wants_remote || eff_exec.has_placement_override() {
        let req = eff_exec.to_request_with_project(
            "model.bench",
            Some(model.clone()),
            false,
            project.as_ref(),
            None,
        )?;
        let (plan, seam) = runtime::resolve_placement_live(cfg, &req).await?;
        if wants_remote || !matches!(plan.mode, PlacementMode::Local) {
            let cmd = build_remote_bench_command(&args, &model, args.pa_context_len);
            if eff_exec.dry_run {
                if eff_exec.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "when_idle_only": true,
                            "command": cmd,
                            "placement": plan,
                        }))?
                    );
                    return Ok(());
                }
                return runtime::emit_plan(&plan, false);
            }
            let seam = match seam {
                Some(s) => s,
                None => Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?,
            };
            let out = dispatch_gpu_queue(
                &seam,
                &GpuQueueDispatchOptions {
                    command: cmd,
                    target: plan.dispatch_target(),
                    min_memory_gb: plan.vram_gib.map(|v| v as f64),
                    allow_when_busy: false,
                    max_compute_seconds: plan.timeout_secs,
                    activity_type: Some("research.bench".to_string()),
                    namespace: Some(DEFAULT_FLOW_NAMESPACE.to_string()),
                    study_id: args.study.clone(),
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
                DEFAULT_FLOW_NAMESPACE,
                Some(&plan.display_target),
                "model.bench",
            );
            return runtime::emit_receipt(&receipt, eff_exec.json);
        }
    }

    let mem = detect_unified_memory(args.unified_memory_gb);
    let pa_guard = guard_pa_context_len(args.pa_context_len, &mem, args.no_pa_guard, &args.passthrough);
    if let Some(ref note) = pa_guard.note {
        if !args.exec.json {
            eprintln!("[model bench] {note}");
        }
    }

    let receipt_path = args.receipt_out.clone().unwrap_or_else(default_receipt_path);
    let raw_out_path = args
        .out
        .clone()
        .unwrap_or_else(|| receipt_path.with_extension("raw.json"));
    let argv = build_bench_argv(&args, &model, &pa_guard, &raw_out_path);

    if args.exec.dry_run {
        let doc = json!({
            "placement": "local",
            "binary": "hanzo-engine",
            "argv": argv,
            "unified_memory": mem,
            "pa_guard": pa_guard,
            "receipt_out": receipt_path.display().to_string(),
        });
        if args.exec.json {
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            println!("dry-run local bench -> hanzo-engine {}", argv.join(" "));
        }
        return Ok(());
    }

    if let Some(parent) = raw_out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bin = launch::resolve_sibling(ENGINE_ENV, ENGINE_BINS).ok_or_else(|| {
        anyhow!(
            "required native binary `hanzo-engine` not found; install `hanzo-engine` or set `HANZO_ENGINE_BIN`"
        )
    })?;

    let started_at = Utc::now().to_rfc3339();
    let t0 = Instant::now();
    launch::exec(&bin, &argv).with_context(|| "executing `hanzo-engine bench`")?;
    let duration_ms = t0.elapsed().as_millis() as u64;
    let finished_at = Utc::now().to_rfc3339();

    let raw_bench_json = std::fs::read_to_string(&raw_out_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());

    let receipt = seal_bench_receipt(ModelBenchReceipt {
        schema: BENCH_RECEIPT_SCHEMA.to_string(),
        model,
        engine_bin: bin.display().to_string(),
        engine_argv: argv,
        unified_memory: mem,
        pa_guard,
        prompt_len: args.prompt_len,
        gen_len: args.gen_len,
        repetitions: args.repetitions,
        concurrency: args.concurrency,
        started_at,
        finished_at,
        duration_ms,
        study_id: args.study.clone(),
        raw_bench_json,
        receipt_sha256: String::new(),
    })?;

    if let Some(parent) = receipt_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt)?)
        .with_context(|| format!("writing bench receipt {}", receipt_path.display()))?;

    let cloud_ref = try_record_cloud_receipt(cfg, &receipt).await;
    if args.exec.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "receipt": receipt,
                "receipt_path": receipt_path.display().to_string(),
                "cloud_receipt": cloud_ref,
            }))?
        );
    } else {
        println!(
            "Science bench receipt recorded: {} (sha256={}{})",
            receipt_path.display(),
            receipt.receipt_sha256,
            cloud_ref
                .as_deref()
                .map(|r| format!(", cloud={r}"))
                .unwrap_or_default()
        );
    }
    Ok(())
}
