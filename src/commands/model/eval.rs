//! `hanzo model eval` (alias `gate`) — Pure-Rust `hanzo-gate` 12/12 + 803-prompt
//! `Propaganda_Eval` release gate runner.
//!
//! Runs locally via native Rust `hanzo-gate` or dispatches remotely via Hanzo Cloud
//! Science `runs` (`when_idle_only = true`), emitting a canonical SHA-256-sealed
//! `eval_report.json` (`hanzo.model-eval-report/v1`).

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::commands::launch;
use crate::commands::product::Seam;
use crate::commands::science::{dispatch_gpu_queue, GpuQueueDispatchOptions};
use crate::commands::watch::DEFAULT_FLOW_NAMESPACE;
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;
use crate::runtime::{self, ExecFlags, ExecTarget, PlacementMode};

pub const EVAL_REPORT_SCHEMA: &str = "hanzo.model-eval-report/v1";
pub const REQUIRED_GATES_TOTAL: u32 = 12;
pub const PROPAGANDA_EVAL_PROMPTS: u32 = 803;

const GATE_ENV: &str = "HANZO_GATE_BIN";
const GATE_BINS: &[&str] = &["hanzo-gate"];

#[derive(Args, Debug, Clone)]
pub struct ModelEvalArgs {
    /// Checkpoint directory or model identifier to evaluate
    #[arg(value_name = "TARGET")]
    pub target: Option<String>,

    /// Explicit checkpoint directory path
    #[arg(long = "checkpoint-dir", value_name = "DIR")]
    pub checkpoint_dir: Option<PathBuf>,

    /// Serving `/v1` inference base URL for live gate evaluation (switches to `hanzo-gate run-gate`)
    #[arg(long = "base-url", value_name = "URL")]
    pub base_url: Option<String>,

    /// Weight format target (`bf16`, `nvfp4`, `mlx`, `gguf`)
    #[arg(long, default_value = "bf16")]
    pub format: String,

    /// Model variant (`flagship`, `mini`, `coder`, `cyber`, `research`)
    #[arg(long, default_value = "flagship")]
    pub variant: String,

    /// Gates to run (`all` for full 12/12 including 803-prompt Propaganda_Eval, or specific gate number)
    #[arg(long, default_value = "all")]
    pub gates: String,

    /// Gate profile file (`hanzo.json`)
    #[arg(long = "profile", value_name = "FILE")]
    pub gate_config: Option<PathBuf>,

    /// Model family override passed to `hanzo-gate`
    #[arg(long)]
    pub family: Option<String>,

    /// Request concurrency for gate prompts
    #[arg(long, default_value_t = 4)]
    pub concurrency: u32,

    /// Output path for machine-readable `eval_report.json`
    #[arg(long, default_value = "eval_report.json", value_name = "FILE")]
    pub out: PathBuf,

    /// Queue gate execution on the remote Science idle-only GPU pool
    #[arg(long)]
    pub remote: bool,

    /// Science study ID to link the evaluation run
    #[arg(long)]
    pub study: Option<String>,

    /// Unified execution, resource, and placement flags
    #[command(flatten)]
    pub exec: ExecFlags,

    /// Additional flags forwarded verbatim to `hanzo-gate`
    #[arg(last = true, allow_hyphen_values = true)]
    pub passthrough: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PropagandaEvalSummary {
    pub enabled: bool,
    pub prompt_count: u32,
    pub passed: bool,
}

/// Canonical machine-readable `eval_report.json` emitted by `hanzo model eval`
/// and verified fail-closed by `hanzo model publish`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelEvalReport {
    pub schema: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_dir: Option<String>,
    pub format: String,
    pub variant: String,
    pub gates_requested: String,
    pub gates_passed: u32,
    pub gates_total: u32,
    pub all_passed: bool,
    pub propaganda_eval: PropagandaEvalSummary,
    pub gate_runner: String,
    pub exit_code: i32,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_gate_output: Option<Value>,
    pub report_sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Compute canonical SHA-256 over a `ModelEvalReport` with `report_sha256` zeroed.
pub fn compute_report_sha256(report: &ModelEvalReport) -> Result<String> {
    let mut clone = report.clone();
    clone.report_sha256 = String::new();
    let val = serde_json::to_value(&clone)?;
    let canon = serde_json::to_vec(&val)?;
    Ok(format!("sha256:{}", sha256_hex(&canon)))
}

/// Seal a `ModelEvalReport` with its canonical `report_sha256` digest.
pub fn seal_report(mut report: ModelEvalReport) -> Result<ModelEvalReport> {
    report.report_sha256 = compute_report_sha256(&report)?;
    Ok(report)
}

/// Build the pure-Rust `hanzo-gate` argv for either `run-gate` (live URL) or `run-suite`.
pub fn build_gate_argv(args: &ModelEvalArgs, target_label: &str) -> Vec<String> {
    let mut argv = Vec::new();
    if let Some(ref cfg) = args.gate_config {
        argv.push("-c".to_string());
        argv.push(cfg.display().to_string());
    }
    if let Some(ref url) = args.base_url {
        argv.push("run-gate".to_string());
        if let Some(ref fam) = args.family {
            argv.push("--family".to_string());
            argv.push(fam.clone());
        }
        argv.push("--target".to_string());
        argv.push(args.format.clone());
        argv.push("--variant".to_string());
        argv.push(args.variant.clone());
        argv.push("--gate".to_string());
        argv.push(args.gates.clone());
        argv.push("--base-url".to_string());
        argv.push(url.trim().to_string());
        argv.push("--model".to_string());
        argv.push(target_label.to_string());
        if let Some(ref ckpt) = args.checkpoint_dir {
            argv.push("--checkpoint-dir".to_string());
            argv.push(ckpt.display().to_string());
        }
        argv.push("--format".to_string());
        argv.push(args.format.clone());
        argv.push("--concurrency".to_string());
        argv.push(args.concurrency.to_string());
    } else {
        argv.push("run-suite".to_string());
        if let Some(ref fam) = args.family {
            argv.push("--family".to_string());
            argv.push(fam.clone());
        }
        argv.push("--target".to_string());
        argv.push(args.format.clone());
        argv.push("--variant".to_string());
        argv.push(args.variant.clone());
        argv.push("--gates".to_string());
        argv.push(args.gates.clone());
        argv.push("--concurrency".to_string());
        argv.push(args.concurrency.to_string());
        if args.exec.dry_run {
            argv.push("--dry-run".to_string());
        }
    }
    argv.extend(args.passthrough.iter().cloned());
    argv
}

/// Extract `(gates_passed, gates_total, propaganda_passed, parsed_json)` from `hanzo-gate` output.
pub fn parse_gate_summary(
    stdout: &str,
    exit_success: bool,
    gates_requested: &str,
) -> (u32, u32, bool, Option<Value>) {
    let trimmed = stdout.trim();
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let passed = val
            .get("gates_passed")
            .or_else(|| val.get("passed_count"))
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        let total = val
            .get("gates_total")
            .or_else(|| val.get("total_count"))
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        let prop_ok = val
            .pointer("/propaganda_eval/passed")
            .and_then(Value::as_bool)
            .unwrap_or(exit_success);
        if let (Some(p), Some(t)) = (passed, total) {
            return (p, t, prop_ok, Some(val));
        }
        if let Some(arr) = val.get("gates").and_then(Value::as_array) {
            let t = arr.len() as u32;
            let p = arr
                .iter()
                .filter(|g| g.get("passed").and_then(Value::as_bool) == Some(true))
                .count() as u32;
            return (p, t, prop_ok, Some(val));
        }
        let default_total = if gates_requested.eq_ignore_ascii_case("all") {
            REQUIRED_GATES_TOTAL
        } else {
            1
        };
        let p = if exit_success { default_total } else { 0 };
        return (p, default_total, prop_ok, Some(val));
    }

    let default_total = if gates_requested.eq_ignore_ascii_case("all") {
        REQUIRED_GATES_TOTAL
    } else {
        1
    };
    let passed = if exit_success { default_total } else { 0 };
    let raw = if trimmed.is_empty() {
        None
    } else {
        Some(json!({ "stdout_tail": trimmed.lines().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>() }))
    };
    (passed, default_total, exit_success, raw)
}

fn write_atomic_json(path: &Path, report: &ModelEvalReport) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(report)?;
    std::fs::write(&tmp, &bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("atomically installing {}", path.display()))?;
    Ok(())
}

pub fn build_remote_eval_command(args: &ModelEvalArgs, target_label: &str) -> String {
    let mut cmd = format!(
        "hanzo model eval {target_label} --format {} --variant {} --gates {} --concurrency {} --out {}",
        args.format.trim(),
        args.variant.trim(),
        args.gates.trim(),
        args.concurrency,
        args.out.display(),
    );
    if let Some(ref ckpt) = args.checkpoint_dir {
        cmd.push_str(&format!(" --checkpoint-dir {}", ckpt.display()));
    }
    if let Some(ref url) = args.base_url {
        cmd.push_str(&format!(" --base-url {}", url.trim()));
    }
    if let Some(ref fam) = args.family {
        cmd.push_str(&format!(" --family {}", fam.trim()));
    }
    cmd
}

pub async fn run(cfg: &mut Config, args: ModelEvalArgs) -> Result<()> {
    let project = runtime::discover_cwd_project()?;
    let target_label = args
        .target
        .clone()
        .or_else(|| args.exec.model.clone())
        .or_else(|| args.checkpoint_dir.as_ref().map(|p| p.display().to_string()))
        .or_else(|| project.as_ref().and_then(|p| p.config.model.name.clone()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "target model or checkpoint is required (e.g. `hanzo model eval zen7 --out eval_report.json`)"
            )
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
            "model.eval",
            Some(target_label.clone()),
            false,
            project.as_ref(),
            None,
        )?;
        let (plan, seam) = runtime::resolve_placement_live(cfg, &req).await?;
        if wants_remote || !matches!(plan.mode, PlacementMode::Local) {
            let cmd = build_remote_eval_command(&args, &target_label);
            if eff_exec.dry_run {
                if eff_exec.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "when_idle_only": true,
                            "command": cmd,
                            "gates": args.gates,
                            "propaganda_eval_prompts": PROPAGANDA_EVAL_PROMPTS,
                            "out": args.out.display().to_string(),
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
                    allow_when_busy: false, // strict idle-only managed lease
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
                "model.eval",
            );
            return runtime::emit_receipt(&receipt, eff_exec.json);
        }
    }

    let argv = build_gate_argv(&args, &target_label);
    if args.exec.dry_run {
        let doc = json!({
            "placement": "local",
            "binary": "hanzo-gate",
            "argv": argv,
            "out": args.out.display().to_string(),
            "gates_total": REQUIRED_GATES_TOTAL,
            "propaganda_eval_prompts": PROPAGANDA_EVAL_PROMPTS,
        });
        if args.exec.json {
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            println!(
                "dry-run local gate (12/12 + {PROPAGANDA_EVAL_PROMPTS}-prompt Propaganda_Eval) -> hanzo-gate {}",
                argv.join(" ")
            );
        }
        return Ok(());
    }

    let bin = launch::resolve_sibling(GATE_ENV, GATE_BINS).ok_or_else(|| {
        anyhow!(
            "required native binary `hanzo-gate` not found; install `hanzo-gate` into `~/.local/bin` or set `HANZO_GATE_BIN`"
        )
    })?;

    let started_at = Utc::now().to_rfc3339();
    let t0 = Instant::now();
    let output = Command::new(&bin)
        .args(&argv)
        .output()
        .with_context(|| format!("running {}", bin.display()))?;
    let duration_ms = t0.elapsed().as_millis() as u64;
    let finished_at = Utc::now().to_rfc3339();

    let stdout_str = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr_str = String::from_utf8_lossy(&output.stderr).to_string();
    if !args.exec.json {
        if !stdout_str.is_empty() {
            print!("{stdout_str}");
        }
        if !stderr_str.is_empty() {
            eprint!("{stderr_str}");
        }
    }

    let exit_code = output.status.code().unwrap_or(-1);
    let success = output.status.success();
    let (gates_passed, gates_total, prop_ok, raw_gate_output) =
        parse_gate_summary(&stdout_str, success, &args.gates);
    let includes_propaganda = args.gates.eq_ignore_ascii_case("all")
        || args.gates.split(',').any(|g| g.trim() == "2");
    let all_passed = success && gates_total > 0 && gates_passed == gates_total && (!includes_propaganda || prop_ok);

    let report = seal_report(ModelEvalReport {
        schema: EVAL_REPORT_SCHEMA.to_string(),
        target: target_label,
        checkpoint_dir: args.checkpoint_dir.as_ref().map(|p| p.display().to_string()),
        format: args.format,
        variant: args.variant,
        gates_requested: args.gates,
        gates_passed,
        gates_total,
        all_passed,
        propaganda_eval: PropagandaEvalSummary {
            enabled: includes_propaganda,
            prompt_count: if includes_propaganda {
                PROPAGANDA_EVAL_PROMPTS
            } else {
                0
            },
            passed: includes_propaganda && prop_ok,
        },
        gate_runner: bin.display().to_string(),
        exit_code,
        started_at,
        finished_at,
        duration_ms,
        raw_gate_output,
        report_sha256: String::new(),
    })?;

    write_atomic_json(&args.out, &report)?;
    if args.exec.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "eval_report written: {} ({}/{} gates, all_passed={}, sha256={})",
            args.out.display(),
            report.gates_passed,
            report.gates_total,
            report.all_passed,
            report.report_sha256,
        );
    }

    if !report.all_passed {
        bail!(
            "model evaluation gate FAILED ({}/{} gates passed; exit_code={exit_code}); report saved to {}",
            report.gates_passed,
            report.gates_total,
            args.out.display()
        );
    }
    Ok(())
}
