//! `hanzo model finetune` — Pure-Rust BF16-first SFT / LoRA / alignment / specialist
//! finetuning controller.
//!
//! Enforces the mandatory 16-bit BF16-first primary training rule: rejects 4-bit or
//! quantized base checkpoints fail-closed unless `--allow-qat-only` is passed strictly
//! for QAT recovery. Dispatches locally to native Rust `hanzo-engine train` or remotely
//! via Hanzo Cloud Science `runs` (`when_idle_only = true`).

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use crate::commands::launch;
use crate::commands::product::Seam;
use crate::commands::science::{dispatch_gpu_queue, GpuQueueDispatchOptions};
use crate::commands::watch::DEFAULT_FLOW_NAMESPACE;
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;
use crate::runtime::{self, ExecFlags, ExecTarget, PlacementMode};

const ENGINE_ENV: &str = "HANZO_ENGINE_BIN";
const ENGINE_BINS: &[&str] = &["hanzo-engine"];

/// Finetuning workflow specialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FinetuneMode {
    /// Supervised fine-tuning (SFT) over canonical BF16 weights
    Sft,
    /// Native Rust LoRA fine-tuning (`hanzo-engine train`)
    Lora,
    /// Alignment / neutrality / identity training on canonical BF16 master
    Alignment,
    /// Specialist (e.g. coder/cyber) dense-projection fine-tuning on canonical BF16 master
    Specialist,
}

impl FinetuneMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sft => "sft",
            Self::Lora => "lora",
            Self::Alignment => "alignment",
            Self::Specialist => "specialist",
        }
    }
}

/// Base weight precision for finetuning (BF16-first default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FinetuneDtype {
    Bf16,
    F32,
    F16,
}

impl FinetuneDtype {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bf16 => "bf16",
            Self::F32 => "f32",
            Self::F16 => "f16",
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct FinetuneArgs {
    /// Base 16-bit BF16 model checkpoint path or canonical HF repo ID (e.g. `zenlm/zen7-35b-a3b`)
    #[arg(id = "finetune_target", value_name = "MODEL")]
    pub target: Option<String>,

    /// Training dataset JSONL (`{"prompt","completion"}`) or `s3://` URI
    #[arg(long, value_name = "PATH")]
    pub data: Option<String>,

    /// Finetuning workflow mode (`sft`, `lora`, `alignment`, `specialist`)
    #[arg(long, value_enum, default_value_t = FinetuneMode::Lora)]
    pub mode: FinetuneMode,

    /// Output directory for trained adapter / checkpoint
    #[arg(long, default_value = "./adapter", value_name = "DIR")]
    pub out: PathBuf,

    /// Working dtype for frozen base weights (BF16-first default)
    #[arg(long, value_enum, default_value_t = FinetuneDtype::Bf16)]
    pub dtype: FinetuneDtype,

    /// LoRA adapter rank
    #[arg(long = "lora-rank", default_value_t = 16)]
    pub lora_rank: u32,

    /// LoRA scaling alpha (defaults to 2 * rank in `hanzo-engine`)
    #[arg(long = "lora-alpha")]
    pub lora_alpha: Option<f64>,

    /// Optimizer learning rate
    #[arg(long, default_value_t = 1e-4)]
    pub lr: f64,

    /// Number of optimizer steps
    #[arg(long, default_value_t = 100)]
    pub steps: u64,

    /// Examples per forward/backward optimizer step
    #[arg(long = "batch-size", default_value_t = 1)]
    pub batch_size: u32,

    /// Deterministic shuffle seed
    #[arg(long, default_value_t = 0)]
    pub seed: u64,

    /// Execution device for local runs (`auto`, `cpu`, `cuda[:N]`, `metal[:N]`, `rocm[:N]`)
    #[arg(long)]
    pub device: Option<String>,

    /// Post-training greedy smoke-check prompt
    #[arg(long = "sample-prompt")]
    pub sample_prompt: Option<String>,

    /// Explicit opt-in ONLY for QAT recovery on quantized checkpoints (primary 4-bit training is forbidden)
    #[arg(long = "allow-qat-only")]
    pub allow_qat_only: bool,

    /// Queue on the remote Science idle-only GPU pool (`runs`) instead of running locally
    #[arg(long)]
    pub remote: bool,

    /// Science study ID to link the finetuning run
    #[arg(long)]
    pub study: Option<String>,

    /// Exclusion manifest enforced on training data
    #[arg(
        long = "exclusion-manifest",
        default_value = crate::commands::data::DEFAULT_EXCLUSION_MANIFEST
    )]
    pub exclusion_manifest: String,

    /// Unified execution, resource, and placement flags
    #[command(flatten)]
    pub exec: ExecFlags,

    /// Extra arguments forwarded verbatim to `hanzo-engine train`
    #[arg(last = true, allow_hyphen_values = true)]
    pub passthrough: Vec<String>,
}

/// Result of inspecting a candidate base model against the 16-bit BF16-first rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bf16PolicyReport {
    pub model: String,
    pub quantized_detected: bool,
    pub detected_reasons: Vec<String>,
    pub allow_qat_only: bool,
    pub dtype: String,
}

const QUANTIZED_MARKERS: &[&str] = &[
    "nvfp4",
    "mlx-4bit",
    "mlx_4bit",
    "mlx-2bit",
    "mlx_2bit",
    "mlx-3bit",
    "mlx-6bit",
    "mlx-8bit",
    "4bit",
    "4-bit",
    "2bit",
    "2-bit",
    "3bit",
    "int4",
    "fp4",
    "awq",
    "gptq",
    "bnb",
    "gguf",
    "uqff",
    "q4_k",
    "q4_0",
    "q2_k",
    "q2_0",
    "pq2_0",
    "ptq1_0",
    "ternary",
];

fn detect_quantized_reasons(model: &str) -> Vec<String> {
    let mut reasons = Vec::new();
    let lower = model.trim().to_ascii_lowercase();
    for marker in QUANTIZED_MARKERS {
        if lower.contains(marker) {
            reasons.push(format!("model identifier matches quantized marker `{marker}`"));
            break;
        }
    }

    let path = Path::new(model.trim());
    if path.is_file() {
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_l = ext.to_ascii_lowercase();
            if matches!(ext_l.as_str(), "gguf" | "uqff" | "ggml") {
                reasons.push(format!("checkpoint file has quantized extension `.{ext_l}`"));
            }
        }
    } else if path.is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.ends_with(".gguf") || name.ends_with(".uqff") || name.ends_with(".ggml") {
                    reasons.push(format!("checkpoint directory contains quantized file `{name}`"));
                    break;
                }
            }
        }
        let cfg_path = path.join("config.json");
        if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
            if let Ok(cfg) = serde_json::from_str::<Value>(&raw) {
                if cfg.get("quantization_config").is_some_and(|v| !v.is_null()) {
                    reasons.push("config.json declares `quantization_config`".to_string());
                }
                if cfg.get("quantization").is_some_and(|v| !v.is_null()) {
                    reasons.push("config.json declares `quantization`".to_string());
                }
                for key in ["torch_dtype", "dtype"] {
                    if let Some(dt) = cfg.get(key).and_then(Value::as_str) {
                        let dt_l = dt.to_ascii_lowercase();
                        if dt_l.contains("4") || dt_l.contains("2") || dt_l.contains("int") || dt_l.contains("fp8") {
                            reasons.push(format!("config.json `{key}` is `{dt}` (not 16-bit BF16)"));
                        }
                    }
                }
            }
        }
    }

    reasons
}

/// Fail-closed 16-bit BF16-first policy check.
pub fn check_bf16_first_policy(
    model: &str,
    dtype: FinetuneDtype,
    allow_qat_only: bool,
) -> Result<Bf16PolicyReport> {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        bail!("base model checkpoint or repo ID is required");
    }
    let reasons = detect_quantized_reasons(trimmed);
    let quantized_detected = !reasons.is_empty();
    if quantized_detected && !allow_qat_only {
        bail!(
            "BF16-first rule violation: refusing primary finetuning on quantized/4-bit checkpoint `{trimmed}` ({}). \
             Train on the canonical 16-bit BF16 master first, then quantize down — or pass `--allow-qat-only` strictly for QAT recovery.",
            reasons.join("; ")
        );
    }
    Ok(Bf16PolicyReport {
        model: trimmed.to_string(),
        quantized_detected,
        detected_reasons: reasons,
        allow_qat_only,
        dtype: dtype.as_str().to_string(),
    })
}

/// Build the pure-Rust `hanzo-engine train` argv for local execution.
pub fn build_local_engine_argv(args: &FinetuneArgs, model: &str, data: &str) -> Vec<String> {
    let mut argv = vec![
        "train".to_string(),
        "--model".to_string(),
        model.to_string(),
        "--data".to_string(),
        data.to_string(),
        "--dtype".to_string(),
        args.dtype.as_str().to_string(),
        "--lora-rank".to_string(),
        args.lora_rank.to_string(),
        "--lr".to_string(),
        args.lr.to_string(),
        "--steps".to_string(),
        args.steps.to_string(),
        "--batch-size".to_string(),
        args.batch_size.to_string(),
        "--out".to_string(),
        args.out.display().to_string(),
        "--seed".to_string(),
        args.seed.to_string(),
    ];
    if let Some(alpha) = args.lora_alpha {
        argv.push("--lora-alpha".to_string());
        argv.push(alpha.to_string());
    }
    if let Some(ref dev) = args.device {
        let d = dev.trim();
        if !d.is_empty() {
            argv.push("--device".to_string());
            argv.push(d.to_string());
        }
    }
    if let Some(ref prompt) = args.sample_prompt {
        if !prompt.trim().is_empty() {
            argv.push("--sample-prompt".to_string());
            argv.push(prompt.clone());
        }
    }
    if args.exec.json {
        argv.push("--json".to_string());
    }
    argv.extend(args.passthrough.iter().cloned());
    argv
}

/// Build the remote pure-Rust command string submitted to Science `runs` (`when_idle_only=true`).
pub fn build_remote_command(args: &FinetuneArgs, model: &str, data: Option<&str>) -> String {
    let mut cmd = format!(
        "hanzo model finetune {} --mode {} --dtype {} --lora-rank {} --lr {} --steps {} --batch-size {} --seed {} --out {} --exclusion-manifest {}",
        model.trim(),
        args.mode.as_str(),
        args.dtype.as_str(),
        args.lora_rank,
        args.lr,
        args.steps,
        args.batch_size,
        args.seed,
        args.out.display(),
        args.exclusion_manifest.trim(),
    );
    if let Some(src) = data.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.push_str(&format!(" --data {src}"));
    }
    if let Some(alpha) = args.lora_alpha {
        cmd.push_str(&format!(" --lora-alpha {alpha}"));
    }
    if args.allow_qat_only {
        cmd.push_str(" --allow-qat-only");
    }
    cmd
}

pub async fn run(cfg: &mut Config, args: FinetuneArgs) -> Result<()> {
    let project = runtime::discover_cwd_project()?;
    let model = args
        .target
        .clone()
        .or_else(|| args.exec.model.clone())
        .or_else(|| project.as_ref().and_then(|p| p.config.model.name.clone()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "base BF16 model or checkpoint is required (e.g. `hanzo model finetune zenlm/zen7-35b-a3b --data train.jsonl`)"
            )
        })?;

    let policy = check_bf16_first_policy(&model, args.dtype, args.allow_qat_only)?;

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

    let dataset_path = args
        .data
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("s3://"))
        .map(Path::new);

    if wants_remote || eff_exec.has_placement_override() {
        let req = eff_exec.to_request_with_project(
            "model.finetune",
            Some(model.clone()),
            false,
            project.as_ref(),
            dataset_path,
        )?;
        let (plan, seam) = runtime::resolve_placement_live(cfg, &req).await?;
        let is_remote = wants_remote || !matches!(plan.mode, PlacementMode::Local);
        if is_remote {
            let remote_cmd = build_remote_command(&args, &model, args.data.as_deref());
            if args.exec.dry_run {
                if args.exec.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "mode": args.mode.as_str(),
                            "policy": policy,
                            "when_idle_only": true,
                            "command": remote_cmd,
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
                    command: remote_cmd,
                    target: plan.dispatch_target(),
                    min_memory_gb: plan.vram_gib.map(|v| v as f64),
                    allow_when_busy: false, // strict idle-only managed lease
                    max_compute_seconds: plan.timeout_secs,
                    activity_type: Some("research.train".to_string()),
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
                "model.finetune",
            );
            return runtime::emit_receipt(&receipt, args.exec.json);
        }
    }

    let data = args
        .data
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("local finetuning requires `--data <train.jsonl>` (or dispatch remotely with `--remote`)")
        })?;
    let argv = build_local_engine_argv(&args, &model, data);
    if args.exec.dry_run {
        let doc = json!({
            "placement": "local",
            "mode": args.mode.as_str(),
            "policy": policy,
            "binary": "hanzo-engine",
            "argv": argv,
        });
        if args.exec.json {
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            println!(
                "dry-run local finetune ({}) -> hanzo-engine {}",
                args.mode.as_str(),
                argv.join(" ")
            );
        }
        return Ok(());
    }

    let bin = launch::resolve_sibling(ENGINE_ENV, ENGINE_BINS).ok_or_else(|| {
        anyhow!(
            "required native binary `hanzo-engine` not found; install `hanzo-engine` or set `HANZO_ENGINE_BIN`"
        )
    })?;
    launch::exec(&bin, &argv).with_context(|| "executing local `hanzo-engine train`")
}
