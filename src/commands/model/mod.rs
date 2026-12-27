//! Unified pure-Rust `hanzo model` weight-lifecycle control plane.
//!
//! Covers the complete model weight lifecycle with ZERO Python anywhere:
//! `train`, `finetune`, `distill`, `edit`, `quantize`, `qat`, `soup`, `merge`,
//! `autotune`, `eval` (alias `gate`), `bench`, `pack`, `publish`, `learn`,
//! `weights`, `serve`, `list`, `pull`, `inspect`, `status`, `load`, `unload`, `swap`.

pub mod autotune;
pub mod bench;
pub mod eval;
pub mod finetune;
pub mod publish;

#[cfg(test)]
mod tests;

use anyhow::Result;
use clap::Subcommand;
use serde_json::json;

use crate::commands::lifecycle::resources;
use crate::commands::product::Seam;
use crate::commands::science::{dispatch_gpu_queue, GpuQueueDispatchOptions};
use crate::{commands, config, iam, runtime};

#[derive(Subcommand)]
pub(crate) enum ModelCommands {
    /// Queue or launch a model training run (`runs`)
    Train {
        /// Target model or checkpoint identifier (e.g. `zen7`, `zen7_10k`)
        #[arg(id = "train_target", value_name = "MODEL")]
        target: Option<String>,
        /// Target model or checkpoint identifier (e.g. `zen7_10k`)
        #[arg(long)]
        checkpoint: Option<String>,
        /// Training dataset path or `s3://` URI
        #[arg(long)]
        from: Option<String>,
        /// Number of training steps
        #[arg(long, default_value_t = 1000)]
        steps: u64,
        /// Exclusion manifest enforced on training data
        #[arg(long = "exclusion-manifest", default_value = commands::data::DEFAULT_EXCLUSION_MANIFEST)]
        exclusion_manifest: String,
        /// Science study ID to link the training run
        #[arg(long)]
        study: Option<String>,
        /// Unified execution, resource, and placement flags
        #[command(flatten)]
        exec: crate::runtime::ExecFlags,
    },
    /// BF16-first SFT / LoRA / alignment / specialist finetuning (local `hanzo-engine` or remote Science `runs`)
    Finetune(Box<finetune::FinetuneArgs>),
    /// Queue a model distillation run (`runs`)
    Distill {
        /// Teacher model ID or checkpoint
        #[arg(long)]
        teacher: String,
        /// Student model ID or checkpoint
        #[arg(long)]
        student: String,
        /// Training/distillation corpus path or `s3://` URI
        #[arg(long)]
        from: Option<String>,
        /// Science study ID to link the distillation run
        #[arg(long)]
        study: Option<String>,
        /// Unified execution, resource, and placement flags
        #[command(flatten)]
        exec: crate::runtime::ExecFlags,
    },
    /// Weight-space programming and surgical model editing (`wsp`)
    #[command(disable_help_flag = true)]
    Edit(commands::forward::Forward),
    /// Pure-Rust model quantization (`safetensors`, `codecs-check`, `gguf`, `uqff`)
    #[command(disable_help_flag = true)]
    Quantize {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust BF16-teacher STE/KL quantization-aware training recovery (`recover`, `capture-teacher`, `merge-gguf`, `distill`)
    #[command(disable_help_flag = true)]
    Qat {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust weight composition and evolutionary delta soups (`soup`, `pareto-soup`, `compose`, `project`, `aggregate`, `compress`)
    #[command(disable_help_flag = true)]
    Soup {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pure-Rust streaming PEFT LoRA merge (`lora`), GGUF merge (`gguf`), or safetensors delta fusion (`safetensors`)
    #[command(disable_help_flag = true)]
    Merge {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Wave-7 native hardware discovery and closed-loop autotuner profile inspection/calibration
    Autotune(Box<autotune::AutotuneArgs>),
    /// Pure-Rust `hanzo-gate` 12/12 + 803-prompt Propaganda_Eval release gate emitting `eval_report.json`
    #[command(visible_alias = "gate")]
    Eval(Box<eval::ModelEvalArgs>),
    /// Native `hanzo-engine bench` with unified-memory `--pa-context-len` safety guard & Science receipt recording
    Bench(Box<bench::ModelBenchArgs>),
    /// Pure-Rust packaging, strict audit, SHA256SUMS, specialist proof, and HF release
    #[command(disable_help_flag = true)]
    Pack {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Fail-closed release publisher (12/12 `eval_report.json`, `SHA256SUMS`, zero `qwen`, zero `PQ2_0`/`Q2_0`/`mlx-2bit`, `zenlm/*`)
    Publish(Box<publish::PublishArgs>),
    /// Pure-Rust continuous learning (`status|consent|skills|inspect|export|import|rollback|reset|budget`)
    Learn(commands::learn::LearnArgs),
    /// Manage continuous project-local Zen 7 weights (`.hanzo/weights/` & `.hanzo/memory/`)
    Weights {
        #[command(subcommand)]
        command: hanzo_gen::learning::cli::WeightsSubcommand,
    },
    /// Serve a model on a local `/v1` inference endpoint or remote fleet node
    Serve {
        /// Model ID or alias to serve
        #[arg(id = "serve_target", value_name = "MODEL")]
        model: String,
        #[arg(long, value_name = "FILE")]
        overlay: Option<String>,
        /// Unified execution, resource, and placement flags
        #[command(flatten)]
        exec: crate::runtime::ExecFlags,
        #[arg(last = true, allow_hyphen_values = true)]
        passthrough: Vec<String>,
    },
    /// List cached and active local AI models
    List {
        #[arg(long)]
        json: bool,
    },
    /// Pull model weights into the shared Hugging Face cache (pure Rust)
    Pull {
        model: String,
        #[arg(long, default_value = "local")]
        node: String,
    },
    /// Inspect model metadata, local cache snapshot, or serving engine `/v1/learning/identity`
    Inspect {
        /// Model ID or alias (e.g. `zen7`, `zen7-coder`)
        model: String,
        /// Engine base URL for live checkpoint identity verification
        #[arg(long = "engine-url", default_value = commands::learn::DEFAULT_ENGINE_URL)]
        engine_url: String,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// The engine this machine's hanzod runs: what it serves, which build, the lease on the GPU
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Start the engine, or move it onto another model
    Load { model: Option<String> },
    /// Stop the engine, and keep it stopped until `load` or `swap`
    Unload,
    /// Drain, stop, start another build or checkpoint, verify it; on failure the old one returns
    Swap {
        /// The build to run: `hanzo-engine-<VERSION>` beside the one in use
        #[arg(long)]
        version: Option<String>,
        /// The checkpoint directory the primary model of the engine config is moved onto
        #[arg(long, value_name = "DIR")]
        checkpoint: Option<String>,
        /// The base_model_sha256 the new engine must report
        #[arg(long)]
        sha256: Option<String>,
        /// Seconds to wait for requests in flight before giving up (the engine is then untouched)
        #[arg(long, value_name = "SECS")]
        drain: Option<u64>,
        /// Seconds to wait for unified memory to be admitted; nothing running is stopped to make room
        #[arg(long = "wait-memory", value_name = "SECS")]
        wait_memory: Option<u64>,
    },
}

pub(crate) async fn dispatch(command: ModelCommands, config: &mut config::Config) -> Result<()> {
    match command {
        ModelCommands::Train {
            target,
            checkpoint,
            from,
            steps,
            exclusion_manifest,
            study,
            exec,
        } => {
            let project = runtime::discover_cwd_project()?;
            let model_id = target
                .or(checkpoint)
                .or_else(|| exec.model.clone())
                .or_else(|| project.as_ref().and_then(|p| p.config.model.name.clone()))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "model or checkpoint is required (e.g. `hanzo model train zen7` or configure `[model].name` in `hanzo.toml`)"
                    )
                })?;
            let dataset_path = from
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with("s3://"))
                .map(std::path::Path::new);
            let req = exec.to_request_with_project(
                "model.train",
                Some(model_id.clone()),
                false,
                project.as_ref(),
                dataset_path,
            )?;
            let (plan, seam) = runtime::resolve_placement_live(config, &req).await?;
            if exec.dry_run {
                return runtime::emit_plan(&plan, exec.json);
            }
            if matches!(plan.mode, runtime::PlacementMode::Local) {
                anyhow::bail!(
                    "local training runner is not installed on this host; run with `--on <machine>` or `--on cloud` (or use `hanzo model finetune` for native local LoRA)"
                );
            }
            let seam = match seam {
                Some(s) => s,
                None => Seam::open_with_token_fallback(config, iam::paths::DEFAULT_BRAND).await?,
            };
            let mut cmd = format!(
                "hanzo model train --checkpoint {} --steps {} --exclusion-manifest {}",
                model_id,
                steps,
                exclusion_manifest.trim()
            );
            if let Some(src) = from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cmd.push_str(&format!(" --from {src}"));
            }
            let out = dispatch_gpu_queue(
                &seam,
                &GpuQueueDispatchOptions {
                    command: cmd,
                    target: plan.dispatch_target(),
                    min_memory_gb: plan.vram_gib.map(|v| v as f64),
                    max_compute_seconds: plan.timeout_secs,
                    activity_type: Some("research.train".to_string()),
                    namespace: Some(commands::watch::DEFAULT_FLOW_NAMESPACE.to_string()),
                    study_id: study,
                    wait: plan.watch && !plan.detach,
                    wait_timeout_seconds: plan.timeout_secs,
                    reproducibility: plan.reproducibility.clone(),
                    ..Default::default()
                },
            )
            .await?;
            let receipt = runtime::receipt_from_dispatch(&plan, &out);
            runtime::emit_receipt(&receipt, exec.json)
        }
        ModelCommands::Finetune(args) => finetune::run(config, *args).await,
        ModelCommands::Distill {
            teacher,
            student,
            from,
            study,
            exec,
        } => {
            let model_label = format!("{}->{}", teacher.trim(), student.trim());
            let req = exec.to_request("model.distill", Some(model_label), false)?;
            let (plan, seam) = runtime::resolve_placement_live(config, &req).await?;
            if exec.dry_run {
                return runtime::emit_plan(&plan, exec.json);
            }
            if matches!(plan.mode, runtime::PlacementMode::Local) {
                if let Some(src) = from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let cwd = std::env::current_dir()?;
                    let mut distill_args = vec![
                        "plan".to_string(),
                        "--input".to_string(),
                        src.to_string(),
                        "--teacher".to_string(),
                        teacher.trim().to_string(),
                    ];
                    if exec.json {
                        distill_args.push("--json".to_string());
                    }
                    return hanzo_gen::learning::distill::run_argv(&distill_args, &cwd).await;
                }
                anyhow::bail!(
                    "local distillation requires `--from <corpus>` (or dispatch remotely with `--on <machine>` / `--on cloud`)"
                );
            }
            let seam = match seam {
                Some(s) => s,
                None => Seam::open_with_token_fallback(config, iam::paths::DEFAULT_BRAND).await?,
            };
            let mut cmd = format!(
                "hanzo model distill --teacher {} --student {}",
                teacher.trim(),
                student.trim()
            );
            if let Some(src) = from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cmd.push_str(&format!(" --from {src}"));
            }
            let out = dispatch_gpu_queue(
                &seam,
                &GpuQueueDispatchOptions {
                    command: cmd,
                    target: plan.dispatch_target(),
                    min_memory_gb: plan.vram_gib.map(|v| v as f64),
                    max_compute_seconds: plan.timeout_secs,
                    activity_type: Some("research.train".to_string()),
                    namespace: Some(commands::watch::DEFAULT_FLOW_NAMESPACE.to_string()),
                    study_id: study,
                    wait: plan.watch && !plan.detach,
                    wait_timeout_seconds: plan.timeout_secs,
                    ..Default::default()
                },
            )
            .await?;
            let receipt = runtime::receipt_from_dispatch(&plan, &out);
            runtime::emit_receipt(&receipt, exec.json)
        }
        ModelCommands::Edit(args) => {
            if runtime::has_exec_flags(&args.args) {
                let (exec, rest) = runtime::extract_exec_flags(&args.args)?;
                let inferred_model = exec
                    .model
                    .clone()
                    .or_else(|| rest.iter().find(|a| !a.starts_with('-')).cloned());
                let req = exec.to_request("model.edit", inferred_model, true)?;
                let (plan, seam) = runtime::resolve_placement_live(config, &req).await?;
                if exec.dry_run {
                    return runtime::emit_plan(&plan, exec.json);
                }
                if !matches!(plan.mode, runtime::PlacementMode::Local) {
                    let seam = seam.ok_or_else(|| {
                        anyhow::anyhow!(
                            "remote model edit requires authentication — run `hanzo login`"
                        )
                    })?;
                    let cmd = if rest.is_empty() {
                        "hanzo model edit".to_string()
                    } else {
                        format!("hanzo model edit {}", rest.join(" "))
                    };
                    let out = dispatch_gpu_queue(
                        &seam,
                        &GpuQueueDispatchOptions {
                            command: cmd,
                            target: plan.dispatch_target(),
                            min_memory_gb: plan.vram_gib.map(|v| v as f64),
                            max_compute_seconds: plan.timeout_secs,
                            activity_type: Some("research.train".to_string()),
                            namespace: Some(commands::watch::DEFAULT_FLOW_NAMESPACE.to_string()),
                            wait: plan.watch && !plan.detach,
                            wait_timeout_seconds: plan.timeout_secs,
                            reproducibility: plan.reproducibility.clone(),
                            ..Default::default()
                        },
                    )
                    .await?;
                    let receipt = runtime::receipt_from_dispatch(&plan, &out);
                    return runtime::emit_receipt(&receipt, exec.json);
                }
                return commands::forward::wsp(commands::forward::Forward { args: rest }).await;
            }
            commands::forward::wsp(args).await
        }
        ModelCommands::Quantize { args } => commands::native_tools::model_quantize(args),
        ModelCommands::Qat { args } => commands::native_tools::model_qat(args),
        ModelCommands::Soup { args } => commands::native_tools::model_soup(args),
        ModelCommands::Merge { args } => commands::native_tools::model_merge(args),
        ModelCommands::Autotune(args) => autotune::run(config, *args).await,
        ModelCommands::Eval(args) => eval::run(config, *args).await,
        ModelCommands::Bench(args) => bench::run(config, *args).await,
        ModelCommands::Pack { args } => commands::native_tools::model_pack(args),
        ModelCommands::Publish(args) => publish::run(*args).await,
        ModelCommands::Learn(args) => commands::learn::run(config, args).await,
        ModelCommands::Weights { command } => commands::weights::run(command).await,
        ModelCommands::Serve {
            model,
            overlay,
            exec,
            passthrough,
        } => {
            if exec.has_placement_override() {
                let req = exec.to_request("model.serve", Some(model.clone()), true)?;
                let (plan, seam) = runtime::resolve_placement_live(config, &req).await?;
                if exec.dry_run {
                    return runtime::emit_plan(&plan, exec.json);
                }
                if !matches!(plan.mode, runtime::PlacementMode::Local) {
                    let seam = seam.ok_or_else(|| {
                        anyhow::anyhow!(
                            "remote model serving requires authentication — run `hanzo login`"
                        )
                    })?;
                    let mut cmd = format!("hanzo model serve {}", model.trim());
                    if let Some(ov) = overlay.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        cmd.push_str(&format!(" --overlay {ov}"));
                    }
                    let out = dispatch_gpu_queue(
                        &seam,
                        &GpuQueueDispatchOptions {
                            command: cmd,
                            target: plan.dispatch_target(),
                            min_memory_gb: plan.vram_gib.map(|v| v as f64),
                            max_compute_seconds: plan.timeout_secs,
                            activity_type: Some("research.bench".to_string()),
                            namespace: Some(commands::watch::DEFAULT_FLOW_NAMESPACE.to_string()),
                            wait: plan.watch && !plan.detach,
                            wait_timeout_seconds: plan.timeout_secs,
                            reproducibility: plan.reproducibility.clone(),
                            ..Default::default()
                        },
                    )
                    .await?;
                    let receipt = runtime::receipt_from_dispatch(&plan, &out);
                    return runtime::emit_receipt(&receipt, exec.json);
                }
            }
            commands::engine::serve(config, model, overlay, passthrough).await
        }
        ModelCommands::List { json } => resources::model_list(json).await,
        ModelCommands::Pull { model, node } => resources::model_pull(&model, &node).await,
        ModelCommands::Inspect {
            model,
            engine_url,
            json: as_json,
        } => {
            let resolved = commands::engine::resolve_model_id(&model);
            let hub = commands::engine::hf_hub_dir();
            let cached =
                commands::engine::cached_snapshot(&hub, resolved).map(|p| p.display().to_string());
            let identity = reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(3))
                .build()
                .ok()
                .map(|c| {
                    let u = format!(
                        "{}/v1/learning/identity",
                        engine_url.trim().trim_end_matches('/')
                    );
                    async move {
                        c.get(&u)
                            .send()
                            .await
                            .ok()?
                            .json::<serde_json::Value>()
                            .await
                            .ok()
                    }
                });
            let engine_identity = match identity {
                Some(fut) => fut.await,
                None => None,
            };
            let out = json!({
                "model": model,
                "resolved_id": resolved,
                "cached_snapshot": cached,
                "engine_url": engine_url,
                "engine_identity": engine_identity,
            });
            if as_json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "Model {} (resolved={}, cached={})",
                    model,
                    out["resolved_id"].as_str().unwrap_or("-"),
                    out["cached_snapshot"].as_str().unwrap_or("not cached")
                );
            }
            Ok(())
        }
        ModelCommands::Status { json } => commands::engine::status(config, json).await,
        ModelCommands::Load { model } => commands::engine::load(config, model).await,
        ModelCommands::Unload => commands::engine::unload(config).await,
        ModelCommands::Swap {
            version,
            checkpoint,
            sha256,
            drain,
            wait_memory,
        } => {
            let swap = commands::engine::Swap {
                version,
                checkpoint,
                sha256,
                drain,
                wait_memory,
            };
            commands::engine::swap(config, swap).await
        }
    }
}
