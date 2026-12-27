//! Unified pure-Rust delegation for native model, science, and memory toolchains:
//! - `hanzo model quantize` — pure-Rust quantization (`safetensors`, `codecs-check`, `gguf`, `uqff`)
//! - `hanzo model qat`      — pure-Rust BF16-teacher STE/KL QAT recovery (`recover`, `capture-teacher`, `merge-gguf`, `distill`)
//! - `hanzo model soup`     — pure-Rust weight composition & evolutionary delta soups
//! - `hanzo model merge`    — pure-Rust LoRA / delta merge into GGUF or safetensors
//! - `hanzo model pack`     — pure-Rust packaging, audit, SHA256SUMS, specialist proof, and HF release
//! - `hanzo science index`  — HIP-0311 HII v1.0, SEI v1.0 & RSI-I v1.0 scoring, ledger & verification
//! - `hanzo science gate`   — 12-gate model qualification suite
//! - `hanzo memory ple-bank` — zero-VRAM NVMe-mmap ML-DSA-65 signed `.plebank` builder & verifier
//!
//! Every subcommand resolves its native sibling binary via env override -> executable sibling ->
//! `~/.hanzo/bin` / `~/.local/bin` -> `PATH`, streams stdio faithfully, and propagates exit codes.

use anyhow::{bail, Result};
use std::path::PathBuf;

use crate::commands::launch;

/// Planned execution for a delegated pure-Rust sibling tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DispatchPlan {
    /// Print unified subcommand usage help and exit 0.
    Help(&'static str),
    /// Execute a native sibling binary with exact argv.
    Exec {
        env_var: &'static str,
        candidates: &'static [&'static str],
        install_hint: &'static str,
        args: Vec<String>,
    },
}

const EVO_ENV: &str = "HANZO_EVO_BIN";
const EVO_BINS: &[&str] = &["hanzo-evo"];
const EVO_HINT: &str =
    "install the native `hanzo-evo` binary into `~/.local/bin` or `~/.hanzo/bin`, or set `HANZO_EVO_BIN`";

const ENGINE_ENV: &str = "HANZO_ENGINE_BIN";
const ENGINE_BINS: &[&str] = &["hanzo-engine"];
const ENGINE_HINT: &str =
    "install `hanzo-engine` (`hanzo doctor` or `curl -fsSL https://hanzo.sh | sh`) or set `HANZO_ENGINE_BIN`";

const PACKAGER_ENV: &str = "HANZO_PACKAGER_BIN";
const PACKAGER_BINS: &[&str] = &["hanzo-packager"];
const PACKAGER_HINT: &str =
    "install the native `hanzo-packager` binary into `~/.local/bin` or `~/.hanzo/bin`, or set `HANZO_PACKAGER_BIN`";

const GATE_ENV: &str = "HANZO_GATE_BIN";
const GATE_BINS: &[&str] = &["hanzo-gate"];
const GATE_HINT: &str =
    "install the native `hanzo-gate` binary into `~/.local/bin` or `~/.hanzo/bin`, or set `HANZO_GATE_BIN`";

const ZEN7_QAT_ENV: &str = "HANZO_ZEN7_QAT_BIN";
const ZEN7_QAT_BINS: &[&str] = &["zen7-qat"];
const ZEN7_QAT_HINT: &str =
    "install the native `zen7-qat` binary into `~/.local/bin` or `~/.hanzo/bin`, or set `HANZO_ZEN7_QAT_BIN`";

pub(crate) const MODEL_QUANTIZE_HELP: &str = "\
Pure-Rust model quantization (`safetensors`, `codecs-check`, `gguf`, `uqff`)

Usage:
  hanzo model quantize safetensors [OPTIONS]   Quantize BF16 safetensors (true ternary / AFQ-4)
  hanzo model quantize codecs-check [OPTIONS]  Run pure-Rust PTQ1_0 / AFQ-4 / FWHT-128 codec self-test
  hanzo model quantize gguf [OPTIONS]          Quantize a model checkpoint to GGUF (`hanzo-engine quantize --format gguf`)
  hanzo model quantize uqff [OPTIONS]          Quantize a model checkpoint to UQFF (`hanzo-engine quantize --format uqff`)
  hanzo model quantize <auto|text|...> [OPTS]  Pass through directly to `hanzo-engine quantize`

Examples:
  hanzo model quantize codecs-check
  hanzo model quantize safetensors --input ./bf16 --output ./mlx-4bit
  hanzo model quantize gguf -m ./bf16 --isq q8_0 -o ./model-Q8_0.gguf
";

pub(crate) const MODEL_QAT_HELP: &str = "\
Pure-Rust BF16-teacher STE/KL quantization-aware training recovery

Usage:
  hanzo model qat recover [OPTIONS]          BF16-teacher STE ternary/low-bit QAT recovery
  hanzo model qat capture-teacher [OPTIONS]  Capture BF16 teacher reference logits/activations (`zen7-qat`)
  hanzo model qat merge-gguf [OPTIONS]       Merge QAT recovery deltas into a quantized GGUF
  hanzo model qat distill [OPTIONS]          Token-level logit-KL + STE QAT distillation (`hanzo-engine distill`)

Examples:
  hanzo model qat recover --teacher-bf16 ./bf16 --output ./recovered --format ternary-mlx --dry-run
  hanzo model qat distill --mode logit-kl --qat ternary --teacher ./bf16 --student ./bf16 --prompts ./prompts.jsonl
";

pub(crate) const MODEL_SOUP_HELP: &str = "\
Pure-Rust weight composition and evolutionary delta soups

Usage:
  hanzo model soup soup [OPTIONS]         Linear / TIES / DARE delta soup
  hanzo model soup pareto-soup [OPTIONS]  Multi-candidate Pareto grid soup sweep
  hanzo model soup compose [OPTIONS]      Hierarchical global + project + user delta composition
  hanzo model soup project [OPTIONS]      Project a weight delta onto an orthogonal subspace basis
  hanzo model soup aggregate [OPTIONS]    Byzantine-robust delta aggregation (trimmed-mean / krum / ties-robust)
  hanzo model soup compress [OPTIONS]     1-bit BitDelta / low-rank INT8 delta compression
  hanzo model soup decompress [OPTIONS]   Decompress a BitDelta / low-rank delta checkpoint

Shorthand:
  hanzo model soup --inputs a.safetensors,b.safetensors --out soup.safetensors
";

pub(crate) const MODEL_MERGE_HELP: &str = "\
Pure-Rust streaming PEFT LoRA merge, GGUF merge, and safetensors delta fusion

Usage:
  hanzo model merge lora [OPTIONS]         Streaming shard-by-shard PEFT LoRA merge into BF16 safetensors (`hanzo-engine merge-lora`)
  hanzo model merge merge-lora [OPTIONS]   Alias for `hanzo model merge lora`
  hanzo model merge gguf [OPTIONS]         Merge a LoRA adapter into a quantized GGUF (`hanzo-engine merge`)
  hanzo model merge safetensors [OPTIONS]  Fuse an additive FP32/BF16 delta into safetensors / MLX AFQ (`fuse-delta`)
  hanzo model merge fuse-delta [OPTIONS]   Alias for `hanzo model merge safetensors`

Shorthand:
  hanzo model merge --base ./bf16 --adapter ./lora --out ./merged-bf16
  hanzo model merge --gguf model.gguf --base ./bf16 --adapter ./lora --out merged.gguf
  hanzo model merge --base-dir ./bf16 --delta ./delta.safetensors --output-dir ./fused
";

pub(crate) const MODEL_PACK_HELP: &str = "\
Pure-Rust model packaging, strict audit, SHA256SUMS, specialist proof, and HF release

Usage:
  hanzo model pack audit [OPTIONS]              Strict checkpoint layout & shard audit
  hanzo model pack fix [OPTIONS]                Repair/normalize checkpoint shards and sidecar layout
  hanzo model pack sha256sums <DIR> [OPTIONS]   Generate (`--write`) or verify (`--check`) SHA256SUMS
  hanzo model pack verify-specialist [OPTIONS]  Prove specialist tensor boundaries against base checkpoint
  hanzo model pack upgrade-ple [OPTIONS]        CPU-only atomic composite PLE upgrader
  hanzo model pack fuse-delta [OPTIONS]         Additive delta fusion with fail-closed expert & NaN/Inf guards
  hanzo model pack hf-release [OPTIONS]         Stage-4 Hugging Face release preflight, staging & verification
  hanzo model pack init [OPTIONS]               Initialize a packaging profile (`hanzo.json`)
";

pub(crate) const SCIENCE_INDEX_HELP: &str = "\
HIP-0311 HII v1.0, SEI v1.0, and RSI-I v1.0 scoring, ledger recording, verification, and leaderboard export

Usage:
  hanzo science index score [OPTIONS]        Score an evaluation record against canonical HII v1.0 slots
  hanzo science index record [OPTIONS]       Append a verified evaluation record to a lineage ledger
  hanzo science index leaderboard [OPTIONS]  Export Markdown, JSON, or TypeScript leaderboard tables
  hanzo science index verify [OPTIONS]       Verify cryptographic digests, ML-DSA-65 signatures, and ledger integrity
  hanzo science index sei-score [OPTIONS]    Score 5-domain SEI v1.0 family results with bootstrap 95% CIs
  hanzo science index sei-compare [OPTIONS]  Paired incumbent vs candidate SEI v1.0 promotion gate comparison

Example:
  hanzo science index verify --input zen_lineage_ledger.json
";

pub(crate) const SCIENCE_GATE_HELP: &str = "\
12-gate pure-Rust model qualification suite

Usage:
  hanzo science gate run-suite [OPTIONS]         Execute the full 12-gate qualification suite
  hanzo science gate run-gate [OPTIONS]          Execute a single qualification gate (2..11 or all)
  hanzo science gate check-release [OPTIONS]     Verify release readiness for a checkpoint
  hanzo science gate stamp-base [OPTIONS]        Stamp canonical base checkpoint provenance
  hanzo science gate stamp-adapter [OPTIONS]     Stamp specialist adapter provenance
  hanzo science gate stamp-provenance [OPTIONS]  Stamp full checkpoint provenance receipt
  hanzo science gate verify-adapter [OPTIONS]    Verify adapter lineage against base checkpoint
  hanzo science gate init [OPTIONS]              Initialize a gate profile (`hanzo.json`)
";

pub(crate) const MEMORY_PLE_BANK_HELP: &str = "\
Zero-VRAM NVMe-mmap ML-DSA-65 signed `.plebank` construction, verification, and query

Usage:
  hanzo memory ple-bank build [OPTIONS]   Build a signed `.plebank` factual memory bank from JSONL
  hanzo memory ple-bank verify [OPTIONS]  Verify BLAKE3 and ML-DSA-65 cryptographic integrity of a `.plebank`
  hanzo memory ple-bank query [OPTIONS]   Query nearest entries from a `.plebank` via zero-copy mmap
  hanzo memory ple-bank bench [OPTIONS]   Benchmark NVMe-mmap lookup latency and throughput
";

fn is_top_help(args: &[String]) -> bool {
    args.is_empty()
        || (args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help" | "help"))
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter()
        .any(|a| a == flag || a.starts_with(&format!("{flag}=")))
}

fn is_help_only(args: &[String]) -> bool {
    args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help")
}

pub(crate) fn plan_model_quantize(args: &[String]) -> DispatchPlan {
    if is_top_help(args) {
        return DispatchPlan::Help(MODEL_QUANTIZE_HELP);
    }
    match args[0].as_str() {
        "safetensors" | "codecs-check" => {
            let mut argv = Vec::with_capacity(args.len() + 1);
            argv.push("quantize".to_string());
            argv.extend(args.iter().cloned());
            DispatchPlan::Exec {
                env_var: EVO_ENV,
                candidates: EVO_BINS,
                install_hint: EVO_HINT,
                args: argv,
            }
        }
        "gguf" | "uqff" => {
            let fmt = args[0].as_str();
            let rest = &args[1..];
            let mut argv = vec!["quantize".to_string()];
            if is_help_only(rest) {
                argv.push("--help".to_string());
            } else {
                if !has_flag(rest, "--format") {
                    argv.push("--format".to_string());
                    argv.push(fmt.to_string());
                }
                argv.extend(rest.iter().cloned());
            }
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: argv,
            }
        }
        _ => {
            let mut argv = Vec::with_capacity(args.len() + 1);
            argv.push("quantize".to_string());
            argv.extend(args.iter().cloned());
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: argv,
            }
        }
    }
}

pub(crate) fn plan_model_qat(args: &[String], has_zen7_qat: bool) -> DispatchPlan {
    if is_top_help(args) {
        return DispatchPlan::Help(MODEL_QAT_HELP);
    }
    match args[0].as_str() {
        "recover" => {
            let rest = &args[1..];
            let evo_style = has_flag(rest, "--teacher-bf16") || has_flag(rest, "--format");
            if has_zen7_qat && !evo_style {
                DispatchPlan::Exec {
                    env_var: ZEN7_QAT_ENV,
                    candidates: ZEN7_QAT_BINS,
                    install_hint: ZEN7_QAT_HINT,
                    args: args.to_vec(),
                }
            } else {
                let mut argv = Vec::with_capacity(args.len() + 1);
                argv.push("ternary-qat".to_string());
                argv.extend(args.iter().cloned());
                DispatchPlan::Exec {
                    env_var: EVO_ENV,
                    candidates: EVO_BINS,
                    install_hint: EVO_HINT,
                    args: argv,
                }
            }
        }
        "capture-teacher" => DispatchPlan::Exec {
            env_var: ZEN7_QAT_ENV,
            candidates: ZEN7_QAT_BINS,
            install_hint: ZEN7_QAT_HINT,
            args: args.to_vec(),
        },
        "merge-gguf" => {
            if has_zen7_qat {
                DispatchPlan::Exec {
                    env_var: ZEN7_QAT_ENV,
                    candidates: ZEN7_QAT_BINS,
                    install_hint: ZEN7_QAT_HINT,
                    args: args.to_vec(),
                }
            } else {
                let mut argv = Vec::with_capacity(args.len());
                argv.push("merge".to_string());
                argv.extend(args[1..].iter().cloned());
                DispatchPlan::Exec {
                    env_var: ENGINE_ENV,
                    candidates: ENGINE_BINS,
                    install_hint: ENGINE_HINT,
                    args: argv,
                }
            }
        }
        "distill" => {
            let mut argv = Vec::with_capacity(args.len());
            argv.push("distill".to_string());
            argv.extend(args[1..].iter().cloned());
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: argv,
            }
        }
        _ => {
            let mut argv = Vec::with_capacity(args.len() + 1);
            argv.push("distill".to_string());
            argv.extend(args.iter().cloned());
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: argv,
            }
        }
    }
}

pub(crate) fn plan_model_soup(args: &[String]) -> Result<DispatchPlan> {
    if is_top_help(args) {
        return Ok(DispatchPlan::Help(MODEL_SOUP_HELP));
    }
    const VALID: &[&str] = &[
        "soup",
        "pareto-soup",
        "compose",
        "project",
        "aggregate",
        "compress",
        "decompress",
    ];
    let first = args[0].as_str();
    if VALID.contains(&first) {
        return Ok(DispatchPlan::Exec {
            env_var: EVO_ENV,
            candidates: EVO_BINS,
            install_hint: EVO_HINT,
            args: args.to_vec(),
        });
    }
    if first.starts_with('-') {
        let mut argv = Vec::with_capacity(args.len() + 1);
        argv.push("soup".to_string());
        argv.extend(args.iter().cloned());
        return Ok(DispatchPlan::Exec {
            env_var: EVO_ENV,
            candidates: EVO_BINS,
            install_hint: EVO_HINT,
            args: argv,
        });
    }
    bail!(
        "unknown `hanzo model soup` subcommand `{first}`; expected one of: {}",
        VALID.join(", ")
    )
}

pub(crate) fn plan_model_merge(args: &[String]) -> DispatchPlan {
    if is_top_help(args) {
        return DispatchPlan::Help(MODEL_MERGE_HELP);
    }
    match args[0].as_str() {
        "lora" | "merge-lora" | "peft" => {
            let mut argv = Vec::with_capacity(args.len());
            argv.push("merge-lora".to_string());
            argv.extend(args[1..].iter().cloned());
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: argv,
            }
        }
        "gguf" => {
            let mut argv = Vec::with_capacity(args.len());
            argv.push("merge".to_string());
            argv.extend(args[1..].iter().cloned());
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: argv,
            }
        }
        "safetensors" | "fuse-delta" | "delta" => {
            let mut argv = Vec::with_capacity(args.len());
            argv.push("fuse-delta".to_string());
            argv.extend(args[1..].iter().cloned());
            DispatchPlan::Exec {
                env_var: PACKAGER_ENV,
                candidates: PACKAGER_BINS,
                install_hint: PACKAGER_HINT,
                args: argv,
            }
        }
        _ => {
            let is_delta_fuse = !has_flag(args, "--gguf")
                && (has_flag(args, "--delta")
                    || has_flag(args, "--base-dir")
                    || has_flag(args, "--output-dir"));
            let is_peft_lora = !has_flag(args, "--gguf")
                && !is_delta_fuse
                && (has_flag(args, "--adapter")
                    || has_flag(args, "--lora")
                    || has_flag(args, "--peft"));
            if is_delta_fuse {
                let mut argv = Vec::with_capacity(args.len() + 1);
                argv.push("fuse-delta".to_string());
                argv.extend(args.iter().cloned());
                DispatchPlan::Exec {
                    env_var: PACKAGER_ENV,
                    candidates: PACKAGER_BINS,
                    install_hint: PACKAGER_HINT,
                    args: argv,
                }
            } else if is_peft_lora {
                let mut argv = Vec::with_capacity(args.len() + 1);
                argv.push("merge-lora".to_string());
                argv.extend(args.iter().cloned());
                DispatchPlan::Exec {
                    env_var: ENGINE_ENV,
                    candidates: ENGINE_BINS,
                    install_hint: ENGINE_HINT,
                    args: argv,
                }
            } else {
                let mut argv = Vec::with_capacity(args.len() + 1);
                argv.push("merge".to_string());
                argv.extend(args.iter().cloned());
                DispatchPlan::Exec {
                    env_var: ENGINE_ENV,
                    candidates: ENGINE_BINS,
                    install_hint: ENGINE_HINT,
                    args: argv,
                }
            }
        }
    }
}

pub(crate) fn plan_model_pack(args: &[String]) -> DispatchPlan {
    if is_top_help(args) {
        return DispatchPlan::Help(MODEL_PACK_HELP);
    }
    DispatchPlan::Exec {
        env_var: PACKAGER_ENV,
        candidates: PACKAGER_BINS,
        install_hint: PACKAGER_HINT,
        args: args.to_vec(),
    }
}

pub(crate) fn plan_science_index(args: &[String]) -> DispatchPlan {
    if is_top_help(args) {
        return DispatchPlan::Help(SCIENCE_INDEX_HELP);
    }
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("index".to_string());
    argv.extend(args.iter().cloned());
    DispatchPlan::Exec {
        env_var: EVO_ENV,
        candidates: EVO_BINS,
        install_hint: EVO_HINT,
        args: argv,
    }
}

pub(crate) fn plan_science_gate(args: &[String]) -> DispatchPlan {
    if is_top_help(args) {
        return DispatchPlan::Help(SCIENCE_GATE_HELP);
    }
    DispatchPlan::Exec {
        env_var: GATE_ENV,
        candidates: GATE_BINS,
        install_hint: GATE_HINT,
        args: args.to_vec(),
    }
}

pub(crate) fn plan_memory_ple_bank(args: &[String]) -> DispatchPlan {
    if is_top_help(args) {
        return DispatchPlan::Help(MEMORY_PLE_BANK_HELP);
    }
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("ple-bank".to_string());
    argv.extend(args.iter().cloned());
    DispatchPlan::Exec {
        env_var: EVO_ENV,
        candidates: EVO_BINS,
        install_hint: EVO_HINT,
        args: argv,
    }
}

fn execute(plan: DispatchPlan) -> Result<()> {
    match plan {
        DispatchPlan::Help(text) => {
            print!("{text}");
            Ok(())
        }
        DispatchPlan::Exec {
            env_var,
            candidates,
            install_hint,
            args,
        } => {
            let bin: PathBuf = launch::resolve_sibling(env_var, candidates).ok_or_else(|| {
                anyhow::anyhow!(
                    "required native binary `{}` not found; {install_hint}",
                    candidates.join("` / `")
                )
            })?;
            launch::exec(&bin, &args)
        }
    }
}

pub fn model_quantize(args: Vec<String>) -> Result<()> {
    execute(plan_model_quantize(&args))
}

pub fn model_qat(args: Vec<String>) -> Result<()> {
    let has_zen7_qat = launch::resolve_sibling(ZEN7_QAT_ENV, ZEN7_QAT_BINS).is_some();
    execute(plan_model_qat(&args, has_zen7_qat))
}

pub fn model_soup(args: Vec<String>) -> Result<()> {
    execute(plan_model_soup(&args)?)
}

pub fn model_merge(args: Vec<String>) -> Result<()> {
    execute(plan_model_merge(&args))
}

pub fn model_pack(args: Vec<String>) -> Result<()> {
    execute(plan_model_pack(&args))
}

pub fn science_index(args: Vec<String>) -> Result<()> {
    execute(plan_science_index(&args))
}

pub fn science_gate(args: Vec<String>) -> Result<()> {
    execute(plan_science_gate(&args))
}

pub fn memory_ple_bank(args: Vec<String>) -> Result<()> {
    execute(plan_memory_ple_bank(&args))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_subcommands::{MemoryCommands, ModelCommands};
    use crate::commands::science::ScienceCommand;
    use crate::{Cli, Commands};
    use clap::{CommandFactory, Parser};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn model_quantize_routes_safetensors_codecs_and_gguf() {
        assert_eq!(
            plan_model_quantize(&s(&[])),
            DispatchPlan::Help(MODEL_QUANTIZE_HELP)
        );
        assert_eq!(
            plan_model_quantize(&s(&["--help"])),
            DispatchPlan::Help(MODEL_QUANTIZE_HELP)
        );
        assert_eq!(
            plan_model_quantize(&s(&["codecs-check", "--bench"])),
            DispatchPlan::Exec {
                env_var: EVO_ENV,
                candidates: EVO_BINS,
                install_hint: EVO_HINT,
                args: s(&["quantize", "codecs-check", "--bench"]),
            }
        );
        assert_eq!(
            plan_model_quantize(&s(&[
                "safetensors",
                "--input",
                "./bf16",
                "--output",
                "./out",
                "--mode",
                "ternary-mlx"
            ])),
            DispatchPlan::Exec {
                env_var: EVO_ENV,
                candidates: EVO_BINS,
                install_hint: EVO_HINT,
                args: s(&[
                    "quantize",
                    "safetensors",
                    "--input",
                    "./bf16",
                    "--output",
                    "./out",
                    "--mode",
                    "ternary-mlx",
                ]),
            }
        );
        assert_eq!(
            plan_model_quantize(&s(&["gguf", "-m", "./bf16", "--isq", "q8_0"])),
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: s(&["quantize", "--format", "gguf", "-m", "./bf16", "--isq", "q8_0"]),
            }
        );
    }

    #[test]
    fn model_qat_routes_recover_capture_merge_and_distill() {
        assert_eq!(
            plan_model_qat(&s(&["--help"]), false),
            DispatchPlan::Help(MODEL_QAT_HELP)
        );
        assert_eq!(
            plan_model_qat(
                &s(&[
                    "recover",
                    "--teacher-bf16",
                    "./bf16",
                    "--output",
                    "./out",
                    "--format",
                    "ternary-mlx"
                ]),
                true,
            ),
            DispatchPlan::Exec {
                env_var: EVO_ENV,
                candidates: EVO_BINS,
                install_hint: EVO_HINT,
                args: s(&[
                    "ternary-qat",
                    "recover",
                    "--teacher-bf16",
                    "./bf16",
                    "--output",
                    "./out",
                    "--format",
                    "ternary-mlx",
                ]),
            }
        );
        assert_eq!(
            plan_model_qat(&s(&["capture-teacher", "--model", "./bf16"]), true),
            DispatchPlan::Exec {
                env_var: ZEN7_QAT_ENV,
                candidates: ZEN7_QAT_BINS,
                install_hint: ZEN7_QAT_HINT,
                args: s(&["capture-teacher", "--model", "./bf16"]),
            }
        );
        assert_eq!(
            plan_model_qat(&s(&["merge-gguf", "--gguf", "m.gguf"]), false),
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: s(&["merge", "--gguf", "m.gguf"]),
            }
        );
        assert_eq!(
            plan_model_qat(
                &s(&["distill", "--mode", "logit-kl", "--qat", "ternary"]),
                false
            ),
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: s(&["distill", "--mode", "logit-kl", "--qat", "ternary"]),
            }
        );
    }

    #[test]
    fn model_soup_and_merge_and_pack_route_cleanly() {
        for sub in [
            "soup",
            "pareto-soup",
            "compose",
            "project",
            "aggregate",
            "compress",
        ] {
            let plan = plan_model_soup(&s(&[sub, "--out", "o.safetensors"])).unwrap();
            assert_eq!(
                plan,
                DispatchPlan::Exec {
                    env_var: EVO_ENV,
                    candidates: EVO_BINS,
                    install_hint: EVO_HINT,
                    args: s(&[sub, "--out", "o.safetensors"]),
                }
            );
        }
        assert_eq!(
            plan_model_soup(&s(&["--inputs", "a,b", "--out", "o.safetensors"])).unwrap(),
            DispatchPlan::Exec {
                env_var: EVO_ENV,
                candidates: EVO_BINS,
                install_hint: EVO_HINT,
                args: s(&["soup", "--inputs", "a,b", "--out", "o.safetensors"]),
            }
        );
        assert!(plan_model_soup(&s(&["bogus-op"])).is_err());

        assert_eq!(
            plan_model_merge(&s(&["gguf", "--gguf", "a.gguf", "--out", "b.gguf"])),
            DispatchPlan::Exec {
                env_var: ENGINE_ENV,
                candidates: ENGINE_BINS,
                install_hint: ENGINE_HINT,
                args: s(&["merge", "--gguf", "a.gguf", "--out", "b.gguf"]),
            }
        );
        assert_eq!(
            plan_model_merge(&s(&[
                "safetensors",
                "--base-dir",
                "./bf16",
                "--delta",
                "d.safetensors"
            ])),
            DispatchPlan::Exec {
                env_var: PACKAGER_ENV,
                candidates: PACKAGER_BINS,
                install_hint: PACKAGER_HINT,
                args: s(&[
                    "fuse-delta",
                    "--base-dir",
                    "./bf16",
                    "--delta",
                    "d.safetensors"
                ]),
            }
        );
        assert_eq!(
            plan_model_pack(&s(&["audit", "--dir", "./ckpt", "--strict"])),
            DispatchPlan::Exec {
                env_var: PACKAGER_ENV,
                candidates: PACKAGER_BINS,
                install_hint: PACKAGER_HINT,
                args: s(&["audit", "--dir", "./ckpt", "--strict"]),
            }
        );
    }

    #[test]
    fn science_index_gate_and_memory_ple_bank_route_cleanly() {
        assert_eq!(
            plan_science_index(&s(&["verify", "--input", "ledger.json"])),
            DispatchPlan::Exec {
                env_var: EVO_ENV,
                candidates: EVO_BINS,
                install_hint: EVO_HINT,
                args: s(&["index", "verify", "--input", "ledger.json"]),
            }
        );
        assert_eq!(
            plan_science_gate(&s(&["run-suite", "--target", "mlx", "--dry-run"])),
            DispatchPlan::Exec {
                env_var: GATE_ENV,
                candidates: GATE_BINS,
                install_hint: GATE_HINT,
                args: s(&["run-suite", "--target", "mlx", "--dry-run"]),
            }
        );
        assert_eq!(
            plan_memory_ple_bank(&s(&["verify", "--bank", "facts.plebank"])),
            DispatchPlan::Exec {
                env_var: EVO_ENV,
                candidates: EVO_BINS,
                install_hint: EVO_HINT,
                args: s(&["ple-bank", "verify", "--bank", "facts.plebank"]),
            }
        );
    }

    #[test]
    fn cli_parses_all_new_model_science_and_memory_subcommands() {
        let cli = Cli::try_parse_from(["hanzo", "model", "quantize", "codecs-check"])
            .expect("model quantize parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Model {
                command: ModelCommands::Quantize { ref args }
            }) if args == &s(&["codecs-check"])
        ));

        let cli = Cli::try_parse_from([
            "hanzo",
            "model",
            "qat",
            "recover",
            "--teacher-bf16",
            "./bf16",
            "--format",
            "ternary-mlx",
        ])
        .expect("model qat parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Model {
                command: ModelCommands::Qat { ref args }
            }) if args == &s(&["recover", "--teacher-bf16", "./bf16", "--format", "ternary-mlx"])
        ));

        let cli = Cli::try_parse_from(["hanzo", "model", "soup", "pareto-soup", "--out-dir", "out"])
            .expect("model soup parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Model {
                command: ModelCommands::Soup { ref args }
            }) if args == &s(&["pareto-soup", "--out-dir", "out"])
        ));

        let cli = Cli::try_parse_from(["hanzo", "model", "merge", "gguf", "--gguf", "a.gguf"])
            .expect("model merge parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Model {
                command: ModelCommands::Merge { ref args }
            }) if args == &s(&["gguf", "--gguf", "a.gguf"])
        ));

        let cli = Cli::try_parse_from(["hanzo", "model", "pack", "sha256sums", "./dir", "--check"])
            .expect("model pack parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Model {
                command: ModelCommands::Pack { ref args }
            }) if args == &s(&["sha256sums", "./dir", "--check"])
        ));

        let cli = Cli::try_parse_from([
            "hanzo",
            "science",
            "index",
            "verify",
            "--input",
            "ledger.json",
        ])
        .expect("science index parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Science(ref sc))
                if matches!(sc.command, Some(ScienceCommand::Index { ref args }) if args == &s(&["verify", "--input", "ledger.json"]))
        ));

        let cli = Cli::try_parse_from([
            "hanzo",
            "science",
            "gate",
            "stamp-provenance",
            "./checkpoint",
        ])
        .expect("science gate parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Science(ref sc))
                if matches!(sc.command, Some(ScienceCommand::Gate { ref args }) if args == &s(&["stamp-provenance", "./checkpoint"]))
        ));

        let cli = Cli::try_parse_from([
            "hanzo",
            "memory",
            "ple-bank",
            "verify",
            "--bank",
            "facts.plebank",
        ])
        .expect("memory ple-bank parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Memory {
                command: MemoryCommands::PleBank { ref args }
            }) if args == &s(&["verify", "--bank", "facts.plebank"])
        ));
    }

    #[test]
    fn help_text_renders_all_new_subcommands_under_model_science_and_memory() {
        let cmd = Cli::command();

        let mut model = cmd.find_subcommand("model").expect("model").clone();
        let model_help = model.render_help().to_string();
        for name in ["quantize", "qat", "soup", "merge", "pack"] {
            assert!(
                model_help.contains(name),
                "`hanzo model --help` missing `{name}`:\n{model_help}"
            );
        }

        let mut science = cmd.find_subcommand("science").expect("science").clone();
        let science_help = science.render_help().to_string();
        for name in ["index", "gate"] {
            assert!(
                science_help.contains(name),
                "`hanzo science --help` missing `{name}`:\n{science_help}"
            );
        }

        let mut memory = cmd.find_subcommand("memory").expect("memory").clone();
        let memory_help = memory.render_help().to_string();
        assert!(
            memory_help.contains("ple-bank"),
            "`hanzo memory --help` missing `ple-bank`:\n{memory_help}"
        );
    }

    #[test]
    fn resolve_sibling_in_dirs_prefers_env_then_search_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let env_bin = dir.path().join("custom-bin");
        let local_bin_dir = dir.path().join("local_bin");
        std::fs::create_dir_all(&local_bin_dir).unwrap();
        let dir_bin = local_bin_dir.join("hanzo-evo");
        std::fs::write(&env_bin, b"#!/bin/sh\n").unwrap();
        std::fs::write(&dir_bin, b"#!/bin/sh\n").unwrap();

        assert_eq!(
            launch::resolve_sibling_in_dirs(
                Some(env_bin.to_str().unwrap()),
                std::slice::from_ref(&local_bin_dir),
                &["hanzo-evo"],
            ),
            Some(env_bin)
        );
        assert_eq!(
            launch::resolve_sibling_in_dirs(
                None,
                std::slice::from_ref(&local_bin_dir),
                &["hanzo-evo"],
            ),
            Some(dir_bin)
        );
        assert_eq!(
            launch::resolve_sibling_in_dirs(
                None,
                std::slice::from_ref(&local_bin_dir),
                &["does-not-exist"],
            ),
            None
        );
    }
}
