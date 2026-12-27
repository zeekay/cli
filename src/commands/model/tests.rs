//! Comprehensive pure-Rust tests for the unified `hanzo model` lifecycle:
//! `finetune`, `autotune`, `eval` (`gate` alias), `bench`, `publish`, `merge lora`,
//! help completeness, and zero-Python verification.

use super::*;
use crate::commands::native_tools::{plan_model_merge, DispatchPlan};
use crate::{Cli, Commands};
use clap::{CommandFactory, Parser};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::Path;

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|v| (*v).to_string()).collect()
}

fn sha256_file_hex(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(&bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn make_valid_release_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.json");
    let shard = dir.path().join("model-00001-of-00001.safetensors");
    std::fs::write(&cfg, r#"{"architectures":["Zen7ForCausalLM"],"torch_dtype":"bfloat16"}"#)
        .unwrap();
    std::fs::write(&shard, b"fake-bf16-weights").unwrap();

    let eval_rep = eval::seal_report(eval::ModelEvalReport {
        schema: eval::EVAL_REPORT_SCHEMA.to_string(),
        target: "zenlm/zen7-35b-a3b".to_string(),
        checkpoint_dir: Some(dir.path().display().to_string()),
        format: "bf16".to_string(),
        variant: "flagship".to_string(),
        gates_requested: "all".to_string(),
        gates_passed: 12,
        gates_total: 12,
        all_passed: true,
        propaganda_eval: eval::PropagandaEvalSummary {
            enabled: true,
            prompt_count: 803,
            passed: true,
        },
        gate_runner: "/usr/local/bin/hanzo-gate".to_string(),
        exit_code: 0,
        started_at: "2026-12-26T00:00:00Z".to_string(),
        finished_at: "2026-12-26T00:05:00Z".to_string(),
        duration_ms: 300_000,
        raw_gate_output: None,
        report_sha256: String::new(),
    })
    .unwrap();
    std::fs::write(
        dir.path().join("eval_report.json"),
        serde_json::to_vec_pretty(&eval_rep).unwrap(),
    )
    .unwrap();

    let sums = format!(
        "{}  config.json\n{}  model-00001-of-00001.safetensors\n",
        sha256_file_hex(&cfg),
        sha256_file_hex(&shard),
    );
    std::fs::write(dir.path().join("SHA256SUMS"), sums).unwrap();
    dir
}

#[test]
fn cli_parses_all_unified_model_lifecycle_subcommands() {
    for argv in [
        [
            "hanzo",
            "model",
            "finetune",
            "zenlm/zen7-35b-a3b",
            "--data",
            "train.jsonl",
            "--mode",
            "alignment",
            "--steps",
            "200",
        ]
        .as_slice(),
        [
            "hanzo",
            "model",
            "finetune",
            "zenlm/zen7-35b-a3b",
            "--remote",
            "--gpu",
            "1",
            "--dry-run",
        ]
        .as_slice(),
        ["hanzo", "model", "autotune", "discover", "--json"].as_slice(),
        ["hanzo", "model", "autotune", "inspect", "--json"].as_slice(),
        [
            "hanzo",
            "model",
            "autotune",
            "calibrate",
            "zen7",
            "--budget-secs",
            "60",
        ]
        .as_slice(),
        ["hanzo", "model", "autotune", "-m", "zen7", "--dry-run"].as_slice(),
        [
            "hanzo",
            "model",
            "eval",
            "zen7",
            "--format",
            "bf16",
            "--out",
            "eval_report.json",
        ]
        .as_slice(),
        [
            "hanzo",
            "model",
            "gate",
            "zen7",
            "--remote",
            "--dry-run",
        ]
        .as_slice(),
        [
            "hanzo",
            "model",
            "bench",
            "zen7",
            "--prompt-len",
            "512",
            "--gen-len",
            "128",
            "--pa-context-len",
            "8192",
        ]
        .as_slice(),
        [
            "hanzo",
            "model",
            "publish",
            "./ckpt",
            "--repo",
            "zenlm/zen7-35b-a3b",
            "--dry-run",
        ]
        .as_slice(),
        [
            "hanzo",
            "model",
            "merge",
            "lora",
            "--base",
            "./bf16",
            "--adapter",
            "./lora",
            "--out",
            "./merged-bf16",
        ]
        .as_slice(),
    ] {
        assert!(
            Cli::try_parse_from(argv).is_ok(),
            "failed to parse {argv:?}"
        );
    }

    // Verify `gate` is a visible alias for `eval`.
    let cli = Cli::try_parse_from(["hanzo", "model", "gate", "zen7"]).unwrap();
    assert!(matches!(
        cli.command,
        Some(Commands::Model {
            command: ModelCommands::Eval(_)
        })
    ));
}

#[test]
fn model_help_lists_entire_unified_lifecycle() {
    let cmd = Cli::command();
    let mut model = cmd.find_subcommand("model").expect("model").clone();
    let help = model.render_help().to_string();
    for expected in [
        "train", "finetune", "distill", "edit", "quantize", "qat", "soup", "merge", "autotune",
        "eval", "bench", "pack", "publish", "learn", "weights", "serve", "list", "pull",
        "inspect", "status", "load", "unload", "swap",
    ] {
        assert!(
            help.contains(expected),
            "`hanzo model --help` missing `{expected}`:\n{help}"
        );
    }
    assert!(
        help.contains("gate"),
        "`hanzo model --help` must advertise `gate` alias for `eval`:\n{help}"
    );
}

#[test]
fn finetune_enforces_bf16_first_and_rejects_quantized_unless_allow_qat_only() {
    // Canonical BF16 master passes.
    let ok = finetune::check_bf16_first_policy(
        "zenlm/zen7-35b-a3b",
        finetune::FinetuneDtype::Bf16,
        false,
    )
    .expect("BF16 master must pass");
    assert!(!ok.quantized_detected);

    // 4-bit / quantized model identifiers MUST fail closed.
    for bad in [
        "zenlm/zen7-35b-a3b-nvfp4",
        "zenlm/zen7-35b-a3b-mlx-4bit",
        "zenlm/zen7-mini-35b-a3b-GGUF",
        "/data/models/zen7-Q4_K_M.gguf",
        "/data/models/zen7-ptq1_0",
    ] {
        let err = finetune::check_bf16_first_policy(bad, finetune::FinetuneDtype::Bf16, false)
            .expect_err(&format!("{bad} must be rejected by BF16-first rule"));
        assert!(
            format!("{err:#}").contains("BF16-first rule violation"),
            "{err:#}"
        );

        // Explicit --allow-qat-only permits QAT recovery.
        let allowed =
            finetune::check_bf16_first_policy(bad, finetune::FinetuneDtype::Bf16, true)
                .expect("--allow-qat-only must permit QAT recovery");
        assert!(allowed.quantized_detected && allowed.allow_qat_only);
    }

    // Local directory with quantization_config in config.json MUST fail closed.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.json"),
        r#"{"quantization_config":{"quant_method":"nvfp4","bits":4}}"#,
    )
    .unwrap();
    let dir_str = dir.path().display().to_string();
    let err = finetune::check_bf16_first_policy(&dir_str, finetune::FinetuneDtype::Bf16, false)
        .expect_err("quantization_config dir must be rejected");
    assert!(format!("{err:#}").contains("quantization_config"), "{err:#}");
}

#[test]
fn finetune_builds_pure_rust_engine_train_and_remote_commands() {
    let cli = Cli::try_parse_from([
        "hanzo",
        "model",
        "finetune",
        "/data/models/zen7-bf16",
        "--data",
        "sft.jsonl",
        "--mode",
        "specialist",
        "--steps",
        "250",
        "--lora-rank",
        "32",
        "--out",
        "./out-adapter",
    ])
    .unwrap();
    let Some(Commands::Model {
        command: ModelCommands::Finetune(args),
    }) = cli.command
    else {
        panic!("expected Finetune");
    };
    let argv = finetune::build_local_engine_argv(&args, "/data/models/zen7-bf16", "sft.jsonl");
    assert_eq!(argv[0], "train");
    assert!(argv.contains(&"--dtype".to_string()));
    assert!(argv.contains(&"bf16".to_string()));
    assert!(argv.contains(&"32".to_string()));
    assert!(argv.contains(&"250".to_string()));

    let remote = finetune::build_remote_command(&args, "/data/models/zen7-bf16", Some("sft.jsonl"));
    assert!(remote.starts_with("hanzo model finetune /data/models/zen7-bf16"));
    assert!(remote.contains("--mode specialist"));
    assert!(remote.contains("--dtype bf16"));
    assert!(!remote.contains("python"));
}

#[test]
fn autotune_plans_wave7_discover_inspect_and_calibrate() {
    let cli = Cli::try_parse_from(["hanzo", "model", "autotune", "discover", "--json"]).unwrap();
    let Some(Commands::Model {
        command: ModelCommands::Autotune(args),
    }) = cli.command
    else {
        panic!("expected Autotune");
    };
    assert_eq!(
        autotune::plan_autotune(&args).unwrap(),
        autotune::AutotunePlan::ExecEngine {
            argv: s(&["autotune", "discover", "--json"]),
            json: true,
        }
    );

    let cli = Cli::try_parse_from([
        "hanzo",
        "model",
        "autotune",
        "calibrate",
        "zen7",
        "--budget-secs",
        "90",
        "--target",
        "throughput",
    ])
    .unwrap();
    let Some(Commands::Model {
        command: ModelCommands::Autotune(args),
    }) = cli.command
    else {
        panic!("expected Autotune");
    };
    assert_eq!(
        autotune::plan_autotune(&args).unwrap(),
        autotune::AutotunePlan::ExecEngine {
            argv: s(&[
                "autotune",
                "calibrate",
                "--model",
                "zen7",
                "--budget-secs",
                "90",
                "--target",
                "throughput",
            ]),
            json: false,
        }
    );

    // Local profile inspection reads JSON cleanly.
    let dir = tempfile::tempdir().unwrap();
    let prof = dir.path().join("zen7.json");
    std::fs::write(&prof, r#"{"model":"zen7","hardware":"M4 Max","batch_size":4}"#).unwrap();
    let loaded = autotune::load_autotune_profiles(None, &[dir.path().to_path_buf()]).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0]["profile"]["model"], "zen7");
}

#[test]
fn eval_builds_hanzo_gate_argv_and_seals_eval_report_json() {
    let cli = Cli::try_parse_from([
        "hanzo",
        "model",
        "gate",
        "zen7",
        "--format",
        "nvfp4",
        "--variant",
        "coder",
        "--out",
        "report.json",
    ])
    .unwrap();
    let Some(Commands::Model {
        command: ModelCommands::Eval(args),
    }) = cli.command
    else {
        panic!("expected Eval");
    };
    let argv = eval::build_gate_argv(&args, "zen7");
    assert_eq!(argv[0], "run-suite");
    assert!(argv.contains(&"nvfp4".to_string()));
    assert!(argv.contains(&"coder".to_string()));
    assert!(argv.contains(&"all".to_string()));

    let (passed, total, prop_ok, parsed) = eval::parse_gate_summary(
        &json!({
            "gates_passed": 12,
            "gates_total": 12,
            "propaganda_eval": { "passed": true, "prompt_count": 803 }
        })
        .to_string(),
        true,
        "all",
    );
    assert_eq!((passed, total, prop_ok), (12, 12, true));
    assert!(parsed.is_some());
}

#[test]
fn bench_enforces_unified_memory_pa_context_len_guard_and_seals_receipt() {
    let mem_128 = bench::UnifiedMemoryInfo {
        is_unified: true,
        total_gib: Some(128),
        source: "test".to_string(),
    };
    // Auto-injects safe cap when omitted on unified-memory host.
    let auto = bench::guard_pa_context_len(None, &mem_128, false, &[]);
    assert_eq!(auto.effective_pa_context_len, Some(16_384));
    assert!(auto.guarded);

    // Clamps oversized requested context length on unified-memory host.
    let clamped = bench::guard_pa_context_len(Some(262_144), &mem_128, false, &[]);
    assert_eq!(clamped.effective_pa_context_len, Some(16_384));
    assert!(clamped.guarded);

    // Respects values within safe ceiling without clamping.
    let safe = bench::guard_pa_context_len(Some(4_096), &mem_128, false, &[]);
    assert_eq!(safe.effective_pa_context_len, Some(4_096));
    assert!(!safe.guarded);

    // Explicit --no-pa-guard bypasses clamping.
    let bypass = bench::guard_pa_context_len(Some(131_072), &mem_128, true, &[]);
    assert_eq!(bypass.effective_pa_context_len, Some(131_072));
    assert!(!bypass.guarded);

    // Discrete GPU host does not force unified-memory clamping.
    let discrete = bench::UnifiedMemoryInfo {
        is_unified: false,
        total_gib: Some(80),
        source: "linux-discrete".to_string(),
    };
    let disc = bench::guard_pa_context_len(None, &discrete, false, &[]);
    assert_eq!(disc.effective_pa_context_len, None);
    assert!(!disc.guarded);

    // Receipt sealing generates deterministic sha256.
    let receipt = bench::seal_bench_receipt(bench::ModelBenchReceipt {
        schema: bench::BENCH_RECEIPT_SCHEMA.to_string(),
        model: "zen7".to_string(),
        engine_bin: "/usr/local/bin/hanzo-engine".to_string(),
        engine_argv: s(&["bench", "-m", "zen7"]),
        unified_memory: mem_128,
        pa_guard: auto,
        prompt_len: 512,
        gen_len: 128,
        repetitions: 5,
        concurrency: 1,
        started_at: "2026-12-26T00:00:00Z".to_string(),
        finished_at: "2026-12-26T00:01:00Z".to_string(),
        duration_ms: 60_000,
        study_id: None,
        raw_bench_json: None,
        receipt_sha256: String::new(),
    })
    .unwrap();
    assert!(receipt.receipt_sha256.starts_with("sha256:"));
    assert_eq!(receipt.receipt_sha256.len(), 71);
}

#[test]
fn publish_enforces_all_five_fail_closed_release_gates() {
    // 1. Happy path: all 5 gates pass.
    let valid = make_valid_release_dir();
    let args = publish::PublishArgs {
        dir: valid.path().to_path_buf(),
        repo: "zenlm/zen7-35b-a3b".to_string(),
        eval_report: None,
        checksums: None,
        packager_config: None,
        allow_non_zenlm_org: false,
        confirm_publish: false,
        direct_hf: false,
        dry_run: true,
        json: false,
    };
    let report = publish::run_preflight_checks(&args).expect("valid release must pass all 5 gates");
    assert!(report.all_passed);
    assert_eq!(report.checks.len(), 5);
    assert_eq!(report.verified_files, 2);

    // 2. Rejects non-zenlm org and duplicate hanzoai/zen* mirror.
    for bad_repo in ["hanzoai/zen7-35b-a3b", "randomorg/zen7-35b-a3b", "zenlm/zen7-mlx-2bit", "zenlm/qwen-zen7"] {
        let mut bad = args.clone();
        bad.repo = bad_repo.to_string();
        assert!(
            publish::run_preflight_checks(&bad).is_err(),
            "{bad_repo} must fail org/naming guard"
        );
    }

    // 3. Rejects incomplete eval_report.json (11/12) and tampered sha256.
    let bad_eval = make_valid_release_dir();
    std::fs::write(
        bad_eval.path().join("eval_report.json"),
        r#"{"gates_passed":11,"gates_total":12,"all_passed":false}"#,
    )
    .unwrap();
    let mut bad = args.clone();
    bad.dir = bad_eval.path().to_path_buf();
    let err = publish::run_preflight_checks(&bad).unwrap_err();
    assert!(format!("{err:#}").contains("11/12"), "{err:#}");

    // 4. Rejects SHA256SUMS mismatch.
    let bad_sum = make_valid_release_dir();
    std::fs::write(
        bad_sum.path().join("model-00001-of-00001.safetensors"),
        b"corrupted-bytes",
    )
    .unwrap();
    let mut bad = args.clone();
    bad.dir = bad_sum.path().to_path_buf();
    let err = publish::run_preflight_checks(&bad).unwrap_err();
    assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");

    // 5. Rejects forbidden `qwen` filenames.
    let bad_qwen = make_valid_release_dir();
    std::fs::write(bad_qwen.path().join("modeling_qwen3.py"), b"# forbidden").unwrap();
    let mut bad = args.clone();
    bad.dir = bad_qwen.path().to_path_buf();
    let err = publish::run_preflight_checks(&bad).unwrap_err();
    assert!(format!("{err:#}").contains("qwen"), "{err:#}");

    // 6. Rejects stale ternary pretenders (`PQ2_0`, `Q2_0`, `mlx-2bit`).
    for bad_file in ["Zen7-PQ2_0.gguf", "Zen7-Q2_0.gguf", "zen7-mlx-2bit.safetensors"] {
        let bad_tern = make_valid_release_dir();
        let p = bad_tern.path().join(bad_file);
        std::fs::write(&p, b"pretender").unwrap();
        // Even if added to SHA256SUMS, ternary regime guard MUST reject it!
        let mut sums = std::fs::read_to_string(bad_tern.path().join("SHA256SUMS")).unwrap();
        sums.push_str(&format!("{}  {bad_file}\n", sha256_file_hex(&p)));
        std::fs::write(bad_tern.path().join("SHA256SUMS"), sums).unwrap();
        let mut bad = args.clone();
        bad.dir = bad_tern.path().to_path_buf();
        let err = publish::run_preflight_checks(&bad).unwrap_err();
        assert!(format!("{err:#}").contains("ternary regime guard"), "{err:#}");
    }
}

#[test]
fn model_merge_supports_streaming_peft_lora_merge_into_bf16_safetensors() {
    // Explicit `lora` / `merge-lora` / `peft` subcommands route to `hanzo-engine merge-lora`.
    for sub in ["lora", "merge-lora", "peft"] {
        let plan = plan_model_merge(&s(&[
            sub,
            "--base",
            "./bf16",
            "--adapter",
            "./adapter",
            "--out",
            "./merged-bf16",
        ]));
        assert_eq!(
            plan,
            DispatchPlan::Exec {
                env_var: "HANZO_ENGINE_BIN",
                candidates: &["hanzo-engine"],
                install_hint: "install `hanzo-engine` (`hanzo doctor` or `curl -fsSL https://hanzo.sh | sh`) or set `HANZO_ENGINE_BIN`",
                args: s(&[
                    "merge-lora",
                    "--base",
                    "./bf16",
                    "--adapter",
                    "./adapter",
                    "--out",
                    "./merged-bf16",
                ]),
            }
        );
    }

    // Shorthand with `--adapter` and NO `--gguf` routes directly to `hanzo-engine merge-lora`.
    let shorthand = plan_model_merge(&s(&[
        "--base",
        "./bf16",
        "--adapter",
        "./lora",
        "--out",
        "./merged-bf16",
    ]));
    assert!(matches!(
        shorthand,
        DispatchPlan::Exec { ref args, .. } if args.first().map(String::as_str) == Some("merge-lora")
    ));

    // Shorthand with `--gguf` still routes to `hanzo-engine merge`.
    let gguf = plan_model_merge(&s(&[
        "--gguf",
        "model.gguf",
        "--base",
        "./bf16",
        "--adapter",
        "./lora",
        "--out",
        "merged.gguf",
    ]));
    assert!(matches!(
        gguf,
        DispatchPlan::Exec { ref args, .. } if args.first().map(String::as_str) == Some("merge")
    ));
}

#[test]
fn model_and_engine_modules_contain_zero_python_or_hf_cli_subprocesses() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "src/commands/model/mod.rs",
        "src/commands/model/finetune.rs",
        "src/commands/model/autotune.rs",
        "src/commands/model/eval.rs",
        "src/commands/model/bench.rs",
        "src/commands/model/publish.rs",
        "src/commands/engine.rs",
        "src/commands/engine_hanzod.rs",
        "src/commands/native_tools.rs",
    ] {
        let text = std::fs::read_to_string(manifest.join(rel)).unwrap();
        let prod = &text[..text.find("#[cfg(test)]").unwrap_or(text.len())];
        for forbidden in [
            "\"python\"",
            "\"python3\"",
            "\"uv\"",
            "\"huggingface-cli\"",
            "which::which(\"hf\")",
        ] {
            assert!(
                !prod.contains(forbidden),
                "forbidden Python/external CLI bridge `{forbidden}` found in {rel}"
            );
        }
    }
}
