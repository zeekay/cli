use super::*;
use clap::{CommandFactory, Parser};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_server(
    expected_method: &'static str,
    expected_target: &'static str,
    status_line: &'static str,
    response_body: &'static str,
) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let first = req.lines().next().unwrap_or("");
        assert!(
            first.starts_with(&format!("{expected_method} {expected_target} ")),
            "unexpected request line: {first} (expected {expected_method} {expected_target})"
        );
        let lower = req.to_ascii_lowercase();
        assert!(
            lower.contains("authorization: bearer test-gpu-jwt"),
            "missing bearer auth: {req}"
        );
        assert!(
            lower.contains("x-org-id: hanzo"),
            "missing x-org-id header: {req}"
        );
        let reply = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        sock.write_all(reply.as_bytes()).await.unwrap();
        req
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn parses_all_gpu_subcommands_and_global_org_context() {
    // Bare `hanzo --as acme gpu ...` via the real `hoist` pipeline used by `main::run`
    let hoisted = crate::hoist(
        &crate::Cli::command(),
        [
            "hanzo",
            "--as",
            "acme",
            "gpu",
            "--device",
            "dev_dgx01",
            "--backend",
            "CUDA",
            "--idle",
            "--min-memory-gb",
            "80",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    let cli = crate::Cli::try_parse_from(hoisted).expect("bare hanzo gpu parses");
    assert_eq!(cli.org.as_deref(), Some("acme"));
    let Some(crate::Commands::Gpu(args)) = cli.command else {
        panic!("expected Commands::Gpu");
    };
    assert!(args.command.is_none());
    assert_eq!(args.device.as_deref(), Some("dev_dgx01"));
    assert_eq!(args.backend, Some(GpuBackend::Cuda));
    assert!(args.idle);
    assert_eq!(args.min_memory_gb, Some(80.0));
    assert!(args.json);

    // `hanzo gpus list` with trailing global `--as`
    let cli = crate::Cli::try_parse_from([
        "hanzo",
        "gpus",
        "list",
        "--as",
        "hanzo",
        "--device",
        "dev_halo",
        "--backend",
        "rocm",
        "--min-memory-gb",
        "64.5",
    ])
    .expect("hanzo gpus list parses");
    assert_eq!(cli.org.as_deref(), Some("hanzo"));
    let Some(crate::Commands::Gpu(GpuArgs {
        command:
            Some(GpuCommand::List {
                device,
                backend,
                idle,
                min_memory_gb,
                cached,
                json,
            }),
        ..
    })) = cli.command
    else {
        panic!("expected GpuCommand::List");
    };
    assert_eq!(device.as_deref(), Some("dev_halo"));
    assert_eq!(backend, Some(GpuBackend::Rocm));
    assert!(!idle);
    assert_eq!(min_memory_gb, Some(64.5));
    assert!(!cached);
    assert!(!json);

    // `hanzo gpu show`
    let cli = crate::Cli::try_parse_from(["hanzo", "gpu", "show", "dgx:0", "--json"])
        .expect("hanzo gpu show parses");
    let Some(crate::Commands::Gpu(GpuArgs {
        command: Some(GpuCommand::Show { gpu_id, json }),
        ..
    })) = cli.command
    else {
        panic!("expected GpuCommand::Show");
    };
    assert_eq!(gpu_id, "dgx:0");
    assert!(json);

    // `hanzo gpu queue`
    let cli = crate::Cli::try_parse_from([
        "hanzo",
        "gpu",
        "queue",
        "--gpu",
        "dgx:0",
        "--device",
        "dev_dgx01",
        "--status",
        "running",
        "--json",
    ])
    .expect("hanzo gpu queue parses");
    let Some(crate::Commands::Gpu(GpuArgs {
        command:
            Some(GpuCommand::Queue {
                gpu,
                device,
                status,
                zoo_family,
                study_id,
                experiment_id,
                lineage_id,
                json,
            }),
        ..
    })) = cli.command
    else {
        panic!("expected GpuCommand::Queue");
    };
    assert_eq!(gpu.as_deref(), Some("dgx:0"));
    assert_eq!(device.as_deref(), Some("dev_dgx01"));
    assert_eq!(status, Some(GpuQueueStatus::Running));
    assert!(zoo_family.is_none());
    assert!(study_id.is_none());
    assert!(experiment_id.is_none());
    assert!(lineage_id.is_none());
    assert!(json);

    // `hanzo gpu run` with flags before `--` and hyphenated args after `--`
    let cli = crate::Cli::try_parse_from([
        "hanzo",
        "gpu",
        "run",
        "--gpu",
        "dgx:0",
        "--backend",
        "metal",
        "--memory-gb",
        "48",
        "--when-idle",
        "--type",
        "bench",
        "--json",
        "--",
        "python3",
        "train.py",
        "--epochs",
        "10",
        "--gpu",
        "0",
    ])
    .expect("hanzo gpu run parses");
    let Some(crate::Commands::Gpu(GpuArgs {
        command:
            Some(GpuCommand::Run {
                gpu,
                backend,
                memory_gb,
                when_idle,
                act_type,
                zoo_family,
                species,
                study_id,
                experiment_id,
                hypothesis_id,
                lineage_id,
                json,
                command,
            }),
        ..
    })) = cli.command
    else {
        panic!("expected GpuCommand::Run");
    };
    assert_eq!(gpu.as_deref(), Some("dgx:0"));
    assert_eq!(backend, Some(GpuBackend::Metal));
    assert_eq!(memory_gb, Some(48.0));
    assert!(when_idle);
    assert_eq!(act_type.as_deref(), Some("bench"));
    assert!(zoo_family.is_none());
    assert!(species.is_none());
    assert!(study_id.is_none());
    assert!(experiment_id.is_none());
    assert!(hypothesis_id.is_none());
    assert!(lineage_id.is_none());
    assert!(json);
    assert_eq!(
        command,
        vec!["python3", "train.py", "--epochs", "10", "--gpu", "0"]
    );

    // `hanzo gpu cancel`
    let cli = crate::Cli::try_parse_from(["hanzo", "gpu", "cancel", "job_123", "--json"])
        .expect("hanzo gpu cancel parses");
    let Some(crate::Commands::Gpu(GpuArgs {
        command: Some(GpuCommand::Cancel { job_id, json }),
        ..
    })) = cli.command
    else {
        panic!("expected GpuCommand::Cancel");
    };
    assert_eq!(job_id, "job_123");
    assert!(json);
}

#[test]
fn rejects_invalid_gpu_arguments() {
    for bad in [
        &["hanzo", "gpu", "list", "--backend", "vulkan"][..],
        &["hanzo", "gpu", "list", "--min-memory-gb", "0"][..],
        &["hanzo", "gpu", "list", "--min-memory-gb", "-16"][..],
        &["hanzo", "gpu", "queue", "--status", "completed"][..],
        &["hanzo", "gpu", "run", "--memory-gb", "0", "--", "nvidia-smi"][..],
        &["hanzo", "gpu", "run", "--gpu", "dgx:0"][..],
        &["hanzo", "gpu", "run", "--unknown-flag", "--", "nvidia-smi"][..],
    ] {
        assert!(
            crate::Cli::try_parse_from(bad).is_err(),
            "{bad:?} must be rejected"
        );
    }
}

#[test]
fn list_and_queue_queries_and_paths_build_cleanly() {
    assert!(list_query(None, None, false, None).is_empty());
    assert!(list_query(Some("   "), None, false, None).is_empty());
    assert_eq!(
        list_query(Some(" dev_dgx01 "), Some(GpuBackend::Cuda), true, Some(80.0)),
        vec![
            "device=dev_dgx01",
            "backend=cuda",
            "idle=true",
            "min_memory_gb=80",
        ]
    );
    assert_eq!(
        list_query(None, Some(GpuBackend::Metal), false, Some(15.5)),
        vec!["backend=metal", "min_memory_gb=15.5"]
    );

    assert!(queue_query(None, None, None).is_empty());
    assert_eq!(
        queue_query(Some(" dgx:0 "), Some("dev_dgx01"), Some(GpuQueueStatus::Queued)),
        vec!["gpu=dgx:0", "device=dev_dgx01", "status=queued"]
    );
    assert_eq!(
        queue_query(None, None, Some(GpuQueueStatus::Running)),
        vec!["status=running"]
    );

    assert_eq!(gpu_path("dgx:0").unwrap(), "/v1/gpus/dgx%3A0");
    assert_eq!(gpu_path(" gpu_1 ").unwrap(), "/v1/gpus/gpu_1");
    assert!(gpu_path("   ").is_err());

    assert_eq!(run_path(None), "/v1/gpus/run");
    assert_eq!(run_path(Some("   ")), "/v1/gpus/run");
    assert_eq!(run_path(Some("dgx:0")), "/v1/gpus/dgx%3A0/run");

    assert_eq!(cancel_path("job_42").unwrap(), "/v1/gpus/queue/job_42");
    assert_eq!(cancel_path("a/b").unwrap(), "/v1/gpus/queue/a%2Fb");
    assert!(cancel_path("").is_err());
}

#[test]
fn build_run_body_serializes_canonical_cloud_and_hanzod_envelope() {
    let minimal = build_run_body(None, None, None, false, None, &["nvidia-smi".into()])
        .expect("minimal run body");
    assert_eq!(
        minimal,
        json!({
            "type": "hanzod.run",
            "input": {
                "command": "nvidia-smi"
            }
        })
    );

    let full = build_run_body(
        Some(" dgx:0 "),
        Some(GpuBackend::Cuda),
        Some(80.0),
        true,
        Some(" research.bench "),
        &[
            "python3".into(),
            "train.py".into(),
            "--fp16".into(),
            "--note".into(),
            "hello world".into(),
        ],
    )
    .expect("full run body");
    assert_eq!(
        full,
        json!({
            "type": "research.bench",
            "gpu": "dgx:0",
            "when_idle_only": true,
            "input": {
                "command": "python3 train.py --fp16 --note 'hello world'",
                "required_backend": "CUDA",
                "memory_gb": 80,
                "when_idle_only": true
            }
        })
    );

    // Fractional memory rounds UP to whole GiB u64 (required by hanzod's Value::as_u64).
    let fractional = build_run_body(
        None,
        Some(GpuBackend::Rocm),
        Some(24.5),
        false,
        Some("   "),
        &["rocminfo".into()],
    )
    .expect("fractional memory run body");
    assert_eq!(
        fractional,
        json!({
            "type": "hanzod.run",
            "input": {
                "command": "rocminfo",
                "required_backend": "ROCM",
                "memory_gb": 25
            }
        })
    );

    // Single pre-composed shell command stays verbatim; single quotes in multi-arg commands are escaped.
    let pipeline = build_run_body(
        None,
        Some(GpuBackend::Metal),
        Some(16.0),
        false,
        None,
        &["python3 eval.py && echo done".into()],
    )
    .expect("pipeline command");
    assert_eq!(pipeline["input"]["command"], "python3 eval.py && echo done");
    assert_eq!(pipeline["input"]["required_backend"], "METAL");
    assert_eq!(pipeline["input"]["memory_gb"], 16);

    let quoted = format_shell_command(&[
        "python3".into(),
        "-c".into(),
        "print('ok')".into(),
        "".into(),
    ])
    .expect("quoted command");
    assert_eq!(quoted, r#"python3 -c 'print('\''ok'\'')' ''"#);

    assert!(build_run_body(None, None, None, false, None, &[]).is_err());
    assert!(build_run_body(None, None, None, false, None, &["   ".into()]).is_err());
    assert!(build_run_body(None, None, Some(0.0), false, None, &["echo".into()]).is_err());
    assert!(build_run_body(None, None, Some(-4.0), false, None, &["echo".into()]).is_err());
}

#[test]
fn build_run_body_matches_cloud_gpu_run_req_and_hanzod_tasks_worker_contract() {
    // Mirror of hanzoai/cloud apps/compute/gpu_queue.go:gpuRunReq (deny_unknown_fields proves
    // ZERO fields emitted by `build_run_body` are silently dropped by Go's JSON decoder).
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CloudGpuRunReq {
        #[serde(rename = "type")]
        act_type: String,
        #[serde(default)]
        gpu: Option<String>,
        #[serde(default)]
        when_idle_only: bool,
        input: Value,
    }

    let body = build_run_body(
        Some("dev_11111111111111111111111111111111:0"),
        Some(GpuBackend::Cuda),
        Some(48.0),
        true,
        None,
        &["python3".into(), "bench.py".into(), "--batch-size".into(), "32".into()],
    )
    .expect("canonical gpu run body");

    let wire = serde_json::to_string(&body).expect("serialize wire JSON");
    let decoded: CloudGpuRunReq =
        serde_json::from_str(&wire).expect("every top-level field must match cloud gpuRunReq");

    assert_eq!(decoded.act_type, "hanzod.run");
    assert_eq!(
        decoded.gpu.as_deref(),
        Some("dev_11111111111111111111111111111111:0")
    );
    assert!(decoded.when_idle_only);

    // Exact assertions matching hanzoai/node daemon/src/tasks_worker/claim.rs:
    // - command: input.get("command").and_then(Value::as_str)
    // - required_backend: input.get("required_backend").and_then(Value::as_str) (CUDA/METAL/ROCM)
    // - memory_gb: input.get("memory_gb").and_then(Value::as_u64) (whole GiB)
    // - when_idle_only: input.get("when_idle_only").and_then(Value::as_bool)
    assert_eq!(
        decoded.input.get("command").and_then(Value::as_str),
        Some("python3 bench.py --batch-size 32")
    );
    assert_eq!(
        decoded
            .input
            .get("required_backend")
            .and_then(Value::as_str),
        Some("CUDA")
    );
    assert_eq!(
        decoded.input.get("memory_gb").and_then(Value::as_u64),
        Some(48)
    );
    assert_eq!(
        decoded.input.get("when_idle_only").and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn json_formatting_and_decoding_preserve_contract() {
    let payload = json!({
        "gpus": [
            {
                "id": "dgx:0",
                "name": "NVIDIA GB10",
                "device_id": "dev_dgx01",
                "device_name": "dgx-spark",
                "backend": "cuda",
                "status": "idle",
                "idle": true,
                "memory_gb": 128,
                "utilization_pct": 2.0,
                "last_seen": "2026-12-21T20:00:00Z"
            }
        ]
    });
    let formatted = format_json(&payload).unwrap();
    let reparsed: Value = serde_json::from_str(&formatted).unwrap();
    assert_eq!(reparsed, payload);

    let gpus = decode_gpus(&payload).unwrap();
    assert_eq!(gpus.len(), 1);
    assert_eq!(gpus[0].id, "dgx:0");
    assert_eq!(gpus[0].effective_memory_gb(), Some(128.0));
    assert_eq!(gpus[0].effective_status(), "idle");

    let table = render_gpus_table(&gpus);
    assert!(table.contains("dgx:0"));
    assert!(table.contains("dgx-spark"));
    assert!(table.contains("cuda"));
    assert!(table.contains("128GB"));
    assert!(table.contains("NVIDIA GB10"));

    let detail = render_gpu_detail(&gpus[0]);
    assert!(detail.contains("dgx:0"));
    assert!(detail.contains("dgx-spark (dev_dgx01)"));
    assert!(detail.contains("128GB"));

    // Envelope variant: {"data": {"jobs": [...]}}
    let q_payload = json!({
        "data": {
            "jobs": [
                {
                    "id": "job_99",
                    "status": "running",
                    "gpu": "dgx:0",
                    "type": "bench",
                    "command": ["python3", "eval.py"]
                }
            ]
        }
    });
    let jobs = decode_queue(&q_payload).unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].id, "job_99");
    let q_table = render_queue_table(&jobs);
    assert!(q_table.contains("job_99"));
    assert!(q_table.contains("running"));
    assert!(q_table.contains("python3 eval.py"));
}

#[test]
fn gpu_decode_handles_device_object_or_string_without_device_id() {
    let only_obj = serde_json::json!({"id": "evo:0", "device": {"id": "dev_only"}, "name": "GPU"});
    assert_eq!(decode_gpu(&only_obj).unwrap().device_id, "dev_only");

    let str_dev = serde_json::json!({"id": "evo:0", "device": "dev_str"});
    assert_eq!(decode_gpu(&str_dev).unwrap().device_id, "dev_str");

    let list = serde_json::json!({"gpus": [
        {"id": "a:0", "device": {"id": "dev_a"}},
        {"id": "b:0", "device_id": "dev_b", "device": {"id": "ignored"}}
    ]});
    let gpus = decode_gpus(&list).unwrap();
    assert_eq!(gpus[0].device_id, "dev_a");
    assert_eq!(gpus[1].device_id, "dev_b");

    let env1 = serde_json::json!({"gpu": only_obj});
    assert_eq!(decode_gpu(&env1).unwrap().device_id, "dev_only");
    let env2 = serde_json::json!({"data": {"gpu": str_dev}});
    assert_eq!(decode_gpu(&env2).unwrap().device_id, "dev_str");
}

#[tokio::test]
async fn endpoints_hit_v1_gpus_routes_with_auth_and_org_headers() {
    // 1. GET /v1/gpus
    let gpus_body = r#"{"gpus":[{"id":"dgx:0","name":"NVIDIA GB10","device_id":"dev_dgx01","backend":"cuda","status":"idle","memory_gb":128}]}"#;
    let (base, srv) = spawn_mock_server(
        "GET",
        "/v1/gpus?device=dev_dgx01&backend=cuda&idle=true&min_memory_gb=80",
        "200 OK",
        gpus_body,
    )
    .await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let (_, gpus) = fetch_gpus(&seam, Some("dev_dgx01"), Some(GpuBackend::Cuda), true, Some(80.0))
        .await
        .unwrap();
    assert_eq!(gpus.len(), 1);
    assert_eq!(gpus[0].id, "dgx:0");
    srv.await.unwrap();

    // 2. GET /v1/gpus/<id>
    let gpu_body = r#"{"id":"dgx:0","name":"NVIDIA GB10","device_id":"dev_dgx01","backend":"cuda","status":"idle","memory_gb":128}"#;
    let (base, srv) = spawn_mock_server("GET", "/v1/gpus/dgx%3A0", "200 OK", gpu_body).await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let (_, gpu) = fetch_gpu(&seam, "dgx:0").await.unwrap();
    assert_eq!(gpu.id, "dgx:0");
    srv.await.unwrap();

    // 2b. GET /v1/gpus/<id> with nested `device` summary object beside `device_id` (live API shape)
    let nested_gpu_body = r#"{"id":"dev_1d46:0","device_id":"dev_1d46","index":0,"name":"Radeon 8060S Graphics","backend":"rocm","memory_gb":122,"status":"idle","queued":0,"source":"device","hostname":"evo","device":{"id":"dev_1d46","name":"evo","state":"offline","fleet":true},"queue_depth":0}"#;
    let (base, srv) = spawn_mock_server(
        "GET",
        "/v1/gpus/dev_1d46%3A0",
        "200 OK",
        nested_gpu_body,
    )
    .await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let (_, gpu) = fetch_gpu(&seam, "dev_1d46:0").await.unwrap();
    assert_eq!(gpu.device_id, "dev_1d46");
    assert_eq!(gpu.backend, "rocm");
    srv.await.unwrap();

    // 3. GET /v1/gpus/queue
    let queue_body = r#"{"queue":[{"id":"job_1","status":"queued","gpu":"dgx:0","device":"dev_dgx01","type":"bench","command":["nvidia-smi"]}]}"#;
    let (base, srv) = spawn_mock_server(
        "GET",
        "/v1/gpus/queue?gpu=dgx%3A0&device=dev_dgx01&status=queued",
        "200 OK",
        queue_body,
    )
    .await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let (_, jobs) = fetch_queue(
        &seam,
        Some("dgx:0"),
        Some("dev_dgx01"),
        Some(GpuQueueStatus::Queued),
    )
    .await
    .unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].id, "job_1");
    srv.await.unwrap();

    // 4a. POST /v1/gpus/run (pool)
    let run_resp = r#"{"id":"job_pool_1","status":"queued"}"#;
    let (base, srv) = spawn_mock_server("POST", "/v1/gpus/run", "200 OK", run_resp).await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let res = submit_run(
        &seam,
        None,
        Some(GpuBackend::Cuda),
        Some(64.0),
        true,
        Some("eval"),
        &["python3".into(), "eval.py".into()],
    )
    .await
    .unwrap();
    assert_eq!(res["id"], "job_pool_1");
    let raw_req = srv.await.unwrap();
    let req_body: Value =
        serde_json::from_str(raw_req.split("\r\n\r\n").nth(1).unwrap_or("")).unwrap();
    assert_eq!(
        req_body,
        json!({
            "type": "eval",
            "when_idle_only": true,
            "input": {
                "command": "python3 eval.py",
                "required_backend": "CUDA",
                "memory_gb": 64,
                "when_idle_only": true
            }
        })
    );

    // 4b. POST /v1/gpus/<id>/run (targeted GPU)
    let targeted_resp = r#"{"id":"job_dgx_1","status":"queued","gpu":"dgx:0"}"#;
    let (base, srv) =
        spawn_mock_server("POST", "/v1/gpus/dgx%3A0/run", "200 OK", targeted_resp).await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let res = submit_run(
        &seam,
        Some("dgx:0"),
        None,
        None,
        false,
        None,
        &["nvidia-smi".into()],
    )
    .await
    .unwrap();
    assert_eq!(res["id"], "job_dgx_1");
    assert!(render_run_result(&res).contains("job_dgx_1"));
    srv.await.unwrap();

    // 5. DELETE /v1/gpus/queue/<id>
    let cancel_resp = r#"{"id":"job_dgx_1","status":"cancelled"}"#;
    let (base, srv) =
        spawn_mock_server("DELETE", "/v1/gpus/queue/job_dgx_1", "200 OK", cancel_resp).await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let res = cancel_job(&seam, "job_dgx_1").await.unwrap();
    assert_eq!(res["status"], "cancelled");
    assert!(render_cancel_result("job_dgx_1", &res).contains("cancelled GPU job"));
    srv.await.unwrap();
}

#[test]
fn gpu_help_has_zero_legacy_queue_strings_and_owns_top_level_name() {
    let root = crate::Cli::command();
    for sub in root.get_subcommands() {
        if sub.get_name() != "gpu" {
            assert!(
                !sub.get_all_aliases().any(|a| a == "gpu"),
                "`hanzo {}` must not claim the `gpu` alias",
                sub.get_name()
            );
        }
    }

    let mut gpu_cmd = root
        .find_subcommand("gpu")
        .expect("`hanzo gpu` top-level command exists")
        .clone();
    let top_help = gpu_cmd.render_long_help().to_string();
    assert!(
        !top_help.contains("-jobs"),
        "top-level gpu help must not mention legacy `-jobs` names:\n{top_help}"
    );
    for sub_name in ["list", "show", "queue", "run", "cancel"] {
        let mut sub = gpu_cmd
            .find_subcommand(sub_name)
            .unwrap_or_else(|| panic!("`hanzo gpu {sub_name}` must exist"))
            .clone();
        let sub_help = sub.render_long_help().to_string();
        assert!(
            !sub_help.contains("-jobs"),
            "`hanzo gpu {sub_name}` help must not mention legacy `-jobs` names:\n{sub_help}"
        );
    }
}

#[tokio::test]
async fn gpu_list_caches_live_results_serves_cached_fast_and_falls_back_on_502() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = crate::dx_cache::DxCache::at(tmp.path().join("dx"));
    let cache_key = crate::dx_cache::DxCache::scope_key("gpu_list", "mainnet:hanzo", "");

    // 1. Live fetch populates the disk cache.
    let gpus_body = r#"{"gpus":[{"id":"dgx:0","name":"NVIDIA GB10","device_id":"dev_dgx01","backend":"cuda","status":"idle","memory_gb":128}]}"#;
    let (base, srv) = spawn_mock_server("GET", "/v1/gpus", "200 OK", gpus_body).await;
    let seam = Seam::for_http_test(&base, "test-gpu-jwt", Some("hanzo".into()));
    let live = fetch_gpus_cached(&seam, &cache, &cache_key, None, None, false, None, false)
        .await
        .unwrap();
    assert_eq!(live.gpus.len(), 1);
    assert!(live.cached_age_secs.is_none());
    assert!(live.fallback_reason.is_none());
    srv.await.unwrap();

    // 2. `--cached` returns immediately without touching any network socket.
    let closed_seam = Seam::for_http_test("http://127.0.0.1:9", "test-gpu-jwt", Some("hanzo".into()));
    let t0 = std::time::Instant::now();
    let hit = fetch_gpus_cached(
        &closed_seam,
        &cache,
        &cache_key,
        None,
        None,
        false,
        None,
        true,
    )
    .await
    .unwrap();
    assert!(t0.elapsed() < std::time::Duration::from_millis(200));
    assert_eq!(hit.gpus.len(), 1);
    assert_eq!(hit.gpus[0].id, "dgx:0");
    assert!(hit.cached_age_secs.is_some());
    assert!(hit.fallback_reason.is_none());

    // 3. Transient 502 on live fetch falls back gracefully to cached GPUs with reason + age.
    // Loop-accepting mock because `hanzo_client` retries 502 internally before returning status 502.
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_base = format!("http://{}", bad_listener.local_addr().unwrap());
    let bad_srv = tokio::spawn(async move {
        let body = r#"{"error":"upstream restarting"}"#;
        let reply = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        loop {
            let Ok((mut sock, _)) = bad_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    let bad_seam = Seam::for_http_test(&bad_base, "test-gpu-jwt", Some("hanzo".into()));
    let fallback = fetch_gpus_cached(
        &bad_seam,
        &cache,
        &cache_key,
        None,
        None,
        false,
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(fallback.gpus.len(), 1);
    assert_eq!(fallback.fallback_reason.as_deref(), Some("502"));
    assert!(fallback.cached_age_secs.is_some());
    bad_srv.abort();

    // 4. Auth 401 is NEVER masked by stale cache.
    let (auth_base, auth_srv) = spawn_mock_server(
        "GET",
        "/v1/gpus",
        "401 Unauthorized",
        r#"{"error":"invalid_token"}"#,
    )
    .await;
    let auth_seam = Seam::for_http_test(&auth_base, "test-gpu-jwt", Some("hanzo".into()));
    assert!(fetch_gpus_cached(
        &auth_seam,
        &cache,
        &cache_key,
        None,
        None,
        false,
        None,
        false,
    )
    .await
    .is_err());
    auth_srv.await.unwrap();
}

#[test]
fn gpu_lineage_and_progress_fields_decode_filter_and_render() {
    let lineage = GpuLineage {
        zoo_family: Some("Zen7".into()),
        species: Some("Zen".into()),
        study_id: Some("study-zen7-qat".into()),
        experiment_id: Some("exp-ptq1-01".into()),
        hypothesis_id: Some("hyp-001".into()),
        lineage_id: Some("lin-zen7-35b-v2g".into()),
    };
    assert_eq!(
        queue_query_with_lineage(Some("dgx:0"), None, Some(GpuQueueStatus::Running), &lineage),
        vec![
            "gpu=dgx:0",
            "status=running",
            "zoo_family=zen7",
            "study_id=study-zen7-qat",
            "experiment_id=exp-ptq1-01",
            "lineage_id=lin-zen7-35b-v2g",
        ]
    );

    let run_body = build_run_body_with_lineage(
        Some("dgx:0"),
        Some(GpuBackend::Cuda),
        Some(80.0),
        false,
        Some("research.bench"),
        &lineage,
        &["hanzo-engine".into(), "distill".into()],
    )
    .expect("lineage run body");
    assert_eq!(run_body["zoo_family"], "zen7");
    assert_eq!(run_body["species"], "zen");
    assert_eq!(run_body["lineage_id"], "lin-zen7-35b-v2g");
    assert_eq!(run_body["experiment_id"], "exp-ptq1-01");
    assert_eq!(run_body["input"]["zoo_family"], "zen7");
    assert_eq!(run_body["input"]["lineage_id"], "lin-zen7-35b-v2g");

    // Nested progress + snake_case fields
    let queue_val = json!({
        "queue": [
            {
                "id": "job_zen7_1",
                "status": "running",
                "gpu": "dgx:0",
                "worker": "dgx-spark",
                "type": "research.bench",
                "label": "zen7-qat",
                "zoo_family": "zen7",
                "lineage_id": "lin-zen7-35b-v2g",
                "experiment_id": "exp-ptq1-01",
                "progress": {
                    "pct": 62.5,
                    "step": 250,
                    "total_steps": 400,
                    "phase": "qat",
                    "message": "kl=0.14"
                }
            },
            {
                "id": "job_zen6_2",
                "status": "running",
                "gpu": "evo:0",
                "worker_node": "evo-x2",
                "zooFamily": "zen6",
                "lineageId": "lin-zen6-nano",
                "progress_pct": 50.0,
                "step": 5,
                "total_steps": 10,
                "stage": "eval"
            }
        ]
    });
    let jobs = decode_queue(&queue_val).expect("decode lineage queue");
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].zoo_family, "zen7");
    assert_eq!(jobs[0].lineage_id, "lin-zen7-35b-v2g");
    assert_eq!(jobs[0].experiment_id, "exp-ptq1-01");
    assert_eq!(jobs[0].worker, "dgx-spark");
    let p0 = jobs[0].effective_progress().expect("nested progress");
    assert_eq!(p0.pct, Some(62.5));
    assert_eq!(p0.step, Some(250));
    assert_eq!(p0.total_steps, Some(400));
    assert_eq!(p0.phase, "qat");

    assert_eq!(jobs[1].zoo_family, "zen6");
    assert_eq!(jobs[1].lineage_id, "lin-zen6-nano");
    assert_eq!(jobs[1].worker, "evo-x2");
    let p1 = jobs[1].effective_progress().expect("flat progress");
    assert_eq!(p1.pct, Some(50.0));
    assert_eq!(p1.step, Some(5));
    assert_eq!(p1.total_steps, Some(10));
    assert_eq!(p1.phase, "eval");

    let rendered = render_queue_table(&jobs);
    assert!(rendered.contains("family=zen7"));
    assert!(rendered.contains("lineage=lin-zen7-35b-v2g"));
    assert!(rendered.contains("exp=exp-ptq1-01"));
    assert!(rendered.contains("worker=dgx-spark"));
    assert!(rendered.contains("progress=62.5% 250/400 qat"));
    assert!(rendered.contains("worker=evo-x2"));
    assert!(rendered.contains("progress=50.0% 5/10 eval"));
}
