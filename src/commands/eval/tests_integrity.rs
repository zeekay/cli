//! P0 Evidence-Integrity regression tests for `hanzo eval` (all 5 findings):
//! 1. Multi-item execution (24-item suite) & strict independent grading (`exact`, `numeric`, etc.)
//! 2. Real streaming file/sharded SHA-256 on disk & fail-closed on missing files
//! 3. Measured streaming TTFT & usage tokens (never `duration/5`, never `24`/`64`, never `prompt_ms` as TTFT)
//! 4. Canonical `hanzo.verification-receipt/1` consumption (`POST /v1/models/verify`) & self-verified emission
//! 5. Strict loopback + no-redirect + all 4 independent consent scopes (`--public`, `--share-raw`, `--contribute-idle`, `--trainable`)

use serde_json::{json, Value};

use super::tests::{
    base_args, fixture, spawn_mock_server, VALID_DATA_SHA, VALID_MODEL_SHA, VALID_TOK_SHA,
};
use super::*;
use crate::commands::receipt;

#[tokio::test]
async fn p0_1_executes_all_24_items_and_rejects_nonempty_wrong_answers() {
    let dir = tempfile::tempdir().unwrap();
    let items: Vec<HarnessItem> = (0..24)
        .map(|i| HarnessItem {
            id: format!("q-{i:02}"),
            prompt: format!("What is {i} * 2?"),
            expected_answer: format!("{}", i * 2),
            grader: if i % 2 == 0 { "exact" } else { "numeric" }.to_string(),
        })
        .collect();
    let manifest_path = dir.path().join("suite-24.json");
    let manifest = HarnessManifest {
        study_id: "zen7-qual-24".to_string(),
        benchmark: "zen7-qual-24".to_string(),
        split: "test".to_string(),
        harness_commit: "abcdef0123456789".to_string(),
        dataset_digest: VALID_DATA_SHA.to_string(),
        prompt_digest: VALID_DATA_SHA.to_string(),
        max_tokens: 64,
        timeout_secs: None,
        temperature: Some(0.0),
        seed: None,
        items,
    };
    std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

    // First 18 items correct; last 6 items return plausible nonempty WRONG answers!
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c_ref = counter.clone();
    let (engine_url, _) = spawn_mock_server(move |req| {
        if req.path == "/v1/models" {
            return (200, None, json!({"data": [{"id": "zen7"}]}));
        }
        let idx = c_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let reply = if idx < 18 {
            if idx.is_multiple_of(2) {
                format!("{}", idx * 2)
            } else {
                format!("The answer is {}.", idx * 2)
            }
        } else {
            "999999 (confidently wrong nonempty output)".to_string()
        };
        (
            200,
            None,
            json!({
                "model": "zen7",
                "choices": [{"message": {"content": reply}}],
                "usage": {"prompt_tokens": 14, "completion_tokens": 6}
            }),
        )
    })
    .await;

    let mut args = base_args();
    args.manifest = Some(manifest_path);
    let report = execute_eval(&args, &engine_url, None, None, false)
        .await
        .expect("24-item eval runs cleanly");

    assert_eq!(report.metrics.questions, 24);
    assert_eq!(report.metrics.answered, 24);
    assert_eq!(report.metrics.graded, 24);
    assert_eq!(report.metrics.passed, 18);
    assert!((report.metrics.pass_rate.unwrap() - 0.75).abs() < 1e-6);
    let ci = report
        .metrics
        .pass_rate_ci
        .as_ref()
        .expect("n=24 emits Wilson 95% CI");
    assert_eq!(ci.method, "wilson-95");
    assert_eq!(ci.n, 24);
    assert!(ci.lo > 0.5 && ci.hi < 0.9);

    // Unknown grader or duplicate item IDs in manifest MUST fail validation
    let mut bad = manifest.clone();
    bad.items[0].grader = "nonempty_always_pass".to_string();
    assert!(bad.validate().is_err());

    let mut dup = manifest;
    dup.items[1].id = dup.items[0].id.clone();
    assert!(dup.validate().is_err());
}

#[tokio::test]
async fn p0_2_computes_real_disk_sha256_and_fails_closed_on_missing_artifact() {
    let dir = tempfile::tempdir().unwrap();
    let weights_file = dir.path().join("zen7.gguf");
    let tok_file = dir.path().join("tokenizer.json");
    let adapter_file = dir.path().join("adapter.safetensors");
    std::fs::write(&weights_file, b"abc").unwrap();
    std::fs::write(&tok_file, b"tokenizer-bytes-v1").unwrap();
    std::fs::write(&adapter_file, b"adapter-bytes-v1").unwrap();

    // FIPS 180-4 SHA-256("abc")
    let (w_sha, scheme) = sha256_weights_path(&weights_file).unwrap();
    assert_eq!(
        w_sha,
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(scheme, "file");

    // Sharded weights directory produces deterministic sharded-manifest digest sensitive to byte edits
    let shard_dir = dir.path().join("zen7-sharded");
    std::fs::create_dir_all(&shard_dir).unwrap();
    std::fs::write(shard_dir.join("model-00001.safetensors"), b"s1").unwrap();
    std::fs::write(shard_dir.join("model-00002.safetensors"), b"s2").unwrap();
    let (sh1, sc1) = sha256_weights_path(&shard_dir).unwrap();
    assert_eq!(sc1, "sharded-manifest");
    assert!(is_valid_sha256_digest(&sh1));
    std::fs::write(shard_dir.join("model-00002.safetensors"), b"s2-modified").unwrap();
    let (sh2, _) = sha256_weights_path(&shard_dir).unwrap();
    assert_ne!(sh1, sh2);

    // Wired into execute_eval: real disk hashes populate provenance AND canonical receipt
    let (engine_url, _) = spawn_mock_server(|req| {
        if req.path == "/v1/models/verify" {
            return (404, None, json!({}));
        }
        if req.path == "/v1/models" {
            return (200, None, json!({"data": [{"id": "zen7"}]}));
        }
        (
            200,
            None,
            json!({
                "model": "zen7",
                "choices": [{"message": {"content": "391 2,3,5,7,11,13 {\"status\":\"verified\",\"count\":4}"}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 15}
            }),
        )
    })
    .await;

    let mut args = base_args();
    args.weights_path = Some(weights_file);
    args.tokenizer_path = Some(tok_file.clone());
    args.adapter_path = Some(adapter_file.clone());
    args.out = Some(dir.path().join("out"));
    let report = execute_eval(&args, &engine_url, None, None, false)
        .await
        .expect("eval hashes real files on disk");
    assert_eq!(
        report.provenance.model_sha256.as_deref(),
        Some(w_sha.as_str())
    );
    assert_eq!(report.provenance.weights_scheme.as_deref(), Some("file"));
    assert_eq!(
        report.provenance.tokenizer_sha256.as_deref(),
        Some(sha256_file(&tok_file).unwrap().as_str())
    );
    assert_eq!(
        report.provenance.adapter_sha256.as_deref(),
        Some(sha256_file(&adapter_file).unwrap().as_str())
    );
    // Canonical receipt written and self-verified through `commands::receipt::read`
    let rcpt = report
        .verification_receipt
        .as_ref()
        .expect("deterministic eval emits canonical hanzo.verification-receipt/1");
    assert_eq!(rcpt["schema"], CANONICAL_RECEIPT_SCHEMA);
    let verified = receipt::read(rcpt).expect("emitted receipt passes strict reader");
    assert!(verified.verified);
    assert_eq!(verified.weights_sha256.as_deref(), Some(w_sha.as_str()));

    // Missing explicit weights file MUST fail closed (never hash model name)
    let mut missing = base_args();
    missing.weights_path = Some(dir.path().join("does-not-exist.gguf"));
    assert!(execute_eval(&missing, &engine_url, None, None, false)
        .await
        .is_err());
}

#[tokio::test]
async fn p0_3_non_streaming_prompt_ms_never_conflated_with_ttft() {
    let (engine_url, _) = spawn_mock_server(|req| {
        if req.path == "/v1/models/verify" {
            return (404, None, json!({}));
        }
        if req.path == "/v1/models" {
            return (200, None, json!({"data": [{"id": "zen7"}]}));
        }
        (
            200,
            None,
            json!({
                "model": "zen7",
                "choices": [{"message": {"content": "391"}}],
                "usage": {"prompt_tokens": 40, "completion_tokens": 12},
                "timings": {"prompt_ms": 22.0}
            }),
        )
    })
    .await;
    let mut args = base_args();
    args.samples = Some(1);
    let report = execute_eval(&args, &engine_url, None, None, false)
        .await
        .unwrap();
    // prompt_ms MUST NOT be fabricated into ttft_ms, and n=1 MUST NOT invent a CI
    assert!(report.metrics.ttft_ms.is_none());
    assert!(report.metrics.prefill_tok_per_sec.is_some());
    assert!(report.metrics.decode_tok_per_sec.is_none());
    assert!(report.metrics.pass_rate_ci.is_none());
    assert!(report.metrics.decode_tok_per_sec_ci.is_none());
    assert!(report.metrics.prefill_tok_per_sec_ci.is_none());
    assert!(report.metrics.ttft_ms_ci.is_none());
}

#[tokio::test]
async fn p0_4_consumes_canonical_verify_endpoint_and_fails_closed_on_tampered_receipt() {
    let valid = fixture("p-graded.json");
    let valid_clone = valid.clone();
    let (engine_url, reqs) = spawn_mock_server(move |req| {
        if req.path == "/v1/models/verify" {
            return (200, None, valid_clone.clone());
        }
        (
            500,
            None,
            json!({"error": "should not fall back to chat/completions"}),
        )
    })
    .await;

    let report = execute_eval(&base_args(), &engine_url, None, None, false)
        .await
        .expect("canonical /v1/models/verify receipt accepted");
    assert_eq!(report.study.source, "hanzo-engine-verify");
    assert_eq!(report.metrics.questions, 2);
    assert_eq!(report.metrics.passed, 1);
    assert!(report.verification_receipt.is_some());
    assert_eq!(
        report.verification_receipt.as_ref().unwrap()["receipt_sha256"],
        valid["receipt_sha256"]
    );
    // Only called /v1/models/verify (never ad-hoc /v1/chat/completions)
    assert_eq!(
        reqs.lock()
            .unwrap()
            .iter()
            .map(|r| r.path.as_str())
            .collect::<Vec<_>>(),
        vec!["/v1/models/verify"]
    );

    // Tampered receipt from /v1/models/verify MUST FAIL CLOSED (never silently fall back)
    let tampered = fixture("n-tampered-total.json");
    let (bad_engine, _) = spawn_mock_server(move |req| {
        if req.path == "/v1/models/verify" {
            return (200, None, tampered.clone());
        }
        (
            200,
            None,
            json!({"choices": [{"message": {"content": "391"}}]}),
        )
    })
    .await;
    let err = execute_eval(&base_args(), &bad_engine, None, None, false)
        .await
        .expect_err("tampered canonical receipt must fail closed");
    assert!(err.to_string().contains("verification-receipt"));

    // Redirect on /v1/models/verify MUST fail closed
    let (redir_engine, _) = spawn_mock_server(|req| {
        if req.path == "/v1/models/verify" {
            return (302, Some("https://evil.example/verify"), json!({}));
        }
        (404, None, json!({}))
    })
    .await;
    let redir_err = execute_eval(&base_args(), &redir_engine, None, None, false)
        .await
        .expect_err("redirect on /v1/models/verify must fail closed");
    assert!(redir_err.to_string().contains("redirect"));
}

#[tokio::test]
async fn p0_5_enforces_all_four_independent_consent_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_path = dir.path().join("consent-manifest.json");
    let manifest = HarnessManifest {
        study_id: "zen7-consent-test".to_string(),
        benchmark: "zen7-consent-test".to_string(),
        split: "all".to_string(),
        harness_commit: "deadbeef12345678".to_string(),
        dataset_digest: VALID_DATA_SHA.to_string(),
        prompt_digest: VALID_DATA_SHA.to_string(),
        max_tokens: 64,
        timeout_secs: None,
        temperature: Some(0.0),
        seed: None,
        items: vec![
            HarnessItem {
                id: "c1".to_string(),
                prompt: "p1".to_string(),
                expected_answer: "ok".to_string(),
                grader: "exact".to_string(),
            },
            HarnessItem {
                id: "c2".to_string(),
                prompt: "p2".to_string(),
                expected_answer: "ok".to_string(),
                grader: "exact".to_string(),
            },
        ],
    };
    std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

    let (engine_url, _) = spawn_mock_server(|req| {
        if req.path == "/v1/models" {
            return (
                200,
                None,
                json!({
                    "data": [{
                        "id": "zen7",
                        "quantization": "Q4_K_M",
                        "context_length": 32768,
                        "model_sha256": VALID_MODEL_SHA,
                        "tokenizer_sha256": VALID_TOK_SHA,
                        "adapter_sha256": "none",
                        "engine_revision": "v1.7.110"
                    }]
                }),
            );
        }
        (
            200,
            None,
            json!({
                "model": "zen7",
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2}
            }),
        )
    })
    .await;
    let (api_url, api_reqs) = spawn_mock_server(|_req| (200, None, json!({"ok": true}))).await;

    // Default consent: all 4 scopes are false
    assert_eq!(base_args().consent(), EvalConsent::default());

    // --submit --trainable (ONLY scope d): grants trainable=true, keeps visibility=private & raw omitted
    let mut train_args = base_args();
    train_args.manifest = Some(manifest_path);
    train_args.submit = true;
    train_args.trainable = true;
    let r_train = execute_eval(&train_args, &engine_url, Some(&api_url), Some("tok"), false)
        .await
        .unwrap();
    assert!(!r_train.consent.publish_verified_results);
    assert!(!r_train.consent.share_raw_samples);
    assert!(!r_train.consent.contribute_idle_compute);
    assert!(r_train.consent.participate_distributed_training);
    assert!(!r_train.idle_compute_authorized);

    let sub = r_train.submission.as_ref().unwrap();
    assert_eq!(sub.visibility, "private");
    assert!(sub.trainable);
    assert!(!sub.shared_raw_samples);
    assert_eq!(sub.grant_status, Some(200));

    {
        let reqs = api_reqs.lock().unwrap();
        let grant = reqs
            .iter()
            .find(|r| r.path == "/v1/research/grants")
            .expect("grant posted for trainable scope");
        assert_eq!(grant.body["visibility"], Value::Null);
        assert_eq!(grant.body["publishable"], Value::Null);
        assert_eq!(grant.body["trainable"], json!(true));
        let exp = reqs
            .iter()
            .find(|r| r.path == "/v1/research/experiments")
            .unwrap();
        assert_eq!(exp.body["attempts"].as_array().map(Vec::len), Some(0));
    }

    // Verified hanzod worker receipt probe requires authorized=true AND signed_manifests_only=true
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (good_hanzod, _) = spawn_mock_server(|_| {
        (
            200,
            None,
            json!({"authorized": true, "signed_manifests_only": true, "worker_id": "w-01"}),
        )
    })
    .await;
    let ok_worker = super::engine::probe_hanzod_worker_receipt(&client, Some(&good_hanzod)).await;
    assert!(ok_worker.authorized);
    assert_eq!(ok_worker.worker_id.as_deref(), Some("w-01"));

    let (unsigned_hanzod, _) = spawn_mock_server(|_| {
        (
            200,
            None,
            json!({"authorized": true, "signed_manifests_only": false}),
        )
    })
    .await;
    let bad_worker =
        super::engine::probe_hanzod_worker_receipt(&client, Some(&unsigned_hanzod)).await;
    assert!(!bad_worker.authorized);
}
