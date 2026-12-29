//! Contract tests for the complete canonical `/v1/zoo/*` Open Intelligence CLI surface:
//! - Command routing across all Open Intelligence read & write subcommands
//! - Global `--json` and human-readable table rendering
//! - Live gate retrieval (zero hardcoded G1-G12 definitions)
//! - Fail-closed authentication on writes, `fleet`, and `--include-private`
//! - SSE `hanzo zoo watch` streaming from `/v1/zoo/stream` (human + NDJSON)
//! - Clean HTTP error handling for 401, 403, 404, and 5xx responses.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use clap::{CommandFactory, Parser};
use hanzo_client::ZooClient;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::commands::zoo::execute;
use crate::commands::zoo_types::ZooArgs;
use crate::{Cli, Commands};

#[derive(Debug, Clone)]
struct Req {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

fn parse_zoo(argv: &[&str]) -> ZooArgs {
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
    let hoisted = crate::hoist(&Cli::command(), owned);
    let cli =
        Cli::try_parse_from(&hoisted).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
    match cli.command {
        Some(Commands::Zoo(args)) => *args,
        _ => panic!("expected Commands::Zoo for {argv:?}"),
    }
}

async fn read_req(stream: &mut tokio::net::TcpStream) -> Req {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break raw.len();
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_string();
            if kl == "content-length" {
                content_len = vl.parse().unwrap_or(0);
            }
            headers.insert(kl, vl);
        }
    }
    let mut body_bytes = raw[header_end..].to_vec();
    while body_bytes.len() < content_len {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&chunk[..n]);
    }
    Req {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body_bytes).to_string(),
    }
}

async fn spawn_router(
    expected: usize,
    handler: impl Fn(&Req) -> (u16, &'static str, String) + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<Req>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        for _ in 0..expected {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let req = read_req(&mut stream).await;
            let (status, ct, body) = handler(&req);
            seen_bg.lock().unwrap().push(req);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                401 => "Unauthorized",
                403 => "Forbidden",
                404 => "Not Found",
                500 => "Internal Server Error",
                503 => "Service Unavailable",
                _ => "Error",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), seen)
}

#[test]
fn parses_all_canonical_open_intelligence_subcommands() {
    let cases: &[&[&str]] = &[
        &["hanzo", "zoo"],
        &["hanzo", "zoo", "status", "--json"],
        &["hanzo", "zoo", "health"],
        &["hanzo", "zoo", "models", "--tier", "core", "--family", "Zen 7"],
        &["hanzo", "zoo", "families"],
        &["hanzo", "zoo", "generations"],
        &["hanzo", "zoo", "generations", "zen7"],
        &["hanzo", "zoo", "show", "zen7-35b-a3b"],
        &["hanzo", "zoo", "lineage", "zen7-35b-a3b", "--direction", "all", "--relation", "quantized"],
        &["hanzo", "zoo", "artifacts", "zen7-35b-a3b"],
        &["hanzo", "zoo", "gates", "zen7-35b-a3b", "--format", "bf16"],
        &["hanzo", "zoo", "receipts"],
        &["hanzo", "zoo", "receipts", "rcpt-42"],
        &["hanzo", "zoo", "releases", "--species", "zen", "--confirmed", "true"],
        &["hanzo", "zoo", "updates", "--species", "zen"],
        &[
            "hanzo", "zoo", "updates", "post",
            "--title", "Dual 12/12 pass",
            "--message", "All live gates green",
            "--family", "zen7",
            "--model", "zen7-35b-a3b",
            "--kind", "gate",
            "--receipt", "rcpt://zen7/1",
            "--visibility", "public",
        ],
        &["hanzo", "zoo", "hypotheses", "--domain", "math", "--status", "open", "--limit", "10"],
        &["hanzo", "zoo", "hypotheses", "hyp-1"],
        &["hanzo", "zoo", "experiments", "--domain", "coding", "--status", "complete"],
        &["hanzo", "zoo", "experiments", "exp-1"],
        &["hanzo", "zoo", "runs", "--model", "zen7-35b-a3b"],
        &["hanzo", "zoo", "evaluations", "--model", "zen7-35b-a3b", "--benchmark", "mmlu"],
        &["hanzo", "zoo", "evaluations", "eval-1"],
        &["hanzo", "zoo", "benchmarks", "--domain", "reasoning"],
        &["hanzo", "zoo", "benchmarks", "gpqa"],
        &["hanzo", "zoo", "datasets", "--domain", "coding"],
        &["hanzo", "zoo", "memory"],
        &["hanzo", "zoo", "memory", "mb-1"],
        &["hanzo", "zoo", "papers", "--domain", "alignment", "--status", "published"],
        &["hanzo", "zoo", "papers", "paper-1"],
        &["hanzo", "zoo", "fleet", "--machine", "dgx", "--model", "zen7-35b-a3b", "--phase", "gate", "--status", "active"],
        &["hanzo", "zoo", "network", "--status", "online"],
        &["hanzo", "zoo", "commons"],
        &["hanzo", "zoo", "contributions", "--contributor", "alice", "--status", "verified"],
        &["hanzo", "zoo", "verifications", "--status", "verified"],
        &["hanzo", "zoo", "rewards", "--recipient", "0xabc", "--status", "settled"],
        &["hanzo", "zoo", "chain"],
        &["hanzo", "zoo", "watch", "--species", "zen", "--event", "gate_update", "--last-event-id", "40", "--limit", "2", "--json"],
    ];
    for argv in cases {
        let _ = parse_zoo(argv);
    }
}

#[tokio::test]
async fn routes_open_intelligence_surface_for_table_and_json() {
    let (base, seen) = spawn_router(28, |req| {
        let path = req.target.split('?').next().unwrap_or("");
        match (req.method.as_str(), path) {
            ("GET", "/v1/zoo") => (
                200,
                "application/json",
                json!({
                    "visibility": "public",
                    "generated_at": "2026-12-29T22:00:00Z",
                    "dashboard_url": "/v1/zoo/dashboard",
                    "gate_policy": "live-server-policy-v2",
                    "gate_specs": [
                        {"id": "G1", "name": "server_identity", "description": "from server"},
                        {"id": "G2", "name": "server_privacy", "description": "from server"}
                    ],
                    "kpis": {
                        "core_models_total": 20,
                        "core_generations": 8,
                        "dual_format_certified": 6,
                        "specialist_models_total": 48,
                        "specialist_families": 6,
                        "global_species_total": 10,
                        "open_blockers": 1,
                        "active_jobs": 2
                    },
                    "generations": [{
                        "id": "zen7",
                        "name": "Zen 7",
                        "kind": "core",
                        "generation": 7,
                        "visibility": "public",
                        "status": "in_gate",
                        "availability": "Apache-2.0",
                        "models_total": 4,
                        "models_certified": 2,
                        "formats_total": 8,
                        "formats_passed": 6,
                        "gates_passed": 72,
                        "gates_total": 96,
                        "open_blockers": 1
                    }],
                    "specialists": [],
                    "recent_updates": [],
                    "gpu": {"status": "ready", "active_jobs": 2, "queued_jobs": 1, "hardware_classes": ["GB10"]}
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/generations") => (
                200,
                "application/json",
                json!({
                    "visibility": "public",
                    "total": 2,
                    "core": [{"id": "zen7", "name": "Zen 7", "kind": "core", "status": "in_gate", "models_total": 4, "models_certified": 2}],
                    "specialists": [{"id": "kai", "name": "Kai", "kind": "specialist", "status": "public", "models_total": 3, "models_certified": 3}]
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/generations/zen7") => (
                200,
                "application/json",
                json!({
                    "visibility": "public",
                    "generation": {"id": "zen7", "name": "Zen 7", "kind": "core", "status": "in_gate", "models_total": 1, "models_certified": 0},
                    "models": [{"id": "zen7-35b-a3b", "name": "Zen 7 35B-A3B", "family": "Zen 7", "status": "gating", "certified": false}],
                    "updates": [{"id": "u1", "kind": "gate", "actor": "ci", "title": "BF16 passed", "created_at": "2026-12-29T20:00:00Z"}]
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/models/zen7-35b-a3b") => (
                200,
                "application/json",
                json!({
                    "visibility": "public",
                    "model": {
                        "id": "zen7-35b-a3b",
                        "name": "Zen 7 35B-A3B Flagship",
                        "family": "Zen 7",
                        "architecture": "Sparse MoE",
                        "context_length": 1048576,
                        "status": "gating",
                        "license": "Apache-2.0",
                        "certified": false,
                        "hf_repos": ["zenlm/zen7-35b-a3b"],
                        "gates_summary": {
                            "master_passed": 12, "master_total": 12,
                            "quant_passed": 11, "quant_total": 12,
                            "formats_certified": 1, "formats_total": 2,
                            "paired_certified": false
                        },
                        "formats": [
                            {
                                "format": "bf16",
                                "label": "BF16 Master",
                                "role": "master",
                                "hf_repo": "zenlm/zen7-35b-a3b",
                                "checkpoint_sha256": "abcdef0123456789",
                                "gates_passed": 12,
                                "gates_total": 12,
                                "certified": true,
                                "gates": [
                                    {"gate": "LIVE-G1", "name": "dynamic_server_gate", "status": "pass", "score": 1.0, "receipt_ref": "rcpt://bf16/g1", "detail": "verified live"}
                                ]
                            },
                            {
                                "format": "ptq1_0",
                                "label": "Ternary GGUF",
                                "role": "quantized",
                                "hf_repo": "zenlm/zen7-mini-35b-a3b-GGUF",
                                "checkpoint_sha256": "1122334455667788",
                                "gates_passed": 11,
                                "gates_total": 12,
                                "certified": false,
                                "gates": [
                                    {"gate": "LIVE-G1", "name": "dynamic_server_gate", "status": "pass", "receipt_ref": "rcpt://ptq/g1"}
                                ]
                            }
                        ]
                    },
                    "provenance": {
                        "foundation": "Qwen4",
                        "license": "Apache-2.0",
                        "gate_policy": "live-dual-format-policy"
                    }
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/specimens/zen7-35b-a3b") => (
                200,
                "application/json",
                json!({
                    "id": "zen7-35b-a3b",
                    "name": "Zen 7 35B-A3B",
                    "family": "Zen 7",
                    "status": "gating",
                    "license": "Apache-2.0",
                    "parameter_label": "35B-A3B",
                    "derivation_relation": "pretrain",
                    "lineage_policy": {"license_compatible": true, "decontamination_status": "verified", "derivation_allowed": true},
                    "visibility": "public"
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/specimens/zen7-35b-a3b/ancestors") => (
                200,
                "application/json",
                json!({
                    "specimen_id": "zen7-35b-a3b",
                    "visibility": "public",
                    "ancestors": [{"id": "corpus:zen7-open", "name": "Zen 7 Open Corpus", "kind": "pretraining_corpus", "relation": "pretrain", "depth": 1, "direct_parent_of": ["zen7-35b-a3b"]}],
                    "edges": [{"from": "corpus:zen7-open", "to": "zen7-35b-a3b", "relation": "pretrain", "kind": "pretraining_corpus"}],
                    "max_depth": 1,
                    "total": 1
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/specimens/zen7-35b-a3b/descendants") => (
                200,
                "application/json",
                json!({
                    "specimen_id": "zen7-35b-a3b",
                    "visibility": "public",
                    "descendants": [{"id": "zen7-mini-ptq1_0", "name": "Zen 7 Mini", "family": "Zen 7", "relation": "quantized", "depth": 1, "parent_id": "zen7-35b-a3b", "license": "Apache-2.0"}],
                    "edges": [{"from": "zen7-35b-a3b", "to": "zen7-mini-ptq1_0", "relation": "quantized", "kind": "base_model"}],
                    "total": 1
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/models/zen7-35b-a3b/artifacts") => (
                200,
                "application/json",
                json!({
                    "visibility": "public",
                    "total": 1,
                    "artifacts": [{"id": "art-gguf-1", "title": "zen7-ptq1_0.gguf", "status": "verified", "model": "zen7-35b-a3b", "sha256": "deadbeef01"}]
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/receipts") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "rcpt-1", "title": "BF16 G1..G12", "status": "verified", "model": "zen7-35b-a3b", "sha256": "aaaa1111"}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/receipts/rcpt-1") => (
                200,
                "application/json",
                json!({"id": "rcpt-1", "model": "zen7-35b-a3b", "status": "verified", "sha256": "aaaa1111"})
                .to_string(),
            ),
            ("GET", "/v1/zoo/releases") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "rel-zen7", "title": "Zen 7 GA", "status": "staged", "species": "zen"}]})
                .to_string(),
            ),
            ("POST", "/v1/zoo/updates") => (
                201,
                "application/json",
                json!({
                    "id": "upd-live-7",
                    "family": "zen7",
                    "model_slug": "zen7-35b-a3b",
                    "kind": "gate",
                    "title": "Dual 12/12 pass",
                    "message": "All live gates green",
                    "actor": "z",
                    "receipt_ref": "rcpt://zen7/1",
                    "visibility": "public",
                    "created_at": "2026-12-29T22:01:00Z"
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/hypotheses") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "hyp-1", "title": "PLE reduces routing variance", "status": "confirmed", "domain": "architecture", "score": 0.94}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/experiments") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "exp-1", "title": "PTQ1_0 QAT Ablation", "status": "complete", "domain": "quantization"}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/evaluations") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "eval-1", "title": "MMLU-Pro", "status": "verified", "model": "zen7-35b-a3b", "score": 86.4}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/benchmarks") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "bench-gpqa", "title": "GPQA Diamond", "status": "active", "domain": "science"}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/memory-banks") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "mb-1", "name": "Episodic Commons", "kind": "mem_episodic", "scope": "zoo.network", "entry_count": 256, "verified": true}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/papers") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "paper-1", "title": "Zen 7 Technical Report", "status": "published", "domain": "frontier"}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/fleet") => (
                200,
                "application/json",
                json!({
                    "generated_at": "2026-12-29T22:02:00Z",
                    "org": "hanzo",
                    "visibility": "private_included",
                    "summary": {"active_agents": 1, "stale_agents": 0, "idle_machines": 2, "active_models": 1, "alerts_count": 1},
                    "agents": [{"agent_id": "ag-dgx-1", "machine_id": "dgx", "target_model": "zen7-35b-a3b", "phase": "gate", "step_current": 11, "step_total": 12, "status": "active", "last_metric": "kl=0.002"}],
                    "alerts": [{"kind": "stale_heartbeat", "severity": "warning", "target_model": "zen7-35b-a3b", "message": "worker-2 lagging"}]
                })
                .to_string(),
            ),
            ("GET", "/v1/zoo/network") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "nodes": [{"id": "node-sf-1", "title": "Hanzo US-West", "status": "online", "domain": "dso"}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/contributions") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "contrib-1", "title": "Eval Trace Pack", "status": "verified", "contributor": "alice"}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/verifications") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "ver-1", "title": "PoAI Proof #1", "status": "verified", "domain": "poai"}]})
                .to_string(),
            ),
            ("GET", "/v1/zoo/rewards") => (
                200,
                "application/json",
                json!({"visibility": "public", "total": 1, "data": [{"id": "rew-1", "title": "Epoch 12 Settlement", "status": "settled", "recipient": "0xabc", "amount": 420.5}]})
                .to_string(),
            ),
            _ => panic!("unexpected route: {} {}", req.method, req.target),
        }
    })
    .await;

    let client = ZooClient::with_token("tok-open").base(&base).org("hanzo");

    // Table-mode checks across every new command.
    let table_cases: Vec<(&[&str], &str)> = vec![
        (&["hanzo", "zoo", "status"], "live-server-policy-v2 (2 live gate specs)"),
        (&["hanzo", "zoo", "generations"], "SPECIALIST"),
        (&["hanzo", "zoo", "generations", "zen7"], "Zen 7 35B-A3B"),
        (&["hanzo", "zoo", "show", "zen7-35b-a3b"], "bf16"),
        (&["hanzo", "zoo", "lineage", "zen7-35b-a3b"], "corpus:zen7-open"),
        (&["hanzo", "zoo", "artifacts", "zen7-35b-a3b"], "art-gguf-1"),
        (&["hanzo", "zoo", "gates", "zen7-35b-a3b", "--format", "bf16"], "dynamic_server_gate"),
        (&["hanzo", "zoo", "receipts"], "rcpt-1"),
        (&["hanzo", "zoo", "receipts", "rcpt-1"], "aaaa1111"),
        (&["hanzo", "zoo", "releases", "--species", "zen", "--confirmed", "true"], "rel-zen7"),
        (
            &[
                "hanzo", "zoo", "updates", "post",
                "--title", "Dual 12/12 pass",
                "--message", "All live gates green",
                "--family", "zen7",
                "--model", "zen7-35b-a3b",
                "--kind", "gate",
                "--receipt", "rcpt://zen7/1",
                "--visibility", "public",
            ],
            "Posted gate update upd-live-7 on zen7-35b-a3b",
        ),
        (&["hanzo", "zoo", "hypotheses", "--domain", "math"], "hyp-1"),
        (&["hanzo", "zoo", "experiments", "--status", "complete"], "exp-1"),
        (&["hanzo", "zoo", "evaluations", "--model", "zen7-35b-a3b"], "eval-1"),
        (&["hanzo", "zoo", "benchmarks", "--domain", "science"], "bench-gpqa"),
        (&["hanzo", "zoo", "memory"], "Episodic Commons"),
        (&["hanzo", "zoo", "papers", "--status", "published"], "Zen 7 Technical Report"),
        (&["hanzo", "zoo", "fleet", "--machine", "dgx", "--phase", "gate"], "ag-dgx-1"),
        (&["hanzo", "zoo", "network"], "node-sf-1"),
        (&["hanzo", "zoo", "contributions", "--contributor", "alice"], "contrib-1"),
        (&["hanzo", "zoo", "verifications", "--status", "verified"], "ver-1"),
        (&["hanzo", "zoo", "rewards", "--recipient", "0xabc"], "rew-1"),
    ];

    for (argv, expect) in table_cases {
        let mut buf = Vec::new();
        execute(&client, parse_zoo(argv), &mut buf)
            .await
            .unwrap_or_else(|e| panic!("failed running {argv:?}: {e:#}"));
        let text = String::from_utf8(buf).unwrap();
        assert!(
            text.contains(expect),
            "expected {expect:?} in output for {argv:?}, got:\n{text}"
        );
    }

    // Verify global `--json` produces valid structured JSON on multiple commands.
    for argv in [
        &["hanzo", "zoo", "--json", "status"][..],
        &["hanzo", "zoo", "gates", "zen7-35b-a3b", "--json"][..],
        &["hanzo", "zoo", "fleet", "--json"][..],
        &["hanzo", "zoo", "hypotheses", "--json"][..],
    ] {
        let mut buf = Vec::new();
        execute(&client, parse_zoo(argv), &mut buf)
            .await
            .unwrap_or_else(|e| panic!("failed JSON run {argv:?}: {e:#}"));
        let parsed: Value = serde_json::from_slice(&buf)
            .unwrap_or_else(|e| panic!("invalid JSON for {argv:?}: {e}"));
        assert!(parsed.is_object(), "expected JSON object for {argv:?}");
    }

    // Verify exact POST /v1/zoo/updates payload & headers.
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 28);
    let post_upd = reqs
        .iter()
        .find(|r| r.method == "POST" && r.target == "/v1/zoo/updates")
        .expect("POST /v1/zoo/updates captured");
    assert_eq!(
        post_upd.headers.get("authorization").map(String::as_str),
        Some("Bearer tok-open")
    );
    let body: Value = serde_json::from_str(&post_upd.body).unwrap();
    assert_eq!(body["title"], "Dual 12/12 pass");
    assert_eq!(body["message"], "All live gates green");
    assert_eq!(body["family"], "zen7");
    assert_eq!(body["model_slug"], "zen7-35b-a3b");
    assert_eq!(body["kind"], "gate");
    assert_eq!(body["receipt_ref"], "rcpt://zen7/1");

    // Verify fleet query mapping.
    let fleet_req = reqs
        .iter()
        .find(|r| r.target.starts_with("/v1/zoo/fleet?"))
        .expect("GET /v1/zoo/fleet captured");
    assert!(fleet_req.target.contains("machine_id=dgx"));
    assert!(fleet_req.target.contains("phase=gate"));
}

#[tokio::test]
async fn fail_closed_auth_blocks_writes_fleet_and_private_reads_without_network_calls() {
    let (base, seen) = spawn_router(1, |_req| {
        panic!("fail-closed auth must never send an HTTP request when unauthenticated");
    })
    .await;

    // Anonymous client (no auth token).
    let anon = ZooClient::new().base(&base).org("hanzo");

    let blocked: &[&[&str]] = &[
        &["hanzo", "zoo", "updates", "post", "--title", "hi", "--message", "no auth"],
        &["hanzo", "zoo", "post-update", "zen", "zen7", "--kind", "note", "--title", "hi"],
        &["hanzo", "zoo", "gen-update", "zen", "zen7", "--stage", "public"],
        &["hanzo", "zoo", "claim", "zen", "zen7", "--holder", "w1"],
        &["hanzo", "zoo", "renew", "zen", "zen7", "--fencing-token", "1"],
        &["hanzo", "zoo", "release", "zen", "zen7"],
        &["hanzo", "zoo", "audit", "zen", "zen7", "--artifact", "bf16:repo", "--sha256", "abc"],
        &["hanzo", "zoo", "confirm", "zen", "zen7", "--artifact", "bf16:repo", "--sha256", "abc"],
        &["hanzo", "zoo", "fleet"],
        &["hanzo", "zoo", "status", "--include-private"],
        &["hanzo", "zoo", "models", "--include-private"],
        &["hanzo", "zoo", "watch", "--include-private"],
    ];

    for argv in blocked {
        let mut buf = Vec::new();
        let err = execute(&anon, parse_zoo(argv), &mut buf)
            .await
            .expect_err(&format!("expected fail-closed auth error for {argv:?}"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains("authentication required") && msg.contains("hanzo auth login"),
            "unexpected auth error for {argv:?}: {msg}"
        );
    }

    assert!(
        seen.lock().unwrap().is_empty(),
        "fail-closed commands must never touch the wire"
    );
}

#[tokio::test]
async fn sse_watch_streams_human_and_ndjson_with_limit_and_filters() {
    let (base, seen) = spawn_router(2, |_req| {
        let body = concat!(
            ": heartbeat keepalive\r\n\r\n",
            "id: 501\r\nevent: gate_update\r\ndata: {\"species\":\"zen\",\"model_slug\":\"zen7-35b-a3b\",\r\ndata: \"title\":\"G11 parity PASS\"}\r\n\r\n",
            "id: 502\r\nevent: gate_update\r\ndata: {\"species\":\"kai\",\"model_slug\":\"kai-1\",\"title\":\"ignored by filter\"}\r\n\r\n",
            "id: 503\r\nevent: release\r\ndata: {\"species\":\"zen\",\"model_slug\":\"zen7-35b-a3b\",\"title\":\"Staged\"}\r\n\r\n"
        )
        .to_string();
        (200, "text/event-stream", body)
    })
    .await;

    let client = ZooClient::with_token("watch-tok").base(&base).org("hanzo");

    // 1. Human-readable mode with species filter and limit=2.
    let mut human_buf = Vec::new();
    execute(
        &client,
        parse_zoo(&[
            "hanzo", "zoo", "watch",
            "--species", "zen",
            "--last-event-id", "500",
            "--limit", "2",
        ]),
        &mut human_buf,
    )
    .await
    .unwrap();
    let human = String::from_utf8(human_buf).unwrap();
    assert!(human.contains("[gate_update #501] zen7-35b-a3b G11 parity PASS"), "{human}");
    assert!(!human.contains("ignored by filter"), "{human}");
    assert!(human.contains("[release #503] zen7-35b-a3b Staged"), "{human}");

    // 2. NDJSON `--json` mode with `--event` filter.
    let mut json_buf = Vec::new();
    execute(
        &client,
        parse_zoo(&[
            "hanzo", "zoo", "watch",
            "--species", "zen",
            "--event", "gate_update",
            "--json",
        ]),
        &mut json_buf,
    )
    .await
    .unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&json_buf).unwrap().lines().collect();
    assert_eq!(lines.len(), 1, "expected 1 filtered NDJSON line, got {lines:?}");
    let ev: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(ev["id"], "501");
    assert_eq!(ev["event"], "gate_update");
    assert_eq!(ev["data"]["title"], "G11 parity PASS");

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].target.starts_with("/v1/zoo/stream?"));
    assert_eq!(
        reqs[0].headers.get("accept").map(String::as_str),
        Some("text/event-stream")
    );
    assert_eq!(
        reqs[0].headers.get("last-event-id").map(String::as_str),
        Some("500")
    );
}

#[tokio::test]
async fn clean_error_handling_for_401_404_and_5xx_and_live_fallbacks() {
    let (base, _seen) = spawn_router(7, |req| {
        let path = req.target.split('?').next().unwrap_or("");
        match path {
            "/v1/zoo/fleet" => (
                401,
                "application/problem+json",
                json!({"detail": "expired session token", "status": 401, "title": "Unauthorized"}).to_string(),
            ),
            "/v1/zoo/models/does-not-exist" => (
                404,
                "application/problem+json",
                json!({"detail": "model does-not-exist not found", "status": 404, "title": "Not Found"}).to_string(),
            ),
            "/v1/zoo/hypotheses" => (
                503,
                "application/problem+json",
                json!({"detail": "research upstream unavailable", "status": 503}).to_string(),
            ),
            "/v1/zoo/stream" => (
                500,
                "application/json",
                json!({"error": "event bus offline"}).to_string(),
            ),
            // Fallback check: /v1/zoo/releases -> 404 falls back cleanly to /v1/zoo/release-index.
            "/v1/zoo/releases" => (
                404,
                "application/problem+json",
                json!({"detail": "Not Found"}).to_string(),
            ),
            "/v1/zoo/release-index" => (
                200,
                "application/json",
                json!({
                    "visibility": "public",
                    "total": 1,
                    "summary": {"total": 1, "confirmed": 1, "unconfirmed": 0, "hf_matched": 1},
                    "data": [{
                        "species": "zen",
                        "generation": "zen7",
                        "artifact": "bf16:zenlm/zen7-35b-a3b",
                        "format": "BF16",
                        "hf_repo": "zenlm/zen7-35b-a3b",
                        "sha256": "deadbeef99",
                        "hf_match": true,
                        "gates_passed": 12,
                        "gates_total": 12,
                        "confirmed": true,
                        "confirmed_by": "z"
                    }]
                })
                .to_string(),
            ),
            _ => (404, "application/json", json!({"detail": "not found"}).to_string()),
        }
    })
    .await;

    let client = ZooClient::with_token("tok-err").base(&base).org("hanzo");

    // 1. 401 Unauthorized -> clean status + detail + login hint.
    let err401 = execute(&client, parse_zoo(&["hanzo", "zoo", "fleet"]), &mut Vec::new())
        .await
        .unwrap_err();
    let s401 = format!("{err401:#}");
    assert!(s401.contains("401") && s401.contains("expired session token") && s401.contains("hanzo auth login"), "{s401}");

    // 2. 404 Not Found -> clean status + detail.
    let err404 = execute(&client, parse_zoo(&["hanzo", "zoo", "show", "does-not-exist"]), &mut Vec::new())
        .await
        .unwrap_err();
    let s404 = format!("{err404:#}");
    assert!(s404.contains("404") && s404.contains("does-not-exist not found"), "{s404}");

    // 3. 5xx on REST endpoint (note: Http retries 503 up to retry::TRIES; use 500? Wait: Http retries 5xx too!).
    // Wait: let's check retry behavior! In hanzo-client, 503 is retried on GET, so let's verify 500 on SSE stream (no retry) and 503 on REST.
    let err500 = execute(&client, parse_zoo(&["hanzo", "zoo", "watch"]), &mut Vec::new())
        .await
        .unwrap_err();
    let s500 = format!("{err500:#}");
    assert!(s500.contains("500") && s500.contains("event bus offline"), "{s500}");

    // 4. Fallback on 404: `releases` -> `/v1/zoo/release-index`.
    let mut rel_buf = Vec::new();
    execute(&client, parse_zoo(&["hanzo", "zoo", "releases"]), &mut rel_buf)
        .await
        .unwrap();
    let rel_text = String::from_utf8(rel_buf).unwrap();
    assert!(rel_text.contains("Release Audit Matrix") && rel_text.contains("zenlm/zen7-35b-a3b"), "{rel_text}");

    // 5. 503 on REST (after retry exhaustion -> clean 503 Server Error).
    // Spawn a dedicated 503 server that handles all retry attempts cleanly.
    let (base503, _) = spawn_router(4, |_req| {
        (
            503,
            "application/problem+json",
            json!({"detail": "research upstream unavailable", "status": 503}).to_string(),
        )
    })
    .await;
    let client503 = ZooClient::with_token("tok-err").base(&base503).org("hanzo");
    let err503 = execute(&client503, parse_zoo(&["hanzo", "zoo", "hypotheses"]), &mut Vec::new())
        .await
        .unwrap_err();
    let s503 = format!("{err503:#}");
    assert!(s503.contains("503") && s503.contains("research upstream unavailable"), "{s503}");
}
