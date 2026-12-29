//! Comprehensive unit + mock HTTP/ZAP/WebSocket tests for `hanzo zoo` CLI & `ZooClient`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use clap::Parser;
use hanzo_client::zap::router_request_parts;
use hanzo_client::zoo_zap::{
    encode_event_push, encode_length_prefixed_envelopes, encode_zap_response, METHOD_SUBSCRIBE,
    ZAP_CONTENT_TYPE,
};
use hanzo_client::ZooClient;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::commands::zoo::execute;
use crate::commands::zoo_types::{parse_metrics_json, ZooCommand};
use crate::{Cli, Commands};

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
    raw_body: Vec<u8>,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> CapturedRequest {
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
    CapturedRequest {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body_bytes).to_string(),
        raw_body: body_bytes,
    }
}

async fn spawn_zoo_mock(
    expected_requests: usize,
) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);

    tokio::spawn(async move {
        for _ in 0..expected_requests {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let req = read_http_request(&mut stream).await;
            let path = req.target.split('?').next().unwrap_or("");
            let (ct, body) = if req.method == "POST" && path == "/v1/zap" {
                mock_zap_replay(&req.raw_body)
            } else {
                let (ct, text) = mock_route(&req.method, path);
                (ct, text.into_bytes())
            };
            seen_bg.lock().unwrap().push(req);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), seen)
}

fn mock_zap_replay(req_bytes: &[u8]) -> (&'static str, Vec<u8>) {
    let (method, promise, _cap, payload) = router_request_parts(req_bytes).unwrap();
    assert_eq!(method, METHOD_SUBSCRIBE);
    let sub_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
    let mut ack = [0u8; 13];
    ack[0] = 1;
    ack[1..5].copy_from_slice(&sub_id.to_le_bytes());
    ack[5..13].copy_from_slice(&107u64.to_le_bytes());
    let ack_env = encode_zap_response(200, promise, &ack);
    let p1 = encode_event_push(
        106,
        sub_id,
        "t-hanzo-zoo.private",
        br#"{"event":"audit_updated","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"private","timestamp":"2026-12-28T01:00:00Z","data":{"artifact":"ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF","confirmed":false}}"#,
    );
    let p2 = encode_event_push(
        107,
        sub_id,
        "t-hanzo-zoo.private",
        br#"{"event":"audit_confirmed","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"private","timestamp":"2026-12-28T01:00:01Z","data":{"artifact":"ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF","confirmed":true}}"#,
    );
    let e1 = encode_zap_response(200, promise, &p1);
    let e2 = encode_zap_response(200, promise, &p2);
    (
        ZAP_CONTENT_TYPE,
        encode_length_prefixed_envelopes(&[&ack_env, &e1, &e2]),
    )
}

fn sample_generation() -> Value {
    json!({
        "id": "zen7",
        "family": "zen",
        "species": "zen",
        "model_family_name": "Zen 7",
        "name": "Zen 7",
        "title": "Zen 7 35B-A3B Flagship",
        "order": 7,
        "stage": "gating",
        "visibility": "public",
        "architecture": "Sparse MoE (35B-A3B)",
        "params_summary": "36.32B core + 20.50B PLE",
        "context_length": 131072,
        "license": "Apache-2.0",
        "owner": "zen-release",
        "workstream": "Zen 7 Dual-Format 12/12 Closure",
        "summary": "Canonical BF16 master with NVFP4, MLX 4-bit, and PTQ1_0 GGUF.",
        "docs_markdown": "### Zen 7",
        "sha256_verified": true,
        "formats": [
            {"name": "BF16 Master", "format": "BF16", "precision": "bf16", "size": "72 GB", "hf_repo": "zenlm/zen7-35b-a3b", "sha256_ready": true, "status": "staged"},
            {"name": "True Ternary", "format": "PTQ1_0 GGUF", "precision": "1.75 bpw", "size": "10.35 GB", "hf_repo": "zenlm/zen7-mini-35b-a3b-GGUF", "sha256_ready": true, "status": "staged"}
        ],
        "model_ids": ["zen7-35b-a3b"],
        "gate": {
            "program": "hanzo-gate-dual-12",
            "gate_total": 12,
            "bf16_gates_passed": 12,
            "quant_gates_passed": 11,
            "certified": false,
            "receipt_refs": ["gate:zen7:bf16:12/12"]
        },
        "blockers": ["Finish PTQ1_0 Gate 12"],
        "next_milestone": "12/12 dual-format certification",
        "lease": {
            "family": "zen",
            "species": "zen",
            "generation": "zen7",
            "track": "ptq1_0",
            "holder": "worker-dgx-1",
            "work": "PTQ1_0 QAT recovery",
            "node": "dgx",
            "job_id": "job-42",
            "fencing_token": 7,
            "ttl_seconds": 1800,
            "expires_at": "2026-12-27T23:00:00Z",
            "active": true
        }
    })
}

fn mock_route(method: &str, path: &str) -> (&'static str, String) {
    match (method, path) {
        ("GET", "/v1/zoo/overview") => (
            "application/json",
            json!({
                "visibility": "public",
                "models": {"total": 10, "by_family": {"Zen 7": 3}},
                "studies_total": 4,
                "runs_total": 25,
                "datasets_total": 6,
                "confirmed_improvements": 5,
                "falsifications": 1,
                "scientific_credit": 6,
                "satori_milestones": [{"id": "M0", "title": "Foundation", "status": "verified", "evidence_runs": 4, "study_ids": ["s1"], "summary": "ok"}],
                "federated": {"mode": "spec_and_reference", "recorded_rounds": 0, "specs": ["ZIP-0410", "ZIP-0423"], "governance_url": "https://zips.zoo.ngo"},
                "memory_banks": {"total": 2, "public_count": 2, "endpoint": "/v1/zoo/memory-banks", "commons_total": 5, "commons_public": 4, "commons_endpoint": "/v1/zoo/commons", "marketplace_url": "https://zoo.network"},
                "chain": {"status": "live", "zoo_chain_id": 200200, "zoo_height": 1001, "zoo_has_quorum": true, "hanzo_chain_id": 36963, "hanzo_height": 2002, "hanzo_has_quorum": true, "qchain_height": 3003, "quasar_has_quorum": true},
                "realtime": {"protocol": "zap", "endpoint": "/v1/zap", "ws_endpoint": "/v1/ws", "subjects": {"public": "t-hanzo-zoo.public", "private": "t-hanzo-zoo.private"}}
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/families") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "summary": {"species_total": 10, "generations_total": 20, "public_weights": 15, "certified_dual_12": 12, "active_runs": 4, "zen_generations_total": 7, "recent_updates_total": 3},
                "data": [{
                    "id": "zen",
                    "species": "zen",
                    "name": "Zen",
                    "tagline": "Core Frontier Intelligence",
                    "category": "core_intelligence",
                    "order": 1,
                    "visibility": "public",
                    "description": "Zen family",
                    "organization": "Hanzo AI, Inc. · San Francisco, CA",
                    "readiness": {
                        "generations_total": 7,
                        "public_generations": 6,
                        "certified_generations": 6,
                        "active_runs": 2,
                        "formats": ["BF16", "MLX 4-bit", "PTQ1_0 GGUF"],
                        "stage_counts": {"public": 6, "gating": 1},
                        "bf16_gates_passed": 84,
                        "quant_gates_passed": 83,
                        "gates_total": 84
                    },
                    "generations": [sample_generation()]
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/families/zen") => (
            "application/json",
            json!({
                "visibility": "public",
                "family": {
                    "id": "zen",
                    "species": "zen",
                    "name": "Zen",
                    "tagline": "Core Frontier Intelligence",
                    "category": "core_intelligence",
                    "order": 1,
                    "visibility": "public",
                    "description": "Zen family",
                    "organization": "Hanzo AI, Inc. · San Francisco, CA",
                    "readiness": {"generations_total": 1, "public_generations": 0, "certified_generations": 0, "active_runs": 1, "formats": ["BF16", "PTQ1_0 GGUF"], "stage_counts": {"gating": 1}, "bf16_gates_passed": 12, "quant_gates_passed": 11, "gates_total": 12},
                    "generations": [sample_generation()]
                },
                "recent_runs": [],
                "recent_updates": [],
                "experiments_count": 3
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/families/zen/generations/zen7")
        | ("PUT", "/v1/zoo/families/zen/generations/zen7") => (
            "application/json",
            json!({
                "visibility": "private_included",
                "family": "zen",
                "species": "zen",
                "generation": sample_generation(),
                "benchmarks": {"mmlu": {"score": 88.5, "unit": "%", "metric": "acc", "run_id": "run-1", "completion": "complete", "verified": true}},
                "recent_runs": [],
                "recent_updates": []
            })
            .to_string(),
        ),
        ("POST", "/v1/zoo/families/zen/generations/zen7/updates") => (
            "application/json",
            json!({
                "visibility": "private_included",
                "update": {
                    "id": "upd-99",
                    "family": "zen",
                    "species": "zen",
                    "generation": "zen7",
                    "kind": "gate",
                    "title": "BF16 12/12 PASS",
                    "body": "All 12 gates green",
                    "commit_sha": "deadbeef",
                    "receipt_url": "https://api.hanzo.ai/receipts/99",
                    "visibility": "public",
                    "actor": "z",
                    "created_at": "2026-12-27T21:10:00Z"
                }
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/updates") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "data": [{
                    "id": "upd-1",
                    "family": "zen",
                    "species": "zen",
                    "generation": "zen7",
                    "kind": "milestone",
                    "title": "PTQ1_0 QAT started",
                    "visibility": "public",
                    "actor": "hanzo-research",
                    "created_at": "2026-12-27T20:00:00Z"
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/models") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "by_family": {"Zen 7": 1},
                "data": [{
                    "id": "zen7-35b-a3b",
                    "name": "Zen 7 35B-A3B",
                    "family": "Zen 7",
                    "tier": "flagship",
                    "status": "public",
                    "radar": {"math": 91.2, "coding": 93.4},
                    "benchmarks": {},
                    "recent_runs": []
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/models/zen7-35b-a3b") => (
            "application/json",
            json!({
                "visibility": "public",
                "model": {
                    "id": "zen7-35b-a3b",
                    "name": "Zen 7 35B-A3B",
                    "family": "Zen 7",
                    "architecture": "Sparse MoE",
                    "context_length": 131072,
                    "status": "public",
                    "license": "Apache-2.0",
                    "radar": {},
                    "benchmarks": {"humaneval": {"score": 94.0, "unit": "%", "metric": "pass@1", "run_id": "run-7", "completion": "complete", "verified": true}},
                    "recent_runs": []
                }
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/runs") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "next_cursor": "cursor-2",
                "data": [{
                    "id": "run-7",
                    "domain": "coding",
                    "model": "zen7-35b-a3b",
                    "study": "s-zen7",
                    "benchmark": "humaneval",
                    "outcome": "confirmed",
                    "completion": "complete",
                    "visibility": "public",
                    "measures": []
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/datasets") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "data": [{
                    "id": "ds-humaneval",
                    "name": "HumanEval+",
                    "domain": "coding",
                    "splits": [{"name": "test", "items": 164}],
                    "item_count": 164,
                    "decontamination_status": "verified",
                    "artifact_sha256s": [],
                    "linked_studies": [],
                    "linked_runs": [],
                    "tags": ["code"],
                    "visibility": "public"
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/commons") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "by_kind": {"mem": 1},
                "data": [{
                    "id": "mem-commons-1",
                    "kind": "mem",
                    "name": "Rust Systems Memory",
                    "description": "Verified skills",
                    "creator": "hanzo-research",
                    "scope": "zoo.network",
                    "compatible_models": ["zen7-35b-a3b"],
                    "verification_status": "verified",
                    "linked_studies": [],
                    "tags": ["rust"],
                    "monetization": {"network": "zoo", "chain_id": 200200, "asset": "ZOO", "model": "royalty", "creator_share_bps": 8000, "protocol_share_bps": 2000, "settlement_status": "ready", "marketplace_url": "https://zoo.network"},
                    "privacy_guarantee": "opt_in_explicit_publish_only"
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/commons/mem-commons-1") => (
            "application/json",
            json!({
                "id": "mem-commons-1",
                "kind": "mem",
                "name": "Rust Systems Memory",
                "description": "Verified skills",
                "creator": "hanzo-research",
                "scope": "zoo.network",
                "compatible_models": ["zen7-35b-a3b"],
                "verification_status": "verified",
                "linked_studies": [],
                "tags": ["rust"],
                "monetization": {"network": "zoo", "chain_id": 200200, "asset": "ZOO", "model": "royalty", "creator_share_bps": 8000, "protocol_share_bps": 2000, "settlement_status": "ready", "marketplace_url": "https://zoo.network"},
                "privacy_guarantee": "opt_in_explicit_publish_only"
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/memory-banks") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "data": [{
                    "id": "mb-1",
                    "name": "Core Episodic Bank",
                    "description": "Cross-model episodic memory",
                    "scope": "zoo.network",
                    "kind": "mem_episodic",
                    "compatible_models": ["zen7-35b-a3b"],
                    "schema_version": "hmem/1",
                    "entry_count": 512,
                    "linked_studies": [],
                    "verified": true,
                    "monetization": {"network": "zoo", "chain_id": 200200, "asset": "ZOO", "model": "royalty", "creator_share_bps": 8000, "protocol_share_bps": 2000, "settlement_status": "ready", "marketplace_url": "https://zoo.network"},
                    "privacy_guarantee": "opt_in_explicit_publish_only"
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/memory-banks/mb-1") => (
            "application/json",
            json!({
                "id": "mb-1",
                "name": "Core Episodic Bank",
                "description": "Cross-model episodic memory",
                "scope": "zoo.network",
                "kind": "mem_episodic",
                "compatible_models": ["zen7-35b-a3b"],
                "schema_version": "hmem/1",
                "entry_count": 512,
                "linked_studies": [],
                "verified": true,
                "monetization": {"network": "zoo", "chain_id": 200200, "asset": "ZOO", "model": "royalty", "creator_share_bps": 8000, "protocol_share_bps": 2000, "settlement_status": "ready", "marketplace_url": "https://zoo.network"},
                "privacy_guarantee": "opt_in_explicit_publish_only"
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/federated") => (
            "application/json",
            json!({
                "visibility": "public",
                "mode": "spec_and_reference",
                "specifications": [{"id": "ZIP-0410", "title": "Federated DSO", "summary": "Byzantine robust", "url": "https://zips.zoo.ngo/zip-0410"}],
                "rounds": [],
                "total_rounds": 0,
                "aggregation": {"algorithm": "trimmed_mean", "verified_receipts": 0, "rejected_receipts": 0, "pending_receipts": 0},
                "governance_url": "https://zips.zoo.ngo"
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/chain") => (
            "application/json",
            json!({
                "status": "live",
                "cached": false,
                "zoo_mainnet": {"key": "zoo", "brand": "Zoo", "network": "mainnet", "chain_id": 200200, "height": 1001, "peers_connected": 5, "peers_expected": 5, "has_quorum": true},
                "hanzo_mainnet": {"key": "hanzo", "brand": "Hanzo", "network": "mainnet", "chain_id": 36963, "height": 2002, "peers_connected": 5, "peers_expected": 5, "has_quorum": true},
                "qchain": {"height": 3003, "epoch": 12},
                "quasar": {"height": 4004, "has_quorum": true, "committee_members_alive": 5, "quorum_threshold": 4, "state_root": "0xabc"},
                "poai_anchors": [],
                "governance": {"zips_url": "https://zips.zoo.ngo", "network_url": "https://zoo.network", "key_zips": ["ZIP-0410", "ZIP-0423"]}
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/health") => (
            "application/json",
            json!({
                "ok": true,
                "subsystem": "zoo",
                "upstreams": {
                    "research": {"status": "ready", "latency_ms": 4},
                    "models": {"status": "ready", "latency_ms": 2},
                    "chain": {"status": "ready", "latency_ms": 9}
                }
            })
            .to_string(),
        ),
        ("POST", "/v1/zoo/families/zen/generations/zen7/claim")
        | ("POST", "/v1/zoo/families/zen/generations/zen7/renew") => (
            "application/json",
            json!({
                "visibility": "private_included",
                "ok": true,
                "released": false,
                "fencing_token": 8,
                "lease": {
                    "family": "zen",
                    "species": "zen",
                    "generation": "zen7",
                    "track": "ptq1_0",
                    "holder": "worker-dgx-1",
                    "work": "PTQ1_0 QAT",
                    "node": "dgx",
                    "job_id": "job-88",
                    "fencing_token": 8,
                    "ttl_seconds": 900,
                    "expires_at": "2026-12-27T23:30:00Z",
                    "active": true
                }
            })
            .to_string(),
        ),
        ("POST", "/v1/zoo/families/zen/generations/zen7/release") => (
            "application/json",
            json!({
                "visibility": "private_included",
                "ok": true,
                "released": true,
                "fencing_token": 8
            })
            .to_string(),
        ),
        ("GET", "/v1/zoo/release-index") => (
            "application/json",
            json!({
                "visibility": "public",
                "total": 1,
                "summary": {"total": 1, "confirmed": 1, "unconfirmed": 0, "hf_matched": 1},
                "data": [{
                    "id": "aud-1",
                    "family": "zen",
                    "species": "zen",
                    "generation": "zen7",
                    "artifact": "ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF",
                    "format": "PTQ1_0 GGUF",
                    "hf_repo": "zenlm/zen7-mini-35b-a3b-GGUF",
                    "sha256": "deadbeef1234567890",
                    "hf_sha256": "deadbeef1234567890",
                    "hf_match": true,
                    "gate_program": "hanzo-gate-dual-12",
                    "gates_passed": 12,
                    "gates_total": 12,
                    "decode_tok_s": 148.5,
                    "peak_vram_gib": 11.4,
                    "checks": {"identity": "PASS", "propaganda": "PASS", "privacy": "PASS", "safety": "PASS", "bench": "12/12"},
                    "confirmed": true,
                    "confirmed_by": "z"
                }]
            })
            .to_string(),
        ),
        ("POST", "/v1/zoo/families/zen/generations/zen7/audits")
        | ("POST", "/v1/zoo/families/zen/generations/zen7/confirm") => (
            "application/json",
            json!({
                "visibility": "private_included",
                "audit": {
                    "id": "aud-1",
                    "family": "zen",
                    "species": "zen",
                    "generation": "zen7",
                    "artifact": "ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF",
                    "format": "PTQ1_0 GGUF",
                    "hf_repo": "zenlm/zen7-mini-35b-a3b-GGUF",
                    "sha256": "deadbeef1234567890",
                    "hf_match": true,
                    "gates_passed": 12,
                    "gates_total": 12,
                    "decode_tok_s": 148.5,
                    "peak_vram_gib": 11.4,
                    "confirmed": true,
                    "confirmed_by": "z"
                }
            })
            .to_string(),
        ),
        _ => panic!("unexpected mock request: {method} {path}"),
    }
}

fn parse_zoo(argv: &[&str]) -> crate::commands::zoo_types::ZooArgs {
    use clap::CommandFactory;
    let owned: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
    let hoisted = crate::hoist(&Cli::command(), owned);
    let cli =
        Cli::try_parse_from(&hoisted).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
    match cli.command {
        Some(Commands::Zoo(args)) => *args,
        _ => panic!("expected Commands::Zoo for {argv:?}"),
    }
}

#[test]
fn parses_all_18_zoo_subcommands_and_global_flags() {
    let cases: &[&[&str]] = &[
        &["hanzo", "zoo"],
        &["hanzo", "zoo", "overview", "--org", "hanzo", "--include-private", "--json"],
        &["hanzo", "zoo", "families", "--species", "zen", "--query", "moe", "--org", "hanzo", "--include-private"],
        &["hanzo", "zoo", "family", "zen", "--json"],
        &["hanzo", "zoo", "gen", "zen", "zen7", "--include-private"],
        &["hanzo", "zoo", "updates", "--species", "zen", "--gen", "zen7", "--kind", "gate", "--limit", "10"],
        &["hanzo", "zoo", "models", "--family", "Zen 7", "--status", "public", "--query", "35b"],
        &["hanzo", "zoo", "model", "zen7-35b-a3b"],
        &["hanzo", "zoo", "runs", "--study", "s1", "--system", "zen7", "--benchmark", "mmlu", "--limit", "25", "--cursor", "c1"],
        &["hanzo", "zoo", "datasets", "--domain", "coding", "--query", "humaneval"],
        &["hanzo", "zoo", "commons"],
        &["hanzo", "zoo", "commons", "mem-commons-1"],
        &["hanzo", "zoo", "memory-banks"],
        &["hanzo", "zoo", "memory-banks", "mb-1"],
        &["hanzo", "zoo", "federated"],
        &["hanzo", "zoo", "chain"],
        &["hanzo", "zoo", "health"],
        &["hanzo", "zoo", "stream", "--org", "hanzo", "--include-private", "--cursor", "100", "--replay-once", "--json"],
        &["hanzo", "zoo", "dashboard", "--open"],
        &[
            "hanzo", "zoo", "update-gen", "zen", "zen7",
            "--stage", "gating",
            "--summary", "Dual format 12/12",
            "--owner", "zen-release",
            "--bf16-gates", "12",
            "--quant-gates", "12",
            "--gate-total", "12",
            "--gate-program", "hanzo-gate-dual-12",
            "--sha256-verified", "true",
            "--blocker", "Verify checksums",
            "--blocker", "Upload PTQ1_0",
            "--visibility", "public",
            "--fencing-token", "7",
            "--holder", "worker-dgx-1",
            "--org", "hanzo",
        ],
        &[
            "hanzo", "zoo", "post-update", "zen", "zen7",
            "--kind", "gate",
            "--title", "12/12 PASS",
            "--body", "All checks passed",
            "--commit", "deadbeef",
            "--receipt", "https://api.hanzo.ai/receipts/1",
            "--metrics", r#"{"bf16":12,"quant":12}"#,
            "--visibility", "public",
            "--org", "hanzo",
        ],
        &[
            "hanzo", "zoo", "claim", "zen", "zen7",
            "--holder", "worker-1", "--work", "QAT", "--node", "dgx",
            "--job-id", "job-1", "--ttl", "900", "--track", "ptq1_0", "--force", "--org", "hanzo",
        ],
        &[
            "hanzo", "zoo", "renew", "zen", "zen7",
            "--fencing-token", "8", "--holder", "worker-1", "--ttl", "1800",
            "--work", "QAT step 2", "--job-id", "job-1", "--track", "ptq1_0", "--org", "hanzo",
        ],
        &[
            "hanzo", "zoo", "release", "zen", "zen7",
            "--fencing-token", "8", "--holder", "worker-1", "--track", "ptq1_0", "--force", "--org", "hanzo",
        ],
        &[
            "hanzo", "zoo", "release-index", "--species", "zen", "--family", "zen",
            "--confirmed", "true", "--include-private",
        ],
        &[
            "hanzo", "zoo", "audit", "zen", "zen7",
            "--artifact", "ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF",
            "--sha256", "deadbeef1234",
            "--gate-program", "hanzo-gate-dual-12",
            "--gates-passed", "12", "--gates-total", "12",
            "--decode-tok-s", "148.5", "--peak-vram-gib", "11.4",
            "--hf-match", "true",
            "--checks", r#"{"identity":"PASS","propaganda":"PASS"}"#,
            "--track", "ptq1_0",
        ],
        &[
            "hanzo", "zoo", "confirm", "zen", "zen7",
            "--artifact", "ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF",
            "--sha256", "deadbeef1234",
            "--note", "Verified on Blackwell",
            "--revoke",
        ],
    ];
    for argv in cases {
        let _ = parse_zoo(argv);
    }

    // Verify repeatable --blocker & --metrics parser.
    let args = parse_zoo(&[
        "hanzo", "--as", "acme", "zoo", "--json", "update-gen", "zen", "zen7",
        "--blocker", "b1", "--blocker", "b2", "--sha256-verified", "false",
    ]);
    assert!(args.json);
    match args.command {
        Some(ZooCommand::UpdateGen {
            blocker,
            sha256_verified,
            ..
        }) => {
            assert_eq!(blocker, Some(vec!["b1".to_string(), "b2".to_string()]));
            assert_eq!(sha256_verified, Some(false));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    assert!(parse_metrics_json(Some(r#"{"acc": 92.5}"#)).unwrap().is_some());
    assert!(parse_metrics_json(Some("[1,2,3]")).is_err());
}

#[tokio::test]
async fn end_to_end_cli_executes_every_read_write_and_zap_replay_endpoint() {
    // 25 HTTP requests including binary POST /v1/zap replay (dashboard makes 0 HTTP requests).
    let (base, seen) = spawn_zoo_mock(25).await;
    let client = ZooClient::with_token("bearer-xyz")
        .base(&base)
        .org("hanzo");

    let invocations: Vec<(&[&str], &str)> = vec![
        (&["hanzo", "zoo", "overview"], "Realtime: zap (/v1/zap, /v1/ws)"),
        (&["hanzo", "zoo", "families", "--species", "zen", "--query", "moe", "--include-private"], "Global AI Species"),
        (&["hanzo", "zoo", "family", "zen"], "worker-dgx-1#7"),
        (&["hanzo", "zoo", "gen", "zen", "zen7"], "Active Lease: holder=worker-dgx-1"),
        (&["hanzo", "zoo", "updates", "--species", "zen", "--gen", "zen7", "--kind", "milestone", "--limit", "5"], "PTQ1_0 QAT started"),
        (&["hanzo", "zoo", "models", "--family", "Zen 7", "--status", "public", "--query", "35b"], "zen7-35b-a3b"),
        (&["hanzo", "zoo", "model", "zen7-35b-a3b"], "humaneval"),
        (&["hanzo", "zoo", "runs", "--study", "s-zen7", "--system", "zen7-35b-a3b", "--benchmark", "humaneval", "--limit", "10", "--cursor", "c0"], "Next cursor: cursor-2"),
        (&["hanzo", "zoo", "datasets"], "HumanEval+"),
        (&["hanzo", "zoo", "commons"], "mem-commons-1"),
        (&["hanzo", "zoo", "commons", "mem-commons-1"], "Rust Systems Memory"),
        (&["hanzo", "zoo", "memory-banks"], "Core Episodic Bank"),
        (&["hanzo", "zoo", "memory-banks", "mb-1"], "hmem/1"),
        (&["hanzo", "zoo", "federated"], "ZIP-0410"),
        (&["hanzo", "zoo", "chain"], "Zoo Mainnet (chain_id=200200)"),
        (&["hanzo", "zoo", "health"], "subsystem=zoo"),
        (
            &[
                "hanzo", "zoo", "update-gen", "zen", "zen7",
                "--stage", "gating",
                "--summary", "Updated summary",
                "--owner", "zen-release",
                "--bf16-gates", "12",
                "--quant-gates", "12",
                "--gate-total", "12",
                "--gate-program", "hanzo-gate-dual-12",
                "--sha256-verified", "true",
                "--blocker", "Pending HF upload",
                "--visibility", "public",
                "--fencing-token", "7",
                "--holder", "worker-dgx-1",
                "--org", "hanzo",
            ],
            "Zen 7 35B-A3B Flagship",
        ),
        (
            &[
                "hanzo", "zoo", "post-update", "zen", "zen7",
                "--kind", "gate",
                "--title", "BF16 12/12 PASS",
                "--body", "All 12 gates green",
                "--commit", "deadbeef",
                "--receipt", "https://api.hanzo.ai/receipts/99",
                "--metrics", r#"{"bf16":12}"#,
                "--visibility", "public",
                "--org", "hanzo",
            ],
            "Posted gate update upd-99",
        ),
        (
            &[
                "hanzo", "zoo", "claim", "zen", "zen7",
                "--holder", "worker-dgx-1", "--work", "PTQ1_0 QAT", "--node", "dgx",
                "--job-id", "job-88", "--ttl", "900", "--track", "ptq1_0", "--force", "--org", "hanzo",
            ],
            "token=#8",
        ),
        (
            &[
                "hanzo", "zoo", "renew", "zen", "zen7",
                "--fencing-token", "8", "--holder", "worker-dgx-1", "--ttl", "1800",
                "--work", "PTQ1_0 QAT step 2", "--job-id", "job-88", "--track", "ptq1_0", "--org", "hanzo",
            ],
            "track=ptq1_0",
        ),
        (
            &[
                "hanzo", "zoo", "release", "zen", "zen7",
                "--fencing-token", "8", "--holder", "worker-dgx-1", "--track", "ptq1_0", "--org", "hanzo",
            ],
            "Lease released",
        ),
        (
            &["hanzo", "zoo", "release-index", "--species", "zen", "--confirmed", "true", "--include-private"],
            "SPECIES/GEN",
        ),
        (
            &[
                "hanzo", "zoo", "audit", "zen", "zen7",
                "--artifact", "ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF",
                "--sha256", "deadbeef1234567890",
                "--gate-program", "hanzo-gate-dual-12",
                "--gates-passed", "12", "--gates-total", "12",
                "--decode-tok-s", "148.5", "--peak-vram-gib", "11.4",
                "--hf-match", "true",
                "--checks", r#"{"identity":"PASS","propaganda":"PASS"}"#,
                "--track", "ptq1_0",
            ],
            "148.5t/s 11.4G",
        ),
        (
            &[
                "hanzo", "zoo", "confirm", "zen", "zen7",
                "--artifact", "ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF",
                "--sha256", "deadbeef1234567890",
                "--note", "Sign-off complete",
            ],
            "Audit CONFIRMED",
        ),
        (&["hanzo", "zoo", "stream", "--org", "hanzo", "--include-private", "--cursor", "105", "--replay-once"], "[audit_confirmed #107]"),
    ];

    for (argv, expect_substr) in invocations {
        let args = parse_zoo(argv);
        let mut buf = Vec::new();
        execute(&client, args, &mut buf)
            .await
            .unwrap_or_else(|e| panic!("failed running {argv:?}: {e:#}"));
        let output = String::from_utf8(buf).unwrap();
        assert!(
            output.contains(expect_substr),
            "expected {expect_substr:?} in output for {argv:?}, got:\n{output}"
        );
    }

    // Dashboard prints canonical URL without touching the network.
    let mut dash_buf = Vec::new();
    execute(&client, parse_zoo(&["hanzo", "zoo", "dashboard"]), &mut dash_buf)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8(dash_buf).unwrap().trim(),
        format!("{base}/v1/zoo/dashboard")
    );

    // Inspect captured requests for exact HTTP methods, query params, auth headers, and write bodies.
    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 25);
    for r in reqs.iter() {
        assert_eq!(
            r.headers.get("authorization").map(String::as_str),
            Some("Bearer bearer-xyz"),
            "missing Bearer auth on {} {}",
            r.method,
            r.target
        );
    }
    assert_eq!(reqs[1].target, "/v1/zoo/families?species=zen&q=moe&org=hanzo&include_private=true");
    assert_eq!(reqs[4].target, "/v1/zoo/updates?species=zen&generation=zen7&kind=milestone&limit=5&org=hanzo");
    assert_eq!(reqs[5].target, "/v1/zoo/models?family=Zen%207&status=public&q=35b&org=hanzo");
    assert_eq!(reqs[7].target, "/v1/zoo/runs?system=zen7-35b-a3b&study=s-zen7&benchmark=humaneval&limit=10&cursor=c0&org=hanzo");

    // Verify PUT update-gen JSON body including fencing_token + holder.
    assert_eq!(reqs[16].method, "PUT");
    assert_eq!(reqs[16].target, "/v1/zoo/families/zen/generations/zen7");
    let put_body: Value = serde_json::from_str(&reqs[16].body).unwrap();
    assert_eq!(put_body["stage"], json!("gating"));
    assert_eq!(put_body["bf16_gates_passed"], json!(12));
    assert_eq!(put_body["quant_gates_passed"], json!(12));
    assert_eq!(put_body["gate_total"], json!(12));
    assert_eq!(put_body["sha256_verified"], json!(true));
    assert_eq!(put_body["blockers"], json!(["Pending HF upload"]));
    assert_eq!(put_body["fencing_token"], json!(7));
    assert_eq!(put_body["holder"], json!("worker-dgx-1"));

    // Verify POST post-update JSON body.
    assert_eq!(reqs[17].method, "POST");
    assert_eq!(reqs[17].target, "/v1/zoo/families/zen/generations/zen7/updates");
    let post_body: Value = serde_json::from_str(&reqs[17].body).unwrap();
    assert_eq!(post_body["kind"], json!("gate"));
    assert_eq!(post_body["title"], json!("BF16 12/12 PASS"));
    assert_eq!(post_body["commit_sha"], json!("deadbeef"));
    assert_eq!(post_body["metrics"]["bf16"], json!(12));

    // Verify claim / renew / release lease payloads (including --track).
    assert_eq!(reqs[18].method, "POST");
    assert_eq!(reqs[18].target, "/v1/zoo/families/zen/generations/zen7/claim");
    let claim_body: Value = serde_json::from_str(&reqs[18].body).unwrap();
    assert_eq!(claim_body["holder"], json!("worker-dgx-1"));
    assert_eq!(claim_body["ttl_seconds"], json!(900));
    assert_eq!(claim_body["track"], json!("ptq1_0"));
    assert_eq!(claim_body["force"], json!(true));

    assert_eq!(reqs[19].method, "POST");
    assert_eq!(reqs[19].target, "/v1/zoo/families/zen/generations/zen7/renew");
    let renew_body: Value = serde_json::from_str(&reqs[19].body).unwrap();
    assert_eq!(renew_body["fencing_token"], json!(8));
    assert_eq!(renew_body["track"], json!("ptq1_0"));

    assert_eq!(reqs[20].method, "POST");
    assert_eq!(reqs[20].target, "/v1/zoo/families/zen/generations/zen7/release");
    let release_body: Value = serde_json::from_str(&reqs[20].body).unwrap();
    assert_eq!(release_body["fencing_token"], json!(8));
    assert_eq!(release_body["track"], json!("ptq1_0"));

    // Verify release-index, audit, and confirm.
    assert_eq!(reqs[21].method, "GET");
    assert_eq!(reqs[21].target, "/v1/zoo/release-index?species=zen&confirmed=true&org=hanzo&include_private=true");

    assert_eq!(reqs[22].method, "POST");
    assert_eq!(reqs[22].target, "/v1/zoo/families/zen/generations/zen7/audits");
    let audit_body: Value = serde_json::from_str(&reqs[22].body).unwrap();
    assert_eq!(audit_body["artifact"], json!("ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF"));
    assert_eq!(audit_body["gates_passed"], json!(12));
    assert_eq!(audit_body["hf_match"], json!(true));
    assert_eq!(audit_body["track"], json!("ptq1_0"));
    assert_eq!(audit_body["checks"]["identity"], json!("PASS"));

    assert_eq!(reqs[23].method, "POST");
    assert_eq!(reqs[23].target, "/v1/zoo/families/zen/generations/zen7/confirm");
    let confirm_body: Value = serde_json::from_str(&reqs[23].body).unwrap();
    assert_eq!(confirm_body["artifact"], json!("ptq1_0:zenlm/zen7-mini-35b-a3b-GGUF"));
    assert_eq!(confirm_body["note"], json!("Sign-off complete"));

    // Verify binary POST /v1/zap replay request headers & Subscribe payload.
    assert_eq!(reqs[24].method, "POST");
    assert_eq!(reqs[24].target, "/v1/zap");
    assert_eq!(
        reqs[24].headers.get("content-type").map(String::as_str),
        Some(ZAP_CONTENT_TYPE)
    );
    let (m, _p, cap, pay) = router_request_parts(&reqs[24].raw_body).unwrap();
    assert_eq!(m, METHOD_SUBSCRIBE);
    assert_eq!(cap, b"bearer-xyz");
    assert_eq!(u64::from_le_bytes(pay[5..13].try_into().unwrap()), 105);
}
