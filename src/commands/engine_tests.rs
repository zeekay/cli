//! Unit tests for `commands::engine` and `commands::engine_hanzod`.

use super::*;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

#[test]
fn a_swap_names_what_it_moves_to_and_only_that() {
    let swap = |version: Option<&str>, checkpoint: Option<&str>| Swap {
        version: version.map(Into::into),
        checkpoint: checkpoint.map(Into::into),
        sha256: None,
        drain: None,
        wait_memory: None,
    };
    assert!(swap(None, None).body().is_err());
    assert_eq!(
        swap(Some("1.7.121-2b03ce694-cuda"), None).body().unwrap(),
        json!({ "version": "1.7.121-2b03ce694-cuda" })
    );
    let body = Swap {
        sha256: Some("ab".repeat(32)),
        drain: Some(60),
        wait_memory: Some(3600),
        ..swap(Some("1.7.121"), Some("/data/models/zen7"))
    }
    .body()
    .unwrap();
    assert_eq!(body["checkpoint"], "/data/models/zen7");
    assert_eq!(body["drain_secs"], 60);
    assert_eq!(body["admit_secs"], 3600);
    assert_eq!(body["sha256"], "ab".repeat(32));
    // The daemon never sees a path relative to this shell.
    let body = swap(None, Some("models/zen7")).body().unwrap();
    assert!(Path::new(body["checkpoint"].as_str().unwrap()).is_absolute());
}

#[test]
fn a_swap_may_take_as_long_as_two_engines_boot() {
    let swap = |drain, wait_memory| Swap {
        version: None,
        checkpoint: None,
        sha256: None,
        drain,
        wait_memory,
    };
    assert!(swap(Some(10), None).limit() >= Duration::from_secs(1800));
    assert!(swap(Some(10), Some(7200)).limit() > swap(Some(10), None).limit());
}

#[test]
fn status_says_who_holds_the_gpu_and_what_the_engine_loaded() {
    let status = json!({
        "engine_running": true, "active_model": "zen7", "generation": 3,
        "lease": {
            "bin": "/home/z/.local/bin/hanzo-engine-1.7.121-2b03ce694-cuda",
            "holder": { "what": "swap", "who": "admin/z", "phase": "draining" },
            "waiting": 1, "serving": 2, "closed": true,
        },
    });
    let identity = json!({ "base_model_sha256": "7a".repeat(32) });
    let out = render_status(&status, &identity);
    assert!(out.contains("running   zen7   generation 3"), "{out}");
    assert!(out.contains("hanzo-engine-1.7.121-2b03ce694-cuda"));
    assert!(out.contains(&"7a".repeat(32)));
    assert!(
        out.contains("lease    swap by admin/z (draining), 1 waiting"),
        "{out}"
    );
    assert!(out.contains("serving  2 request(s), admitting none"), "{out}");
    let idle = render_status(
        &json!({ "engine_running": false, "lease": { "holder": null } }),
        &Value::Null,
    );
    assert!(
        idle.contains("stopped") && idle.contains("lease    free"),
        "{idle}"
    );
}

#[test]
fn resolves_friendly_aliases_and_preserves_explicit_repos() {
    assert_eq!(resolve_model_id("zen-nano"), "zenlm/zen-nano-0.6b");
    assert_eq!(resolve_model_id("zen-nano-0.6b"), "zenlm/zen-nano-0.6b");
    assert_eq!(resolve_model_id("kai-1"), "hanzoai/kai-1");
    assert_eq!(resolve_model_id("zen5-coder"), "hanzoai/zen5-coder-32b");
    assert_eq!(resolve_model_id("Qwen/Qwen3-8B"), "Qwen/Qwen3-8B");
}

#[test]
fn finds_cached_snapshot_from_refs_main() {
    let dir = tempfile::tempdir().expect("tempdir");
    let model_dir = dir.path().join("models--zenlm--zen-nano-0.6b");
    let snap_dir = model_dir.join("snapshots").join("abc12345def");
    std::fs::create_dir_all(&snap_dir).unwrap();
    std::fs::create_dir_all(model_dir.join("refs")).unwrap();
    std::fs::write(model_dir.join("refs").join("main"), "abc12345def\n").unwrap();
    std::fs::write(snap_dir.join("config.json"), b"{}").unwrap();

    let found = cached_snapshot(dir.path(), "zenlm/zen-nano-0.6b").expect("snapshot exists");
    assert_eq!(found, snap_dir);
}

#[test]
fn canonical_registry_orders_families_alphabetically_and_prevents_silent_substitution() {
    assert_eq!(CANONICAL_FAMILIES, &["Enso", "Kai", "Zen"]);
    let picker = picker_models();
    let mut seen_families = Vec::new();
    for m in &picker {
        if seen_families.last() != Some(&m.family) {
            seen_families.push(m.family);
        }
        assert!(!m.architecture.is_empty());
        assert!(!m.revision.is_empty());
        assert!(!m.license.is_empty());
        assert!(!m.capabilities.is_empty());
        assert!(m.context_length > 0);
        assert!(!m.backend_compatibility.is_empty());
        assert!(matches!(
            m.availability,
            "downloadable" | "local" | "remote"
        ));
    }
    assert_eq!(seen_families, vec!["Enso", "Kai", "Zen"]);

    assert_eq!(resolve_model_id("zen7"), "zenlm/zen7-35b-a3b");
    assert_eq!(
        resolve_model_id("zen7-coder"),
        "zenlm/zen7-coder-35b-a3b-nvfp4"
    );
    assert_eq!(
        resolve_model_id("zen-coder"),
        "zenlm/zen7-coder-35b-a3b-nvfp4"
    );
    assert_eq!(
        resolve_model_id("zen7-cyber"),
        "zenlm/zen7-cyber-35b-a3b-nvfp4"
    );
    assert_eq!(resolve_model_id("zen7-mini"), "zenlm/zen7-mini-35b-a3b-GGUF");
    assert_eq!(resolve_model_id("zen6-nano-2b"), "zenlm/zen6-nano-2b");
    assert_eq!(resolve_model_id("zen6-nano-4b"), "zenlm/zen6-nano-4b");
    assert_eq!(resolve_model_id("zen6-nano-9b"), "zenlm/zen6-nano-9b");

    let picker_ids: std::collections::HashSet<&str> = picker.iter().map(|m| m.id).collect();
    for id in ["zen6", "zen6-max", "zen6-coder", "zen6-flash"] {
        assert!(
            !picker_ids.contains(id),
            "{id} must be hidden from default picker"
        );
        let spec = resolve_canonical_model(id).expect("pinned historical id must resolve");
        assert_eq!(spec.id, id);
        assert!(spec.deprecated && spec.hidden_in_picker);
        let repo = resolve_model_id(id);
        assert!(
            repo.starts_with("zenlm/zen6"),
            "{id} must keep zen6 weights, got {repo}"
        );
        assert!(
            !repo.contains("zen7"),
            "{id} must never substitute zen7 weights"
        );
    }
}

#[test]
fn zen7_plans_pick_the_right_weights_per_platform() {
    let mac = local_plan("zen7", true).unwrap();
    assert_eq!(mac.fetches.len(), 1);
    assert_eq!(mac.fetches[0].repo, "zenlm/zen7-35b-a3b-mlx-4bit");
    assert!(mac.gguf.is_none());

    let other = local_plan("zen7", false).unwrap();
    assert_eq!(other.fetches[0].repo, "zenlm/zen7-35b-a3b-GGUF");
    assert_eq!(
        other.fetches[0].include,
        vec!["Zen7-35B-A3B-Q4_K_M.gguf", "Zen7-35B-A3B-PLE-Q8_0.gguf"]
    );
    assert_eq!(other.fetches[1].repo, "zenlm/zen7-35b-a3b");

    let q8 = local_plan("zen7:gguf-q8_0", true).unwrap();
    assert_eq!(q8.gguf.unwrap().files[0], "Zen7-35B-A3B-Q8_0.gguf");
    assert_eq!(
        local_plan("ZEN7:mlx-8bit", false).unwrap().fetches[0].repo,
        "zenlm/zen7-35b-a3b-mlx-8bit"
    );
    // Retired mlx-2bit ternary pretender must NOT resolve.
    assert!(local_plan("zen7:mlx-2bit", true).is_none());
    assert!(local_plan("zen7:gguf-q9", true).is_none());
    assert_eq!(
        local_plan("zen7-coder", true).unwrap().fetches[0].repo,
        "zenlm/zen7-coder-35b-a3b-mlx-4bit"
    );
    assert_eq!(
        local_plan("zen7-coder", false).unwrap().fetches[0].repo,
        "zenlm/zen7-coder-35b-a3b-nvfp4"
    );
    assert_eq!(
        local_plan("zen7-cyber", true).unwrap().fetches[0].repo,
        "zenlm/zen7-cyber-35b-a3b-mlx-4bit"
    );
    assert_eq!(
        local_plan("zen7:nvfp4", false).unwrap().fetches[0].repo,
        "zenlm/zen7-35b-a3b-nvfp4"
    );
    assert!(local_plan("zen6", true).is_none());
}

#[test]
fn include_filter_never_pulls_the_whole_repo_by_accident() {
    assert!(included(&[], "anything"));
    assert!(included(&["a.gguf"], "a.gguf"));
    assert!(!included(&["a.gguf"], "b.gguf"));
    assert!(included(
        &["tokenizer-compat/*"],
        "tokenizer-compat/tokenizer.json"
    ));
    assert!(!included(
        &["tokenizer-compat/*"],
        "model-00001.safetensors"
    ));
}

#[test]
fn gguf_argv_matches_the_production_launch() {
    let argv = gguf_argv(
        Path::new("/w"),
        Path::new("/t"),
        &["Q4.gguf", "PLE.gguf"],
        &["--port".to_string(), "36900".to_string()],
    );
    assert_eq!(
        argv.join(" "),
        "serve --port 36900 -c /t/tokenizer-compat/chat_template.jinja text --format gguf -m /w -f Q4.gguf;PLE.gguf -t /t/tokenizer-compat/tokenizer.json"
    );
}

#[test]
fn hanzod_socket_resolves_across_node_dir_root_dot_hanzo_and_legacy() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("dot_hanzo");
    let node = home.join("node");
    let legacy = tmp.path().join("legacy");
    std::fs::create_dir_all(&node).unwrap();
    std::fs::create_dir_all(&legacy).unwrap();

    // Absent everywhere -> None (triggers `:3690` HTTP fallback).
    assert_eq!(
        resolve_hanzod_socket_in(&node, &home, std::slice::from_ref(&legacy)),
        None
    );

    // Only legacy exists -> resolves legacy.
    let leg_sock = legacy.join("hanzod.zap.sock");
    std::fs::write(&leg_sock, b"").unwrap();
    assert_eq!(
        resolve_hanzod_socket_in(&node, &home, std::slice::from_ref(&legacy)),
        Some(leg_sock)
    );

    // `~/.hanzo/hanzod.zap.sock` (e.g. `ra`) takes precedence over legacy.
    let root_sock = home.join("hanzod.zap.sock");
    std::fs::write(&root_sock, b"").unwrap();
    assert_eq!(
        resolve_hanzod_socket_in(&node, &home, std::slice::from_ref(&legacy)),
        Some(root_sock.clone())
    );

    // `~/.hanzo/node/hanzod.zap.sock` takes precedence when both are static files.
    let node_sock = node.join("hanzod.zap.sock");
    std::fs::write(&node_sock, b"").unwrap();
    assert_eq!(
        resolve_hanzod_socket_in(&node, &home, std::slice::from_ref(&legacy)),
        Some(node_sock)
    );

    // Live listener in `~/.hanzo/hanzod.zap.sock` beats a stale file in `~/.hanzo/node/`.
    #[cfg(unix)]
    {
        let sock_dir = tempfile::Builder::new()
            .prefix("hzs-")
            .tempdir_in("/tmp")
            .unwrap();
        let h2 = sock_dir.path().to_path_buf();
        let n2 = h2.join("node");
        std::fs::create_dir_all(&n2).unwrap();
        std::fs::write(n2.join("hanzod.zap.sock"), b"stale").unwrap();
        let live_root = h2.join("hanzod.zap.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&live_root).unwrap();
        assert_eq!(resolve_hanzod_socket_in(&n2, &h2, &[]), Some(live_root));
    }
}

#[tokio::test]
async fn hanzod_http_fallback_talks_to_loopback_3690_endpoint() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = stream.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let body = r#"{"engine_running":true,"active_model":"zen7","generation":1,"lease":{"bin":"/usr/local/bin/hanzo-engine","holder":null,"serving":0,"closed":false}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        req
    });

    let base = format!("http://{addr}");
    let (status, val) = hanzod_http_call(
        &base,
        &hanzo_client::Method::GET,
        "/v1/ai/status",
        "test-token",
        None,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let req_text = server.await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(val["active_model"], "zen7");
    assert!(req_text.contains("GET /v1/ai/status"));
    assert!(req_text.contains("authorization: Bearer test-token") || req_text.contains("Authorization: Bearer test-token"));
}
