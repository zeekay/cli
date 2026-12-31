use super::*;
use crate::commands::release::{
    self, ChecksumsArgs, DryRunSignArgs, ExtractPubkeyArgs, PinCheckArgs, SignUpdaterArgs,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

static ENV_MUTEX: Mutex<()> = Mutex::const_new(());

struct EnvGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn set(vars: &[(&str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            saved.push(((*k).to_string(), std::env::var(k).ok()));
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in &self.saved {
            match prev {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

struct RawHttpReq {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawHttpReq {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RawHttpReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();
    Some(RawHttpReq {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http_json(stream: &mut tokio::net::TcpStream, status: u16, json_body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn spawn_mock_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(RawHttpReq) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                if let Some(req) = read_http_request(&mut stream).await {
                    let (status, body) = h(req);
                    write_http_json(&mut stream, status, &body).await;
                }
            });
        }
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn oidc_exchange_kms_sign_offline_and_online_verify_and_pubkey_mismatch() {
    let _lock = ENV_MUTEX.lock().await;
    let tmp = TempDir::new().unwrap();
    let artifact = tmp.path().join("Hanzo_Desktop_1.2.10_amd64.AppImage");
    std::fs::write(&artifact, b"immutable-hanzo-desktop-binary-payload-v1.2.10").unwrap();

    let server_key = Arc::new(minisign::EphemeralMinisignKey::generate().unwrap());
    let wrong_key = minisign::EphemeralMinisignKey::generate().unwrap();
    let sign_calls = Arc::new(AtomicUsize::new(0));

    let sk = Arc::clone(&server_key);
    let sc = Arc::clone(&sign_calls);
    let (base_url, server_handle) =
        spawn_mock_server(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.starts_with("/gh-oidc") => {
                assert_eq!(req.header("authorization"), Some("Bearer gh-req-token-123"));
                assert!(
                    p.contains("audience="),
                    "expected audience query param: {p}"
                );
                (200, r#"{"value":"gh-oidc-assertion-jwt"}"#.to_string())
            }
            ("POST", "/v1/iam/oauth/token") => {
                assert!(
                    req.body.contains(
                        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
                    ),
                    "unexpected grant body: {}",
                    req.body
                );
                assert!(req.body.contains("assertion=gh-oidc-assertion-jwt"));
                (
                200,
                r#"{"access_token":"iam-short-lived-jwt","token_type":"Bearer","expires_in":300}"#
                    .to_string(),
            )
            }
            ("GET", "/v1/kms/keys/desktop-updater/public") => {
                assert_eq!(
                    req.header("authorization"),
                    Some("Bearer iam-short-lived-jwt")
                );
                let body = serde_json::json!({
                    "key_id": "desktop-updater",
                    "key_version": 1,
                    "algorithm": "ed25519-minisign",
                    "public_key": sk.tauri_public_key(),
                    "minisign_key_id": sk.key_id_hex(),
                    "minisign_public_key": sk.raw_public_key(),
                    "non_exportable": true,
                    "disabled": false,
                    "created_at": "2026-12-18T00:00:00Z"
                });
                (200, body.to_string())
            }
            ("POST", "/v1/kms/sign") => {
                assert_eq!(
                    req.header("authorization"),
                    Some("Bearer iam-short-lived-jwt")
                );
                sc.fetch_add(1, Ordering::SeqCst);
                let input: KmsSignRequest = serde_json::from_str(&req.body).unwrap();
                assert_eq!(input.key_ref, "desktop-updater");
                assert_eq!(input.repo_id, "hanzoai/desktop");
                assert_eq!(input.commit_sha, "a".repeat(40));
                let b2_bytes =
                    minisign::hex_decode(input.artifact_blake2b512.as_deref().unwrap()).unwrap();
                let mut b2_arr = [0u8; 64];
                b2_arr.copy_from_slice(&b2_bytes);
                let tc = format!(
                    "timestamp:1700000000\trepo:{}\tcommit:{}\tsha256:{}",
                    input.repo_id, input.commit_sha, input.artifact_sha256
                );
                let (_raw, tauri_sig) = sk.sign_prehashed(&b2_arr, &tc).unwrap();
                let receipt = serde_json::json!({
                    "signature": tauri_sig,
                    "public_key": sk.tauri_public_key(),
                    "minisign_public_key": sk.raw_public_key(),
                    "key_id": "desktop-updater",
                    "key_version": 1,
                    "algorithm": "ed25519-minisign",
                    "mode": "digest",
                    "artifact_sha256": input.artifact_sha256,
                    "commit_sha": input.commit_sha,
                    "provenance_digest": input.provenance_digest,
                    "repo_id": input.repo_id,
                    "release_version": input.release_version,
                    "caller_sub": "repo:hanzoai/desktop:ref:refs/heads/main",
                    "trusted_comment": tc,
                    "signed_at": "2026-12-18T00:00:00Z",
                    "audit_id": "aud_test_001"
                });
                (200, receipt.to_string())
            }
            ("POST", "/v1/kms/verify") => {
                assert_eq!(
                    req.header("authorization"),
                    Some("Bearer iam-short-lived-jwt")
                );
                let vreq: KmsVerifyRequest = serde_json::from_str(&req.body).unwrap();
                assert_eq!(vreq.key_ref, "desktop-updater");
                let body = serde_json::json!({
                    "valid": true,
                    "key_id": "desktop-updater",
                    "key_version": 1,
                    "algorithm": "ed25519-minisign",
                    "trusted_comment": "verified-online"
                });
                (200, body.to_string())
            }
            _ => (
                404,
                format!(r#"{{"error":"unhandled {} {}"}}"#, req.method, req.path),
            ),
        })
        .await;

    let oidc_url = format!("{base_url}/gh-oidc?version=2");
    let _env = EnvGuard::set(&[
        ("ACTIONS_ID_TOKEN_REQUEST_URL", Some(&oidc_url)),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", Some("gh-req-token-123")),
        ("HANZO_TOKEN", None),
    ]);

    let cfg = Config::default();
    let commit = "a".repeat(40);

    // 1. Mismatched --expected-pubkey MUST fail closed BEFORE POST /v1/kms/sign and leave no .sig.
    let bad_args = KmsSignArgs {
        artifact: artifact.clone(),
        key: Some("desktop-updater".to_string()),
        algorithm: "ed25519-minisign".to_string(),
        mode: Some("digest".to_string()),
        out: None,
        repo_id: Some("hanzoai/desktop".to_string()),
        commit_sha: Some(commit.clone()),
        provenance_digest: None,
        release_version: Some("1.2.10".to_string()),
        workflow_ref: None,
        workflow_sha: None,
        approval_id: None,
        expected_pubkey: Some(wrong_key.tauri_public_key().to_string()),
        ephemeral_dry_run: false,
        account: None,
        oidc_audience: Some(base_url.clone()),
        kms_url: Some(base_url.clone()),
        iam_url: Some(base_url.clone()),
        json: true,
    };
    let err = sign_artifact(&cfg, &bad_args)
        .await
        .expect_err("expected-pubkey mismatch must fail closed");
    assert!(
        err.to_string().contains("public key mismatch"),
        "unexpected error: {err:#}"
    );
    assert_eq!(sign_calls.load(Ordering::SeqCst), 0);
    assert!(!default_sig_path(&artifact).exists());

    // 2. Valid --expected-pubkey signs via OIDC -> IAM -> KMS, writes .sig, verifies offline.
    let mut ok_args = bad_args.clone();
    ok_args.expected_pubkey = Some(server_key.tauri_public_key().to_string());
    let out = sign_artifact(&cfg, &ok_args).await.unwrap();
    assert_eq!(sign_calls.load(Ordering::SeqCst), 1);
    assert!(out.verified_offline);
    assert!(!out.ephemeral_dry_run);
    assert_eq!(out.audit_id.as_deref(), Some("aud_test_001"));
    assert!(default_sig_path(&artifact).is_file());

    // 3. Offline + Online verify pass.
    let verify_args = KmsVerifyArgs {
        artifact: artifact.clone(),
        sig: None,
        key: Some("desktop-updater".to_string()),
        pubkey: Some(server_key.tauri_public_key().to_string()),
        online: true,
        algorithm: Some("ed25519-minisign".to_string()),
        mode: Some("digest".to_string()),
        repo_id: Some("hanzoai/desktop".to_string()),
        commit_sha: Some(commit.clone()),
        provenance_digest: None,
        release_version: Some("1.2.10".to_string()),
        account: None,
        oidc_audience: Some(base_url.clone()),
        kms_url: Some(base_url.clone()),
        iam_url: Some(base_url.clone()),
        json: true,
    };
    let vout = verify_artifact(&cfg, &verify_args).await.unwrap();
    assert!(vout.valid);
    assert!(vout.verified_offline);
    assert!(vout.verified_online);

    // 4. `hanzo release sign-updater` updates latest.json manifest cleanly.
    let manifest = tmp.path().join("latest.json");
    let upd = release::sign_updater(
        &cfg,
        &SignUpdaterArgs {
            artifacts: vec![artifact.clone()],
            key: Some("desktop-updater".to_string()),
            expected_pubkey: Some(server_key.tauri_public_key().to_string()),
            manifest: Some(manifest.clone()),
            version: Some("1.2.10".to_string()),
            base_url: Some(
                "https://hanzo.sh/releases/hanzoai/desktop/v1.2.10".to_string(),
            ),
            repo_id: Some("hanzoai/desktop".to_string()),
            commit_sha: Some(commit),
            provenance_digest: None,
            workflow_ref: None,
            workflow_sha: None,
            account: None,
            oidc_audience: Some(base_url.clone()),
            kms_url: Some(base_url.clone()),
            iam_url: Some(base_url.clone()),
            ephemeral_dry_run: false,
            json: true,
        },
    )
    .await
    .unwrap();
    assert!(upd.platforms.contains(&"linux-x86_64".to_string()));
    let manifest_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest).unwrap()).unwrap();
    assert_eq!(manifest_json["version"], "1.2.10");
    assert!(manifest_json["platforms"]["linux-x86_64"]["signature"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    server_handle.abort();
}

#[tokio::test]
async fn oidc_exchange_rejects_ttl_above_300s() {
    let (base_url, handle) = spawn_mock_server(|req| match req.path.as_str() {
        p if p.starts_with("/gh-oidc") => (200, r#"{"value":"gh-jwt"}"#.to_string()),
        "/v1/iam/oauth/token" => (
            200,
            r#"{"access_token":"too-long-lived","token_type":"Bearer","expires_in":3600}"#
                .to_string(),
        ),
        _ => (404, "{}".to_string()),
    })
    .await;

    let http = reqwest::Client::new();
    let req_tok = Zeroizing::new("req-tok".to_string());
    let err = oidc::exchange_github_oidc(
        &http,
        &format!("{base_url}/gh-oidc"),
        &req_tok,
        &base_url,
        &base_url,
    )
    .await
    .err()
    .expect("TTL > 300s must be rejected");
    assert!(
        err.to_string().contains("300s"),
        "unexpected error: {err:#}"
    );
    handle.abort();
}

#[tokio::test]
async fn ephemeral_dry_run_makes_zero_network_calls() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let (canary_url, canary_handle) = spawn_mock_server(move |_req| {
        hits_clone.fetch_add(1, Ordering::SeqCst);
        (500, r#"{"error":"should never be called"}"#.to_string())
    })
    .await;

    let tmp = TempDir::new().unwrap();
    let art1 = tmp.path().join("Hanzo_Desktop_1.2.10_universal.app.tar.gz");
    let art2 = tmp.path().join("Hanzo_Desktop_1.2.10_x64-setup.exe");
    std::fs::write(&art1, b"macos-universal-bundle").unwrap();
    std::fs::write(&art2, b"windows-nsis-installer").unwrap();

    // Test `hanzo kms sign --ephemeral-dry-run`
    let cfg = Config::default();
    let sign_out = sign_artifact(
        &cfg,
        &KmsSignArgs {
            artifact: art1.clone(),
            key: None,
            algorithm: "ed25519-minisign".to_string(),
            mode: None,
            out: None,
            repo_id: None,
            commit_sha: None,
            provenance_digest: None,
            release_version: None,
            workflow_ref: None,
            workflow_sha: None,
            approval_id: None,
            expected_pubkey: None,
            ephemeral_dry_run: true,
            account: None,
            oidc_audience: None,
            kms_url: Some(canary_url.clone()),
            iam_url: Some(canary_url.clone()),
            json: true,
        },
    )
    .await
    .unwrap();
    assert!(sign_out.ephemeral_dry_run);
    assert!(sign_out.verified_offline);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Offline verify passes, and fails if artifact is tampered.
    minisign::verify_minisign_file(&sign_out.public_key, &sign_out.signature, &art1).unwrap();

    // Test `hanzo release dry-run-sign` across multiple artifacts + pubkey/updater_conf output.
    let pub_out = tmp.path().join("dry-run.pubkey");
    let conf_out = tmp.path().join("dry-run.updater.conf.json");
    let dry = release::dry_run_sign(&DryRunSignArgs {
        artifacts: vec![art1.clone(), art2.clone()],
        out_pubkey: Some(pub_out.clone()),
        updater_conf: Some(conf_out.clone()),
        json: true,
    })
    .unwrap();
    assert!(dry.ephemeral_dry_run);
    assert_eq!(dry.signed.len(), 2);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(pub_out.is_file());
    assert!(conf_out.is_file());

    // Verify both artifacts against written updater_conf.json.
    let resolved_pk = minisign::resolve_pubkey_input(&conf_out.display().to_string()).unwrap();
    for item in &dry.signed {
        minisign::verify_minisign_file(&resolved_pk, &item.signature, Path::new(&item.artifact))
            .unwrap();
    }

    // Tamper with art2 and confirm verification fails closed.
    std::fs::write(&art2, b"windows-nsis-installer-TAMPERED").unwrap();
    assert!(minisign::verify_minisign_file(&resolved_pk, &dry.signed[1].signature, &art2).is_err());

    canary_handle.abort();
}

#[test]
fn release_checksums_generate_verify_tamper_and_smuggle_detection() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("dist");
    std::fs::create_dir_all(&dir).unwrap();
    let f1 = dir.join("a.bin");
    let f2 = dir.join("b.bin");
    std::fs::write(&f1, b"alpha-payload").unwrap();
    std::fs::write(&f2, b"beta-payload").unwrap();

    let sums = dir.join("SHA256SUMS");
    let gen = release::run_checksums(&ChecksumsArgs {
        files: vec![dir.clone()],
        out: Some(sums.clone()),
        verify: None,
        strict_dir: None,
        json: false,
    })
    .unwrap();
    assert_eq!(gen.count, 2);
    assert!(sums.is_file());

    // Verify clean directory succeeds.
    let ver = release::run_checksums(&ChecksumsArgs {
        files: vec![dir.clone()],
        out: None,
        verify: Some(sums.clone()),
        strict_dir: None,
        json: false,
    })
    .unwrap();
    assert_eq!(ver.count, 2);

    // Smuggled unhashed file fails strict directory verification.
    let smuggled = dir.join("evil.exe");
    std::fs::write(&smuggled, b"smuggled").unwrap();
    let err = release::run_checksums(&ChecksumsArgs {
        files: vec![dir.clone()],
        out: None,
        verify: Some(sums.clone()),
        strict_dir: None,
        json: false,
    })
    .expect_err("smuggled file must fail verification");
    assert!(err.to_string().contains("unhashed file"));
    std::fs::remove_file(&smuggled).unwrap();

    // Tampered file fails SHA-256 verification.
    std::fs::write(&f2, b"beta-payload-tampered").unwrap();
    let err = release::run_checksums(&ChecksumsArgs {
        files: vec![dir.clone()],
        out: None,
        verify: Some(sums.clone()),
        strict_dir: None,
        json: false,
    })
    .expect_err("tampered file must fail verification");
    assert!(err.to_string().contains("SHA-256 mismatch"));
}

#[test]
fn release_pin_check_rejects_mutable_refs_and_verifies_git_repo() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("app");
    std::fs::create_dir_all(repo.join("desktop")).unwrap();
    std::fs::write(
        repo.join("desktop/package.json"),
        r#"{"name":"hanzo-desktop","version":"1.2.10"}"#,
    )
    .unwrap();

    let run_git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@hanzo.ai")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@hanzo.ai")
            .output()
            .unwrap();
        assert!(st.status.success(), "git {:?} failed", args);
        String::from_utf8_lossy(&st.stdout).trim().to_string()
    };

    run_git(&["init", "-q"]);
    run_git(&["add", "desktop/package.json"]);
    run_git(&["commit", "-q", "-m", "release 1.2.10"]);
    run_git(&["tag", "v1.2.10"]);
    let sha = run_git(&["rev-parse", "HEAD"]);
    let short_sha = &sha[..12];
    let upper_sha = sha.to_ascii_uppercase();

    // Reject mutable refs, tags, short SHAs, uppercase SHAs, empty.
    for bad in [
        "main",
        "HEAD",
        "v1.2.10",
        "refs/heads/main",
        short_sha,
        upper_sha.as_str(),
        "",
    ] {
        let err = release::pin_check(&PinCheckArgs {
            sha: bad.to_string(),
            repo_dir: Some(repo.clone()),
            version: Some("1.2.10".to_string()),
            version_file: None,
            tag: Some("v1.2.10".to_string()),
            json: false,
        })
        .expect_err(&format!("must reject mutable/invalid ref `{bad}`"));
        assert!(err.to_string().contains("40-char lowercase hexadecimal"));
    }

    // Valid immutable 40-char SHA + version + tag passes.
    let ok = release::pin_check(&PinCheckArgs {
        sha: sha.clone(),
        repo_dir: Some(repo.clone()),
        version: Some("1.2.10".to_string()),
        version_file: None,
        tag: Some("v1.2.10".to_string()),
        json: false,
    })
    .unwrap();
    assert!(ok.valid);
    assert_eq!(ok.repo_head.as_deref(), Some(sha.as_str()));

    // Version mismatch fails closed.
    assert!(release::pin_check(&PinCheckArgs {
        sha,
        repo_dir: Some(repo),
        version: Some("9.9.9".to_string()),
        version_file: None,
        tag: Some("v9.9.9".to_string()),
        json: false,
    })
    .is_err());
}

#[tokio::test]
async fn kms_keys_import_write_only_never_echoes_private_key() {
    let _lock = ENV_MUTEX.lock().await;
    let secret_priv = "SUPER_SECRET_MINISIGN_PRIVATE_KEY_DO_NOT_ECHO_987654321";
    let secret_pass = "SUPER_SECRET_PASSPHRASE_DO_NOT_ECHO_123456";
    let pub_key_obj = minisign::EphemeralMinisignKey::generate().unwrap();
    let expected_pub = pub_key_obj.tauri_public_key().to_string();
    let expected_pub_clone = expected_pub.clone();

    let (base_url, handle) = spawn_mock_server(move |req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/kms/keys/import");
        assert_eq!(req.header("authorization"), Some("Bearer superadmin-jwt"));
        let v: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(v["key_id"], "desktop-updater");
        assert_eq!(v["algorithm"], "ed25519-minisign");
        assert_eq!(v["private_key"], secret_priv);
        assert_eq!(v["passphrase"], secret_pass);
        assert_eq!(
            v["allowed_callers"][0],
            "repo:hanzoai/desktop:ref:refs/heads/main"
        );
        let resp = serde_json::json!({
            "key_id": "desktop-updater",
            "key_version": 1,
            "algorithm": "ed25519-minisign",
            "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "public_key": expected_pub_clone,
            "non_exportable": true,
            "disabled": false,
            "allowed_callers": ["repo:hanzoai/desktop:ref:refs/heads/main"],
            "allowed_repos": ["hanzoai/desktop"],
            "created_at": "2026-12-18T00:00:00Z"
        });
        (200, resp.to_string())
    })
    .await;

    let _env = EnvGuard::set(&[
        ("ACTIONS_ID_TOKEN_REQUEST_URL", None),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None),
        ("HANZO_TOKEN", Some("superadmin-jwt")),
    ]);

    let cfg = Config::default();
    let args = KmsKeysImportArgs {
        key: "desktop-updater".to_string(),
        algorithm: "ed25519-minisign".to_string(),
        from_stdin: true,
        from_file: None,
        passphrase_env: None,
        allowed_callers: vec!["repo:hanzoai/desktop:ref:refs/heads/main".to_string()],
        allowed_repos: vec!["hanzoai/desktop".to_string()],
        allowed_workflows: vec![],
        allowed_modes: vec![],
        require_approval: false,
        rotate: false,
        minisign_key_id: None,
        account: None,
        oidc_audience: None,
        kms_url: Some(base_url),
        iam_url: None,
        json: true,
    };
    let info = import_key_with_material(
        &cfg,
        &args,
        Zeroizing::new(secret_priv.to_string()),
        Some(Zeroizing::new(secret_pass.to_string())),
    )
    .await
    .unwrap();
    assert!(info.non_exportable);
    assert_eq!(info.public_key, expected_pub);

    let serialized = serde_json::to_string(&info).unwrap();
    assert!(
        !serialized.contains(secret_priv),
        "response must never echo private key"
    );
    assert!(
        !serialized.contains(secret_pass),
        "response must never echo passphrase"
    );

    handle.abort();
}

#[test]
fn extract_pubkey_prefers_hanzo_json_first_with_tauri_conf_fallback() {
    let key_direct = minisign::EphemeralMinisignKey::generate().unwrap();
    let key_src_tauri = minisign::EphemeralMinisignKey::generate().unwrap();
    let key_desktop = minisign::EphemeralMinisignKey::generate().unwrap();
    let key_tauri_release = minisign::EphemeralMinisignKey::generate().unwrap();
    let key_tauri = minisign::EphemeralMinisignKey::generate().unwrap();

    let write_conf = |path: &Path, pubkey: &str| {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let body = serde_json::json!({
            "plugins": {
                "updater": {
                    "pubkey": pubkey
                }
            }
        });
        std::fs::write(path, serde_json::to_string_pretty(&body).unwrap()).unwrap();
    };

    // 1. Empty directory fails closed cleanly.
    let empty_dir = TempDir::new().unwrap();
    let err = release::extract_pubkey(&ExtractPubkeyArgs {
        source: empty_dir.path().to_path_buf(),
        out: None,
    })
    .expect_err("empty directory must fail closed");
    assert!(
        err.to_string().contains("hanzo.json"),
        "expected error mentioning hanzo.json, got: {err:#}"
    );

    // 2. Legacy fallback: directory containing only `tauri.conf.json` resolves cleanly
    //    (required while upstream tauri-utils 2.11 hardcodes `tauri.conf.json`).
    let tauri_only = TempDir::new().unwrap();
    write_conf(
        &tauri_only.path().join("desktop/src-tauri/tauri.conf.json"),
        key_tauri.tauri_public_key(),
    );
    let pk_tauri_dir = release::extract_pubkey(&ExtractPubkeyArgs {
        source: tauri_only.path().join("desktop/src-tauri"),
        out: None,
    })
    .unwrap();
    assert_eq!(pk_tauri_dir, key_tauri.tauri_public_key());
    let pk_tauri_root = release::extract_pubkey(&ExtractPubkeyArgs {
        source: tauri_only.path().to_path_buf(),
        out: None,
    })
    .unwrap();
    assert_eq!(pk_tauri_root, key_tauri.tauri_public_key());

    // 3. `tauri.release.conf.json` takes precedence over `tauri.conf.json` when no `hanzo.json` exists.
    write_conf(
        &tauri_only
            .path()
            .join("desktop/src-tauri/tauri.release.conf.json"),
        key_tauri_release.tauri_public_key(),
    );
    let pk_tauri_rel = release::extract_pubkey(&ExtractPubkeyArgs {
        source: tauri_only.path().join("desktop/src-tauri"),
        out: None,
    })
    .unwrap();
    assert_eq!(pk_tauri_rel, key_tauri_release.tauri_public_key());

    // 4. `desktop/src-tauri/hanzo.json` takes precedence over ALL `tauri*.conf.json` files
    //    (even when root `hanzo.json` has no updater pubkey).
    write_conf(
        &tauri_only.path().join("desktop/src-tauri/hanzo.json"),
        key_desktop.tauri_public_key(),
    );
    std::fs::write(
        tauri_only.path().join("hanzo.json"),
        r#"{"name":"hanzo-monorepo"}"#,
    )
    .unwrap();
    let out_file = tauri_only.path().join("extracted.pubkey");
    let pk_desktop = release::extract_pubkey(&ExtractPubkeyArgs {
        source: tauri_only.path().to_path_buf(),
        out: Some(out_file.clone()),
    })
    .unwrap();
    assert_eq!(pk_desktop, key_desktop.tauri_public_key());
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap().trim(),
        key_desktop.tauri_public_key()
    );

    // 5. `src-tauri/hanzo.json` takes precedence over `desktop/src-tauri/hanzo.json`.
    write_conf(
        &tauri_only.path().join("src-tauri/hanzo.json"),
        key_src_tauri.tauri_public_key(),
    );
    let pk_src_tauri = release::extract_pubkey(&ExtractPubkeyArgs {
        source: tauri_only.path().to_path_buf(),
        out: None,
    })
    .unwrap();
    assert_eq!(pk_src_tauri, key_src_tauri.tauri_public_key());

    // 6. Direct `hanzo.json` in passed directory (`src-tauri/`) wins over sibling `tauri*.conf.json`.
    let src_tauri_dir = TempDir::new().unwrap();
    write_conf(
        &src_tauri_dir.path().join("tauri.release.conf.json"),
        key_tauri_release.tauri_public_key(),
    );
    write_conf(
        &src_tauri_dir.path().join("tauri.conf.json"),
        key_tauri.tauri_public_key(),
    );
    write_conf(
        &src_tauri_dir.path().join("hanzo.json"),
        key_direct.tauri_public_key(),
    );
    let pk_direct = release::extract_pubkey(&ExtractPubkeyArgs {
        source: src_tauri_dir.path().to_path_buf(),
        out: None,
    })
    .unwrap();
    assert_eq!(pk_direct, key_direct.tauri_public_key());

    // 7. Explicit file path argument resolves that exact file directly.
    let pk_explicit = release::extract_pubkey(&ExtractPubkeyArgs {
        source: src_tauri_dir.path().join("tauri.conf.json"),
        out: None,
    })
    .unwrap();
    assert_eq!(pk_explicit, key_tauri.tauri_public_key());
}

fn make_test_jwt(owner: &str, name: &str, exp: i64) -> String {
    use base64::Engine;
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = format!(
        r#"{{"iss":"https://hanzo.ai","owner":"{owner}","name":"{name}","sub":"u-{owner}-{name}","exp":{exp}}}"#
    );
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims);
    format!("{header}.{payload}.sig")
}

#[test]
fn resolve_principal_and_target_org_decouple_superadmin_and_account_flag() {
    use crate::config::StoredIdentity;

    let mut cfg = Config::default();
    cfg.auth.identities = vec![
        StoredIdentity {
            brand: "hanzo".to_string(),
            owner: "admin".to_string(),
            name: "a".to_string(),
        },
        StoredIdentity {
            brand: "hanzo".to_string(),
            owner: "hanzo".to_string(),
            name: "a".to_string(),
        },
        StoredIdentity {
            brand: "hanzo".to_string(),
            owner: "lux".to_string(),
            name: "a".to_string(),
        },
    ];
    cfg.auth
        .active
        .insert("hanzo".to_string(), "admin/a".to_string());
    cfg.org = Some("hanzo".to_string());
    cfg.org_from = Some("--as");

    // 1. Active `* admin/a` + `--as hanzo` (no --account): keeps `admin/a` as bearer
    //    and sends `X-Org-Id: hanzo` (never silently downgrades to `hanzo/a`).
    assert_eq!(
        oidc::resolve_local_principal(&cfg, None)
            .unwrap()
            .map(|id| id.to_string()),
        Some("admin/a".to_string())
    );
    assert_eq!(oidc::resolve_target_org(&cfg).as_deref(), Some("hanzo"));

    // 2. Active `* admin/a` + explicit `--account hanzo/a` + `--as hanzo`: honors `--account`.
    assert_eq!(
        oidc::resolve_local_principal(&cfg, Some("hanzo/a"))
            .unwrap()
            .map(|id| id.to_string()),
        Some("hanzo/a".to_string())
    );

    // 3. Active `* hanzo/a` + explicit `--account admin/a` + `--as hanzo`: authenticates
    //    as `admin/a` while targeting org `hanzo`.
    cfg.auth
        .active
        .insert("hanzo".to_string(), "hanzo/a".to_string());
    assert_eq!(
        oidc::resolve_local_principal(&cfg, Some("admin/a"))
            .unwrap()
            .map(|id| id.to_string()),
        Some("admin/a".to_string())
    );
    assert_eq!(oidc::resolve_target_org(&cfg).as_deref(), Some("hanzo"));

    // 4. Active `* hanzo/a` (non-admin) + `--as lux` (no --account): selects held `lux/a`.
    cfg.org = Some("lux".to_string());
    assert_eq!(
        oidc::resolve_local_principal(&cfg, None)
            .unwrap()
            .map(|id| id.to_string()),
        Some("lux/a".to_string())
    );
    assert_eq!(oidc::resolve_target_org(&cfg).as_deref(), Some("lux"));

    // 5. Active `* hanzo/a` + `--as zoo` (no `zoo/*` held): keeps `hanzo/a` + `X-Org-Id: zoo`.
    cfg.org = Some("zoo".to_string());
    assert_eq!(
        oidc::resolve_local_principal(&cfg, None)
            .unwrap()
            .map(|id| id.to_string()),
        Some("hanzo/a".to_string())
    );
    assert_eq!(oidc::resolve_target_org(&cfg).as_deref(), Some("zoo"));

    // 6. `--as admin/a` pin extracts org `admin` for X-Org-Id and selects `admin/a`.
    cfg.org = Some("admin/a".to_string());
    assert_eq!(
        oidc::resolve_local_principal(&cfg, None)
            .unwrap()
            .map(|id| id.to_string()),
        Some("admin/a".to_string())
    );
    assert_eq!(oidc::resolve_target_org(&cfg).as_deref(), Some("admin"));

    // 7. Unknown or malformed `--account` fails closed.
    let err_missing = oidc::resolve_local_principal(&cfg, Some("ghost/user"))
        .expect_err("unknown --account must fail closed");
    assert!(
        err_missing.to_string().contains("ghost/user"),
        "unexpected error: {err_missing:#}"
    );
    let err_bare = oidc::resolve_local_principal(&cfg, Some("admin"))
        .expect_err("bare org without /name must fail closed");
    assert!(
        err_bare.to_string().contains("owner/name"),
        "unexpected error: {err_bare:#}"
    );
}

#[tokio::test]
async fn kms_and_release_sign_updater_decouple_account_bearer_from_x_org_id() {
    let _lock = ENV_MUTEX.lock().await;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let xdg_data = tmp.path().join("xdg-data");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&xdg_data).unwrap();

    let _env = EnvGuard::set(&[
        ("HOME", Some(home.to_str().unwrap())),
        ("XDG_DATA_HOME", Some(xdg_data.to_str().unwrap())),
        ("ACTIONS_ID_TOKEN_REQUEST_URL", None),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None),
        ("HANZO_TOKEN", Some("stale-env-token-must-not-shadow-account")),
    ]);

    let future_exp = chrono::Utc::now().timestamp() + 3600;
    let admin_jwt = make_test_jwt("admin", "a", future_exp);
    let hanzo_jwt = make_test_jwt("hanzo", "a", future_exp);

    let cfg_path = tmp.path().join("config.toml");
    let mut cfg = Config::load(Some(cfg_path)).unwrap();
    let vault = crate::iam::token::FileVault::resolve().unwrap();
    let admin_tok = crate::iam::token::TokenSet {
        access_token: admin_jwt.clone(),
        token_type: "Bearer".to_string(),
        refresh_token: None,
        id_token: None,
        expires_in: Some(3600),
        scope: None,
    };
    let hanzo_tok = crate::iam::token::TokenSet {
        access_token: hanzo_jwt.clone(),
        token_type: "Bearer".to_string(),
        refresh_token: None,
        id_token: None,
        expires_in: Some(3600),
        scope: None,
    };
    // File both `admin/a` and `hanzo/a`, leaving `hanzo/a` as active first.
    crate::iam::store::file_in(&vault, &mut cfg, "hanzo", &admin_tok, true).unwrap();
    crate::iam::store::file_in(&vault, &mut cfg, "hanzo", &hanzo_tok, true).unwrap();
    cfg.org = Some("hanzo".to_string());
    cfg.org_from = Some("--as");

    let server_key = Arc::new(minisign::EphemeralMinisignKey::generate().unwrap());
    let sk = Arc::clone(&server_key);
    let expected_auth = format!("Bearer {admin_jwt}");
    let forbidden_auth = format!("Bearer {hanzo_jwt}");
    let call_count = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&call_count);

    let (base_url, handle) = spawn_mock_server(move |req| {
        calls.fetch_add(1, Ordering::SeqCst);
        let auth = req.header("authorization").unwrap_or("");
        let org = req.header("x-org-id").unwrap_or("");
        if auth == forbidden_auth {
            return (
                403,
                r#"{"error":"hanzo/a is not authorized to sign with key desktop-updater in org hanzo"}"#
                    .to_string(),
            );
        }
        assert_eq!(auth, expected_auth, "expected admin/a bearer token");
        assert_eq!(org, "hanzo", "expected X-Org-Id: hanzo header on {}", req.path);

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/kms/keys/desktop-updater/public") => {
                let body = serde_json::json!({
                    "key_id": "desktop-updater",
                    "key_version": 1,
                    "algorithm": "ed25519-minisign",
                    "public_key": sk.tauri_public_key(),
                    "minisign_key_id": sk.key_id_hex(),
                    "minisign_public_key": sk.raw_public_key(),
                    "non_exportable": true,
                    "disabled": false,
                    "created_at": "2026-12-25T00:00:00Z"
                });
                (200, body.to_string())
            }
            ("POST", "/v1/kms/sign") => {
                let input: KmsSignRequest = serde_json::from_str(&req.body).unwrap();
                let b2_bytes =
                    minisign::hex_decode(input.artifact_blake2b512.as_deref().unwrap()).unwrap();
                let mut b2_arr = [0u8; 64];
                b2_arr.copy_from_slice(&b2_bytes);
                let tc = format!(
                    "timestamp:1700000000\trepo:{}\tcommit:{}\tsha256:{}",
                    input.repo_id, input.commit_sha, input.artifact_sha256
                );
                let (_raw, tauri_sig) = sk.sign_prehashed(&b2_arr, &tc).unwrap();
                let receipt = serde_json::json!({
                    "signature": tauri_sig,
                    "public_key": sk.tauri_public_key(),
                    "minisign_public_key": sk.raw_public_key(),
                    "key_id": "desktop-updater",
                    "key_version": 1,
                    "algorithm": "ed25519-minisign",
                    "mode": "digest",
                    "artifact_sha256": input.artifact_sha256,
                    "commit_sha": input.commit_sha,
                    "provenance_digest": input.provenance_digest,
                    "repo_id": input.repo_id,
                    "release_version": input.release_version,
                    "caller_sub": "admin/a",
                    "trusted_comment": tc,
                    "signed_at": "2026-12-25T00:00:00Z",
                    "audit_id": "aud_admin_hanzo_001"
                });
                (200, receipt.to_string())
            }
            ("POST", "/v1/kms/verify") => (
                200,
                serde_json::json!({
                    "valid": true,
                    "key_id": "desktop-updater",
                    "key_version": 1,
                    "algorithm": "ed25519-minisign",
                    "trusted_comment": "verified-admin-in-hanzo"
                })
                .to_string(),
            ),
            ("POST", "/v1/kms/keys/import") => (
                200,
                serde_json::json!({
                    "key_id": "desktop-updater",
                    "key_version": 2,
                    "algorithm": "ed25519-minisign",
                    "public_key": sk.tauri_public_key(),
                    "non_exportable": true,
                    "disabled": false,
                    "created_at": "2026-12-25T00:00:00Z"
                })
                .to_string(),
            ),
            _ => (404, format!(r#"{{"error":"unhandled {} {}"}}"#, req.method, req.path)),
        }
    })
    .await;

    let artifact = tmp.path().join("Hanzo_Desktop_2.0.0_aarch64.app.tar.gz");
    std::fs::write(&artifact, b"signed-macos-updater-payload").unwrap();
    let manifest = tmp.path().join("latest.json");
    let commit = "b".repeat(40);

    // Case A: `* hanzo/a` is active, HANZO_TOKEN is set to a stale value, caller passes
    // `--account admin/a --as hanzo` -> MUST send admin/a bearer + X-Org-Id: hanzo!
    let upd = release::sign_updater(
        &cfg,
        &SignUpdaterArgs {
            artifacts: vec![artifact.clone()],
            key: Some("desktop-updater".to_string()),
            expected_pubkey: Some(server_key.tauri_public_key().to_string()),
            manifest: Some(manifest.clone()),
            version: Some("2.0.0".to_string()),
            base_url: Some("https://releases.hanzo.ai/desktop/v2.0.0".to_string()),
            repo_id: Some("hanzoai/desktop".to_string()),
            commit_sha: Some(commit.clone()),
            provenance_digest: None,
            workflow_ref: None,
            workflow_sha: None,
            account: Some("admin/a".to_string()),
            oidc_audience: None,
            kms_url: Some(base_url.clone()),
            iam_url: Some(base_url.clone()),
            ephemeral_dry_run: false,
            json: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(upd.signed.len(), 1);
    assert_eq!(upd.signed[0].audit_id.as_deref(), Some("aud_admin_hanzo_001"));

    // Verify `kms verify --online`, `kms keys public`, and `kms keys import` also honor
    // `--account admin/a` + `X-Org-Id: hanzo`.
    let vout = verify_artifact(
        &cfg,
        &KmsVerifyArgs {
            artifact: artifact.clone(),
            sig: None,
            key: Some("desktop-updater".to_string()),
            pubkey: None,
            online: true,
            algorithm: Some("ed25519-minisign".to_string()),
            mode: Some("digest".to_string()),
            repo_id: Some("hanzoai/desktop".to_string()),
            commit_sha: Some(commit.clone()),
            provenance_digest: None,
            release_version: Some("2.0.0".to_string()),
            account: Some("admin/a".to_string()),
            oidc_audience: None,
            kms_url: Some(base_url.clone()),
            iam_url: Some(base_url.clone()),
            json: true,
        },
    )
    .await
    .unwrap();
    assert!(vout.valid && vout.verified_offline && vout.verified_online);

    let pk_info = fetch_public_key_cmd(
        &cfg,
        &KmsKeysPublicArgs {
            key_ref: "desktop-updater".to_string(),
            account: Some("admin/a".to_string()),
            oidc_audience: None,
            kms_url: Some(base_url.clone()),
            iam_url: Some(base_url.clone()),
            json: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(pk_info.key_id, "desktop-updater");

    let imp_info = import_key_with_material(
        &cfg,
        &KmsKeysImportArgs {
            key: "desktop-updater".to_string(),
            algorithm: "ed25519-minisign".to_string(),
            from_stdin: true,
            from_file: None,
            passphrase_env: None,
            allowed_callers: vec![],
            allowed_repos: vec![],
            allowed_workflows: vec![],
            allowed_modes: vec![],
            require_approval: false,
            rotate: true,
            minisign_key_id: None,
            account: Some("admin/a".to_string()),
            oidc_audience: None,
            kms_url: Some(base_url.clone()),
            iam_url: Some(base_url.clone()),
            json: true,
        },
        Zeroizing::new("RW_DUMMY_SEALED_PRIVATE_MATERIAL".to_string()),
        None,
    )
    .await
    .unwrap();
    assert_eq!(imp_info.key_version, 2);

    // Case B: `* admin/a` is active, `+ hanzo/a` also exists, NO `HANZO_TOKEN`, NO `--account`,
    // `--as hanzo` -> MUST stay on `admin/a` bearer + send `X-Org-Id: hanzo`!
    std::env::remove_var("HANZO_TOKEN");
    crate::iam::store::file_in(&vault, &mut cfg, "hanzo", &admin_tok, true).unwrap();
    let upd_active_admin = release::sign_updater(
        &cfg,
        &SignUpdaterArgs {
            artifacts: vec![artifact.clone()],
            key: Some("desktop-updater".to_string()),
            expected_pubkey: Some(server_key.tauri_public_key().to_string()),
            manifest: Some(manifest),
            version: Some("2.0.0".to_string()),
            base_url: None,
            repo_id: Some("hanzoai/desktop".to_string()),
            commit_sha: Some(commit.clone()),
            provenance_digest: None,
            workflow_ref: None,
            workflow_sha: None,
            account: None,
            oidc_audience: None,
            kms_url: Some(base_url.clone()),
            iam_url: Some(base_url.clone()),
            ephemeral_dry_run: false,
            json: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(upd_active_admin.signed.len(), 1);

    // Case C: Unknown `--account ghost/user` fails closed BEFORE any HTTP call.
    let before = call_count.load(Ordering::SeqCst);
    let err = release::sign_updater(
        &cfg,
        &SignUpdaterArgs {
            artifacts: vec![artifact],
            key: Some("desktop-updater".to_string()),
            expected_pubkey: None,
            manifest: None,
            version: None,
            base_url: None,
            repo_id: Some("hanzoai/desktop".to_string()),
            commit_sha: Some(commit),
            provenance_digest: None,
            workflow_ref: None,
            workflow_sha: None,
            account: Some("ghost/user".to_string()),
            oidc_audience: None,
            kms_url: Some(base_url),
            iam_url: None,
            ephemeral_dry_run: false,
            json: true,
        },
    )
    .await
    .expect_err("unknown --account must fail closed");
    assert!(err.to_string().contains("ghost/user"));
    assert_eq!(call_count.load(Ordering::SeqCst), before);

    handle.abort();
}

#[test]
fn cli_parses_account_and_as_flags_on_release_and_kms_commands() {
    use crate::{Cli, CloudCommands, Commands};
    use clap::Parser;

    // 1. `hanzo cloud release sign-updater --account admin/a --as hanzo ...`
    let cli = Cli::try_parse_from([
        "hanzo",
        "cloud",
        "release",
        "sign-updater",
        "--account",
        "admin/a",
        "--as",
        "hanzo",
        "--key",
        "desktop-updater",
        "Hanzo_Desktop.app.tar.gz",
    ])
    .expect("parse sign-updater with --account and --as");
    assert_eq!(cli.org.as_deref(), Some("hanzo"));
    match cli.command {
        Some(Commands::Cloud {
            command: Some(CloudCommands::Release {
                command: release::ReleaseCommands::SignUpdater(args),
            }),
        }) => {
            assert_eq!(args.account.as_deref(), Some("admin/a"));
            assert_eq!(args.key.as_deref(), Some("desktop-updater"));
        }
        _ => panic!("expected Cloud::Release::SignUpdater"),
    }

    // 2. `hanzo --as hanzo cloud release sign-updater --account admin/a ...`
    //    (hoisted through `crate::hoist` exactly as `main()` processes leading globals).
    let hoisted = crate::hoist(
        &<Cli as clap::CommandFactory>::command(),
        [
            "hanzo",
            "--as",
            "hanzo",
            "cloud",
            "release",
            "sign-updater",
            "--account",
            "admin/a",
            "--key",
            "desktop-updater",
            "Hanzo_Desktop.app.tar.gz",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );
    let cli2 = Cli::try_parse_from(hoisted)
        .expect("parse sign-updater with hoisted leading --as and --account");
    assert_eq!(cli2.org.as_deref(), Some("hanzo"));

    // 3. `hanzo cloud kms sign --account admin/a --as hanzo ...`
    let cli3 = Cli::try_parse_from([
        "hanzo",
        "cloud",
        "kms",
        "sign",
        "--account",
        "admin/a",
        "--as",
        "hanzo",
        "--key",
        "desktop-updater",
        "artifact.bin",
    ])
    .expect("parse kms sign with --account and --as");
    assert_eq!(cli3.org.as_deref(), Some("hanzo"));
    match cli3.command {
        Some(Commands::Cloud {
            command: Some(CloudCommands::Kms {
                command: KmsCommands::Sign(args),
            }),
        }) => assert_eq!(args.account.as_deref(), Some("admin/a")),
        _ => panic!("expected Cloud::Kms::Sign"),
    }

    // 4. `hanzo cloud kms verify`, `keys public`, and `keys import` with `--account` + `--as`
    for argv in [
        vec![
            "hanzo", "cloud", "kms", "verify", "--account", "admin/a", "--as", "hanzo", "--key",
            "desktop-updater", "artifact.bin",
        ],
        vec![
            "hanzo", "cloud", "kms", "keys", "public", "desktop-updater", "--account", "admin/a",
            "--as", "hanzo",
        ],
        vec![
            "hanzo", "cloud", "kms", "keys", "import", "--key", "desktop-updater", "--algorithm",
            "ed25519-minisign", "--from-stdin", "--account", "admin/a", "--as", "hanzo",
        ],
    ] {
        let parsed = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed {argv:?}: {e}"));
        assert_eq!(parsed.org.as_deref(), Some("hanzo"));
    }
}
