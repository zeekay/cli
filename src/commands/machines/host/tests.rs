use super::*;
use ring::signature::{UnparsedPublicKey, ED25519};

/// One record of the fake registry: its id, name, device key, share_scope,
/// heartbeat status, revoked status (causing `POST /v1/devices` with its key to
/// fail with `revoked_status`), and gateway rate-limiting flag.
#[derive(Clone, Debug)]
struct Held {
    id: String,
    name: String,
    key: String,
    share_scope: String,
    beat: u16,
    gated: bool,
    revoked_status: Option<u16>,
}

/// A refusal as cloud's zip routes write it (RFC 9457).
fn problem(status: u16, detail: &str) -> Value {
    json!({ "type": "about:blank", "status": status, "detail": detail })
}

type Shared<T> = std::sync::Arc<std::sync::Mutex<T>>;

/// A fake `/v1/devices` answering the routes a link uses as cloud's device
/// app does: a link by a held key overwrites that record's name (or refuses
/// with `revoked_status` if revoked), `PATCH /v1/devices/{id}/share` updates
/// `share_scope`, and a heartbeat is accepted only when the record's key
/// verifies it. Returns its base URL, the records, and each request as
/// `METHOD /path`.
async fn fake_registry(held: Vec<Held>) -> (String, Shared<Vec<Held>>, Shared<Vec<String>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state: Shared<Vec<Held>> = Default::default();
    state.lock().unwrap().extend(held);
    let log: Shared<Vec<String>> = Default::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (records, seen) = (state.clone(), log.clone());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let head_end = loop {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
            let len: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            while raw.len() < head_end + len {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
            }
            let body: Value =
                serde_json::from_slice(&raw[head_end..head_end + len]).unwrap_or(Value::Null);
            let line = head.lines().next().unwrap().rsplit_once(' ').unwrap().0;
            seen.lock().unwrap().push(line.to_string());
            let (status, reply) = {
                let mut held = records.lock().unwrap();
                match line.split_once(' ').unwrap() {
                    ("GET", "/v1/devices") => (
                        200,
                        json!({
                            "devices": held
                                .iter()
                                .map(|h| json!({
                                    "id": h.id,
                                    "kind": "desktop",
                                    "name": h.name,
                                    "state": if h.revoked_status.is_some() { "revoked" } else { "online" },
                                    "share_scope": h.share_scope,
                                    "owned": true,
                                }))
                                .collect::<Vec<_>>()
                        }),
                    ),
                    ("POST", "/v1/devices") => {
                        let key = body["key"].as_str().unwrap().to_string();
                        let name = body["name"].as_str().unwrap().to_string();
                        match held.iter_mut().find(|h| h.key == key) {
                            Some(h) if h.revoked_status.is_some() => {
                                let code = h.revoked_status.unwrap();
                                (code, problem(code, "device key was revoked"))
                            }
                            Some(h) => {
                                h.name = name;
                                (200, json!({ "id": h.id, "interval": 30 }))
                            }
                            None => {
                                held.push(Held {
                                    id: "dev_new".into(),
                                    name,
                                    key,
                                    share_scope: "personal".into(),
                                    beat: 200,
                                    gated: false,
                                    revoked_status: None,
                                });
                                (200, json!({ "id": "dev_new", "interval": 30 }))
                            }
                        }
                    }
                    ("PATCH", path) => {
                        let id = path
                            .strip_prefix("/v1/devices/")
                            .and_then(|p| p.strip_suffix("/share"))
                            .expect("PATCH must target /v1/devices/{id}/share");
                        let scope = body["share_scope"].as_str().unwrap_or("").to_string();
                        match held.iter_mut().find(|h| h.id == id) {
                            Some(h) => {
                                h.share_scope = scope.clone();
                                (200, json!({ "id": h.id, "share_scope": scope }))
                            }
                            None => (404, problem(404, "source not found")),
                        }
                    }
                    ("POST", path) => {
                        let id = path
                            .strip_prefix("/v1/devices/")
                            .and_then(|p| p.strip_suffix("/heartbeat"))
                            .unwrap();
                        match held.iter().find(|h| h.id == id) {
                            None => (404, problem(404, "source not found")),
                            Some(h) if h.revoked_status.is_some() => {
                                (410, problem(410, "device key was revoked"))
                            }
                            Some(h) if h.gated => (429, json!({ "error": "rate limited" })),
                            Some(h) => {
                                let doc = body["beat"].as_str().unwrap();
                                let sig = URL_SAFE_NO_PAD
                                    .decode(body["sig"].as_str().unwrap())
                                    .unwrap();
                                let key = URL_SAFE_NO_PAD.decode(&h.key).unwrap();
                                match UnparsedPublicKey::new(&ED25519, key)
                                    .verify(heartbeat_signing_message(id, doc).as_bytes(), &sig)
                                {
                                    Ok(()) if h.beat == 200 => {
                                        (200, json!({ "interval": 60, "level": "normal" }))
                                    }
                                    Ok(()) if h.beat == 429 => (429, problem(429, TOO_SOON)),
                                    Ok(()) => (h.beat, problem(h.beat, NOT_NEWER)),
                                    Err(_) => (401, problem(401, "heartbeat signature invalid")),
                                }
                            }
                        }
                    }
                    other => panic!("unexpected request {other:?}"),
                }
            };
            let text = reply.to_string();
            // A 429 names a wait past the client's hold, so it is answered
            // at once rather than tried again.
            let wait = if status == 429 {
                "retry-after: 3600\r\n"
            } else {
                ""
            };
            let _ = sock
                .write_all(
                    format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{wait}content-length: {}\r\nconnection: close\r\n\r\n{text}",
                        text.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });
    (base, state, log)
}

/// Spawn a mock local `hanzod` server capturing one `PUT /v1/node/worker` request.
async fn fake_hanzod_worker() -> (String, tokio::task::JoinHandle<(String, Value)>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            let n = sock.read(&mut buf).await.unwrap();
            raw.extend_from_slice(&buf[..n]);
            if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
        let len: usize = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().parse().unwrap())
            })
            .unwrap_or(0);
        while raw.len() < head_end + len {
            let n = sock.read(&mut buf).await.unwrap();
            raw.extend_from_slice(&buf[..n]);
        }
        let body: Value =
            serde_json::from_slice(&raw[head_end..head_end + len]).unwrap_or(Value::Null);
        let req_line = head
            .lines()
            .next()
            .unwrap()
            .rsplit_once(' ')
            .unwrap()
            .0
            .to_string();
        let reply = r#"{"enabled":true}"#;
        let _ = sock
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .as_bytes(),
            )
            .await;
        (req_line, body)
    });
    (format!("http://{addr}/v1/node/worker"), handle)
}

fn keypair() -> Ed25519KeyPair {
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
}

fn write_keypair(dir: &Path) -> (PathBuf, Ed25519KeyPair) {
    let path = dir.join("source-key.ed25519");
    let kp = load_or_create_keypair(&path).unwrap();
    (path, kp)
}

fn key_of(kp: &Ed25519KeyPair) -> String {
    URL_SAFE_NO_PAD.encode(kp.public_key().as_ref())
}

fn held(id: &str, name: &str, kp: &Ed25519KeyPair) -> Held {
    Held {
        id: id.into(),
        name: name.into(),
        key: key_of(kp),
        share_scope: "org".into(),
        beat: 200,
        gated: false,
        revoked_status: None,
    }
}

/// The start-up link (`device_id`, through `register` with no name) on an
/// install whose config holds no `[device] id`: the record renamed by hand
/// from the host name to `isis` keeps `isis`.
#[tokio::test]
async fn the_start_up_link_keeps_the_name_of_the_record_holding_this_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (key_path, me) = write_keypair(tmp.path());
    let (base, records, log) = fake_registry(vec![
        held("dev_dgx", "dgx", &keypair()),
        held("dev_isis", "isis", &me),
    ])
    .await;
    let seam = Seam::for_http_test(&base, "test-jwt", None);
    let path = tmp.path().join("config.toml");
    let mut cfg = Config::default();
    cfg.set_path_for_test(path.clone());

    let got = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: None,
            zap: None,
            share_scope: "org",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        (got.id.as_str(), got.host_name.as_str()),
        ("dev_isis", "isis")
    );
    assert_eq!(records.lock().unwrap()[1].name, "isis");
    assert_eq!(
        log.lock().unwrap().as_slice(),
        [
            "GET /v1/devices",
            "POST /v1/devices/dev_dgx/heartbeat",
            "POST /v1/devices/dev_isis/heartbeat",
        ],
        "the record is found by the beat only its key signs; no link sends a name"
    );
    assert_eq!(
        Config::load(Some(path)).unwrap().device.id.as_deref(),
        Some("dev_isis")
    );

    log.lock().unwrap().clear();
    register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: None,
            zap: None,
            share_scope: "org",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        log.lock().unwrap().as_slice(),
        ["GET /v1/devices", "POST /v1/devices/dev_isis/heartbeat"],
        "the recorded id is tried first"
    );
    assert_eq!(records.lock().unwrap()[1].name, "isis");
}

/// 409 and 429 come only after the signature verified: the record answering
/// one holds this key, and is this machine's, at the default interval.
#[tokio::test]
async fn a_beat_refused_as_too_soon_or_not_newer_still_names_the_holder() {
    for status in [409u16, 429] {
        let tmp = tempfile::tempdir().unwrap();
        let (key_path, me) = write_keypair(tmp.path());
        let (base, records, log) = fake_registry(vec![
            held("dev_dgx", "dgx", &keypair()),
            Held {
                beat: status,
                ..held("dev_isis", "isis", &me)
            },
        ])
        .await;
        let seam = Seam::for_http_test(&base, "test-jwt", None);
        let path = tmp.path().join("config.toml");
        let mut cfg = Config::default();
        cfg.set_path_for_test(path.clone());

        let got = register(
            &seam,
            &mut cfg,
            &[],
            LinkOptions {
                key_path: &key_path,
                name: None,
                zap: None,
                share_scope: "org",
                worker_url: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(got.id, "dev_isis", "{status}");
        assert_eq!(got.interval_secs, 30, "{status}");
        assert_eq!(records.lock().unwrap()[1].name, "isis", "{status}");
        assert!(
            !log.lock().unwrap().iter().any(|l| l == "POST /v1/devices"),
            "{status}: no link"
        );
        assert_eq!(
            Config::load(Some(path)).unwrap().device.id.as_deref(),
            Some("dev_isis"),
            "{status}"
        );
    }
}

/// A gateway's 429 says nothing about the key: the search goes on past it,
/// and when it hid the only record that could hold the key, nothing is
/// linked (a link would rename that record).
#[tokio::test]
async fn a_gateway_429_proves_nothing_and_never_leads_to_a_link() {
    let tmp = tempfile::tempdir().unwrap();
    let (key_path, me) = write_keypair(tmp.path());
    let gated = |h: Held| Held { gated: true, ..h };
    let (base, records, _) = fake_registry(vec![
        gated(held("dev_dgx", "dgx", &keypair())),
        held("dev_isis", "isis", &me),
    ])
    .await;
    let seam = Seam::for_http_test(&base, "test-jwt", None);
    let mut cfg = Config::default();
    cfg.set_path_for_test(tmp.path().join("config.toml"));
    let got = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: None,
            zap: None,
            share_scope: "org",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(got.id, "dev_isis", "the search went on past the gateway");
    assert_eq!(records.lock().unwrap().len(), 2);

    let (base, records, log) = fake_registry(vec![gated(held("dev_isis", "isis", &me))]).await;
    let seam = Seam::for_http_test(&base, "test-jwt", None);
    let mut cfg = Config::default();
    cfg.set_path_for_test(tmp.path().join("other.toml"));
    let Err(err) = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: None,
            zap: None,
            share_scope: "org",
            worker_url: None,
        },
    )
    .await
    else {
        panic!("a record was taken without proof");
    };
    assert!(
        format!("{err:#}").contains("no record proved it holds this machine's key"),
        "{err:#}"
    );
    assert_eq!(records.lock().unwrap()[0].name, "isis");
    assert!(!log.lock().unwrap().iter().any(|l| l == "POST /v1/devices"));
    assert_eq!(cfg.device.id, None);
}

#[tokio::test]
async fn a_link_names_a_record_only_when_creating_it_or_when_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let (key_path, _) = write_keypair(tmp.path());
    let (base, records, log) = fake_registry(vec![held("dev_dgx", "dgx", &keypair())]).await;
    let seam = Seam::for_http_test(&base, "test-jwt", None);
    let mut cfg = Config::default();
    cfg.set_path_for_test(tmp.path().join("config.toml"));

    // No record holds this key: one is linked, named for the host.
    let got = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: None,
            zap: None,
            share_scope: "org",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(got.id, "dev_new");
    assert_eq!(records.lock().unwrap()[1].name, default_hostname());
    assert_eq!(records.lock().unwrap()[0].name, "dgx");
    assert!(log.lock().unwrap().iter().any(|l| l == "POST /v1/devices"));

    // `hanzo link --name isis` renames it, as asked.
    let got = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: Some("isis".into()),
            zap: None,
            share_scope: "org",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        (got.id.as_str(), got.host_name.as_str()),
        ("dev_new", "isis")
    );
    assert_eq!(records.lock().unwrap()[1].name, "isis");
    assert_eq!(records.lock().unwrap().len(), 2);
}

/// (a) Revoked device key (`403`/`409`/`410` with `"revoked"`) automatically
/// rotates `source-key.ed25519` (`0600`) and retries `POST /v1/devices` once
/// to succeed, signing the immediate heartbeat with the rotated key.
#[tokio::test]
async fn revoked_device_key_auto_rotates_and_retries_once() {
    for status in [410u16, 409, 403] {
        let tmp = tempfile::tempdir().unwrap();
        let (key_path, old_kp) = write_keypair(tmp.path());
        let old_pub = key_of(&old_kp);

        let (base, records, log) = fake_registry(vec![Held {
            revoked_status: Some(status),
            ..held("dev_revoked", "evo", &old_kp)
        }])
        .await;
        let seam = Seam::for_http_test(&base, "test-jwt", None);
        let mut cfg = Config::default();
        cfg.set_path_for_test(tmp.path().join("config.toml"));

        let got = register(
            &seam,
            &mut cfg,
            &[],
            LinkOptions {
                key_path: &key_path,
                name: Some("evo".into()),
                zap: None,
                share_scope: "org",
                worker_url: None,
            },
        )
        .await
        .unwrap();

        assert!(got.rotated, "status {status}: expected key rotation");
        assert_eq!(got.id, "dev_new", "status {status}");
        assert_eq!(got.share_scope, "org", "status {status}");

        let new_kp = load_or_create_keypair(&key_path).unwrap();
        let new_pub = key_of(&new_kp);
        assert_ne!(
            old_pub, new_pub,
            "status {status}: persisted key must rotate"
        );
        assert_eq!(
            key_of(&got.kp),
            new_pub,
            "status {status}: returned keypair must match rotated key on disk"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "status {status}: rotated key must be 0600");
        }

        // Two POST /v1/devices calls (revoked + retried), then PATCH share, then heartbeat.
        assert_eq!(
            log.lock().unwrap().as_slice(),
            [
                "POST /v1/devices",
                "POST /v1/devices",
                "PATCH /v1/devices/dev_new/share",
                "POST /v1/devices/dev_new/heartbeat",
            ],
            "status {status}"
        );
        let recs = records.lock().unwrap();
        assert_eq!(recs[1].id, "dev_new");
        assert_eq!(recs[1].key, new_pub);
        assert_eq!(recs[1].share_scope, "org");
    }
}

/// (b) Linked device sends `PATCH /v1/devices/{id}/share {"share_scope":"org"}`
/// by default immediately after `POST /v1/devices` (and before heartbeat), and
/// omits it when `--private` (`share_org = false`) is requested.
#[tokio::test]
async fn linked_device_shares_with_org_by_default_and_respects_private() {
    let tmp = tempfile::tempdir().unwrap();
    let (key_path, _) = write_keypair(tmp.path());
    let (base, records, log) = fake_registry(vec![]).await;
    let seam = Seam::for_http_test(&base, "test-jwt", None);
    let mut cfg = Config::default();
    cfg.set_path_for_test(tmp.path().join("config.toml"));

    let got = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: Some("dgx".into()),
            zap: None,
            share_scope: "org",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(got.share_scope, "org");
    assert_eq!(records.lock().unwrap()[0].share_scope, "org");
    assert_eq!(
        log.lock().unwrap().as_slice(),
        [
            "POST /v1/devices",
            "PATCH /v1/devices/dev_new/share",
            "POST /v1/devices/dev_new/heartbeat",
        ]
    );

    // `--private` skips PATCH /v1/devices/{id}/share.
    let tmp2 = tempfile::tempdir().unwrap();
    let (key_path2, _) = write_keypair(tmp2.path());
    let (base2, records2, log2) = fake_registry(vec![]).await;
    let seam2 = Seam::for_http_test(&base2, "test-jwt", None);
    let mut cfg2 = Config::default();
    cfg2.set_path_for_test(tmp2.path().join("config.toml"));

    let got2 = register(
        &seam2,
        &mut cfg2,
        &[],
        LinkOptions {
            key_path: &key_path2,
            name: Some("laptop".into()),
            zap: None,
            share_scope: "personal",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(got2.share_scope, "personal");
    assert_eq!(records2.lock().unwrap()[0].share_scope, "personal");
    assert_eq!(
        log2.lock().unwrap().as_slice(),
        ["POST /v1/devices", "POST /v1/devices/dev_new/heartbeat"]
    );

    // Network share scope (`share_scope: "network"`, used by `hanzo contribute`) sets via PATCH /v1/devices/{id}/share.
    let tmp3 = tempfile::tempdir().unwrap();
    let (key_path3, _) = write_keypair(tmp3.path());
    let (base3, records3, log3) = fake_registry(vec![]).await;
    let seam3 = Seam::for_http_test(&base3, "test-jwt", None);
    let mut cfg3 = Config::default();
    cfg3.set_path_for_test(tmp3.path().join("config.toml"));

    let got3 = register(
        &seam3,
        &mut cfg3,
        &[],
        LinkOptions {
            key_path: &key_path3,
            name: Some("dgx".into()),
            zap: None,
            share_scope: "network",
            worker_url: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(got3.share_scope, "network");
    assert_eq!(records3.lock().unwrap()[0].share_scope, "network");
    assert_eq!(
        log3.lock().unwrap().as_slice(),
        [
            "POST /v1/devices",
            "PATCH /v1/devices/dev_new/share",
            "POST /v1/devices/dev_new/heartbeat",
        ]
    );
}

/// (c) Local `hanzod` worker receives `PUT /v1/node/worker {"enabled":true,"device":id}`
/// immediately on link, and linking does not fail if `:3690` is absent.
#[tokio::test]
async fn link_syncs_local_hanzod_worker_and_ignores_absent_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let (key_path, _) = write_keypair(tmp.path());
    let (base, _, _) = fake_registry(vec![]).await;
    let (worker_url, worker_srv) = fake_hanzod_worker().await;
    let seam = Seam::for_http_test(&base, "test-jwt", None);
    let mut cfg = Config::default();
    cfg.set_path_for_test(tmp.path().join("config.toml"));

    let got = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: Some("evo".into()),
            zap: None,
            share_scope: "org",
            worker_url: Some(&worker_url),
        },
    )
    .await
    .unwrap();
    assert!(got.worker_synced);
    let (req_line, worker_body) = worker_srv.await.unwrap();
    assert_eq!(req_line, "PUT /v1/node/worker");
    assert_eq!(worker_body, json!({ "enabled": true, "device": "dev_new" }));

    // Absent local hanzod (closed loopback port) is non-fatal.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_url = format!("http://{}/v1/node/worker", closed.local_addr().unwrap());
    drop(closed);

    let got_offline = register(
        &seam,
        &mut cfg,
        &[],
        LinkOptions {
            key_path: &key_path,
            name: Some("evo".into()),
            zap: None,
            share_scope: "org",
            worker_url: Some(&dead_url),
        },
    )
    .await
    .unwrap();
    assert_eq!(got_offline.id, "dev_new");
    assert!(!got_offline.worker_synced);
}

#[test]
fn is_revoked_reply_matches_410_and_revoked_error_bodies_only() {
    let reply = |status, body| Reply { status, body };
    assert!(is_revoked_reply(&reply(410, json!({}))));
    assert!(is_revoked_reply(&reply(
        403,
        problem(403, "device key was revoked")
    )));
    assert!(is_revoked_reply(&reply(
        409,
        problem(409, "key already revoked")
    )));
    assert!(!is_revoked_reply(&reply(
        403,
        problem(403, "missing org permission")
    )));
    assert!(!is_revoked_reply(&reply(401, problem(401, "unauthorized"))));
    assert!(!is_revoked_reply(&reply(
        200,
        json!({ "status": "revoked" })
    )));
}

#[test]
fn a_link_records_this_machines_id_under_device_and_keeps_the_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("config.toml");
    let mut cfg = Config::default();
    cfg.set_path_for_test(path.clone());
    cfg.update(|c| {
        c.device.active = Some("dev_target".into());
        Ok(())
    })
    .unwrap();
    assert!(
        !std::fs::read_to_string(&path).unwrap().contains("id ="),
        "no id is written before a link answers one"
    );

    record_id(&mut cfg, "dev_isis").unwrap();
    assert_eq!(cfg.device.id.as_deref(), Some("dev_isis"));
    let back = Config::load(Some(path.clone())).unwrap();
    assert_eq!(back.device.id.as_deref(), Some("dev_isis"));
    assert_eq!(
        back.device.active.as_deref(),
        Some("dev_target"),
        "the selected target is kept"
    );

    std::fs::remove_file(&path).unwrap();
    record_id(&mut cfg, "dev_isis").unwrap();
    assert!(!path.exists(), "an unchanged id writes nothing");
    record_id(&mut cfg, "dev_new").unwrap();
    assert_eq!(
        Config::load(Some(path)).unwrap().device.id.as_deref(),
        Some("dev_new")
    );
}

#[test]
fn heartbeat_signing_message_matches_cloud_wire_format() {
    // cloud apps/device/dispatch_test.go TestHeartbeatMessageIsByteExact: the
    // same id and document give the same bytes.
    assert_eq!(
        heartbeat_signing_message(
            "dev_0123456789abcdef0123456789abcdef",
            r#"{"at":"2026-11-20T10:00:00Z","version":"1.8.4","zap":"","providers":[],"busy":0}"#,
        ),
        concat!(
            "hanzo-source-heartbeat/2\n",
            "dev_0123456789abcdef0123456789abcdef\n",
            "4981f45477ae97110fc33cc7ef4e46190ce3030f2c3c136beafd9c8b4b508ab2\n",
        )
    );
}

#[test]
fn beat_document_names_only_what_the_cloud_decodes() {
    let provs = vec![MachineProvider {
        provider: "anthropic".into(),
        instance: "claude-1".into(),
        kind: "login".into(),
        state: "ready".into(),
        plan: String::new(),
        shared: true,
        models: Vec::new(),
    }];
    let doc = beat_document("2026-11-22T05:00:00Z", "8.5.1336", "", &provs, 2).unwrap();
    let v: Value = serde_json::from_str(&doc).unwrap();
    let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["at", "busy", "providers", "version", "zap"]);
    // An empty plan is omitted, as the cloud's `plan,omitempty` reads it.
    assert!(v["providers"][0].get("plan").is_none(), "{doc}");
    assert_eq!(v["providers"][0]["shared"], true);
}

#[test]
fn revoked_is_final_and_says_how_to_relink() {
    let e: anyhow::Error = Revoked.into();
    assert!(e.is::<Revoked>());
    assert!(!is_auth_failure(&e));
    let msg = e.to_string();
    assert!(msg.contains("cannot link again"), "{msg}");
    assert!(msg.contains("source-key.ed25519"), "{msg}");
}

#[test]
fn concurrent_first_machine_links_share_one_persisted_keypair() {
    use std::sync::{Arc, Barrier};

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("source-key.ed25519");
    const WORKERS: usize = 12;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let keys = std::thread::scope(|scope| {
        let tasks: Vec<_> = (0..WORKERS)
            .map(|_| {
                let path = path.clone();
                let start = barrier.clone();
                scope.spawn(move || {
                    start.wait();
                    load_or_create_keypair(&path)
                        .unwrap()
                        .public_key()
                        .as_ref()
                        .to_vec()
                })
            })
            .collect();
        tasks
            .into_iter()
            .map(|task| task.join().unwrap())
            .collect::<Vec<_>>()
    });
    let persisted = load_or_create_keypair(&path).unwrap();
    assert!(keys
        .iter()
        .all(|key| key.as_slice() == persisted.public_key().as_ref()));
    assert_eq!(keys.len(), WORKERS);
}

#[test]
fn keypair_persists_and_verifies_signed_heartbeat() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("source-key.ed25519");
    let kp1 = load_or_create_keypair(&path).unwrap();
    let kp2 = load_or_create_keypair(&path).unwrap();
    assert_eq!(kp1.public_key().as_ref(), kp2.public_key().as_ref());
    assert_eq!(kp1.public_key().as_ref().len(), 32);

    let doc = beat_document("2026-11-22T05:00:00Z", "8.5.1336", "", &[], 0).unwrap();
    let msg = heartbeat_signing_message("dev_test", &doc);
    let sig = kp1.sign(msg.as_bytes());
    let pubkey = UnparsedPublicKey::new(&ED25519, kp2.public_key().as_ref());
    pubkey.verify(msg.as_bytes(), sig.as_ref()).unwrap();
}

#[test]
fn detects_401_auth_failure_for_heartbeat_refresh() {
    assert!(is_auth_failure(&anyhow!(
        "machine heartbeat failed (401): a validated principal is required: send Authorization: Bearer <API key>"
    )));
    assert!(is_auth_failure(&anyhow!("401 Unauthorized")));
    assert!(is_auth_failure(&anyhow!(
        "machine heartbeat: signed out — sign in: `hanzo auth login`"
    )));
    assert!(!is_auth_failure(&anyhow!(
        "machine heartbeat failed (503): no instance running"
    )));
}

#[test]
fn default_hostname_resolves_real_os_hostname() {
    let name = default_hostname();
    assert!(!name.trim().is_empty());
    assert_ne!(
        name, "hanzo-machine",
        "expected OS hostname fallback rather than generic hanzo-machine"
    );
}

#[test]
fn revoke_not_found_gives_actionable_hint() {
    let by_name = format_revoke_not_found("my-laptop", "machine not found").to_string();
    assert!(by_name.contains("revoke machine failed (404): machine not found"));
    assert!(by_name.contains("mch_"), "{by_name}");
    assert!(by_name.contains("`hanzo compute machines`"), "{by_name}");

    let by_id = format_revoke_not_found("mch_0123456789abcdef", "machine not found").to_string();
    assert!(by_id.contains("revoke machine failed (404): machine not found"));
    assert!(by_id.contains("already be revoked"), "{by_id}");
    assert!(by_id.contains("`hanzo compute machines`"), "{by_id}");
}

#[tokio::test]
async fn ensure_linked_is_noop_when_signed_out() {
    let mut cfg = Config::default();
    // With no active identity (and assuming HANZO_API_KEY is unset), returns immediately.
    if std::env::var_os("HANZO_API_KEY").is_none() {
        assert!(!is_signed_in(&cfg));
        ensure_linked(&mut cfg).await;
    }
}

#[test]
fn host_link_opts_defaults_to_org_shared_not_private() {
    let opts = HostLinkOpts::default();
    assert!(!opts.private, "default `hanzo link` must share with org");
    assert_eq!(opts.requested_share_scope(), "org");
    assert!(!opts.once);
    assert!(!opts.json);
    assert!(!opts.share_providers);
    assert!(opts.name.is_none());
    assert!(opts.zap.is_none());

    let private_opts = HostLinkOpts {
        private: true,
        ..Default::default()
    };
    assert_eq!(private_opts.requested_share_scope(), "personal");
}

#[test]
fn a_failed_auto_link_does_not_read_as_a_failed_sign_in() {
    let said =
        super::unlinked("/v1/devices -> 403: no pinned digest for hanzo-cloud on linux-amd64");
    assert!(said.starts_with("you are signed in."), "{said}");
    assert!(said.contains("hanzod on this machine"), "{said}");
    assert!(said.contains("git push do not need it"), "{said}");
    assert!(super::unlinked("timed out reaching cloud").contains("registering it failed"));
}
