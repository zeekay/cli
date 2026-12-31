//! End-to-end integration tests for `hanzo network status` (and shared `hanzod`
//! attachment logic) plus full node/network lifecycle & 4-role separation:
//! 1. Existing daemon reused (PID unchanged, zero duplicate `hanzod` spawned)
//! 2. Missing daemon (clean read-only status output, zero rogue spawns)
//! 3. Stale socket detection & safe cleanup (plus live-PID safety guard)
//! 4. Concurrent `hanzo network status` invocations (live daemon & stale socket)
//! 5. Incompatible runtime / version mismatch errors (wire protocol, legacy
//!    version, unsupported major version, wrong service)
//! 6. Node/network lifecycle (`discover`, `join --dry-run`, `leave`, `status`,
//!    compute contribution registration, proof generation, independent verifier
//!    proof verification, tamper rejection, replay protection, and explicit
//!    separation of `node_operator`, `compute_provider`, `prover`, and
//!    `consensus_validator` roles).

#![cfg(unix)]

use assert_cmd::Command;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

// ---- Minimal real Pure Binary ZAP v2 over Binary WebSocket test server -----

const ZAP_MAGIC: &[u8; 4] = b"ZAP\0";
const ZAP_HEADER: usize = 16;
const ZAP_REQ_ROOT: usize = 40;
const ZAP_RESP_ROOT: usize = 24;

fn decode_zap_request_target(frame: &[u8]) -> Option<String> {
    if frame.len() < ZAP_HEADER + ZAP_REQ_ROOT || &frame[0..4] != ZAP_MAGIC {
        return None;
    }
    let root = u32::from_le_bytes(frame[8..12].try_into().ok()?) as usize;
    let slot = root + 8; // REQ_TARGET
    let rel = u32::from_le_bytes(frame[slot..slot + 4].try_into().ok()?) as usize;
    let len = u32::from_le_bytes(frame[slot + 4..slot + 8].try_into().ok()?) as usize;
    if rel == 0 {
        return Some(String::new());
    }
    let start = slot + rel;
    let end = start + len;
    if end > frame.len() {
        return None;
    }
    String::from_utf8(frame[start..end].to_vec()).ok()
}

fn encode_zap_response(version: u16, status: u16, body: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ZAP_HEADER + ZAP_RESP_ROOT + body.len() + 8);
    f.extend_from_slice(ZAP_MAGIC);
    f.extend_from_slice(&version.to_le_bytes());
    f.extend_from_slice(&(0x11u16 << 8).to_le_bytes()); // FRAME_RPC_RESP
    f.extend_from_slice(&(ZAP_HEADER as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());

    let root = f.len();
    f.resize(root + ZAP_RESP_ROOT, 0);
    f[root..root + 2].copy_from_slice(&status.to_le_bytes());
    f[root + 4..root + 8].copy_from_slice(&1u32.to_le_bytes());

    if !body.is_empty() {
        let start = f.len();
        f.extend_from_slice(body);
        let slot = root + 16; // RESP_PAYLOAD
        let rel = (start - slot) as u32;
        let len = body.len() as u32;
        f[slot..slot + 4].copy_from_slice(&rel.to_le_bytes());
        f[slot + 4..slot + 8].copy_from_slice(&len.to_le_bytes());
    }

    let padded = (f.len() + 7) & !7;
    f.resize(padded, 0);
    let size = f.len() as u32;
    f[12..16].copy_from_slice(&size.to_le_bytes());
    f
}

fn read_zap_frame(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    use std::io::BufRead;
    let mut w = stream.try_clone()?;
    let mut reader = std::io::BufReader::new(stream);
    let mut line = String::new();
    let mut key = None;
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF in WS upgrade",
            ));
        }
        let t = line.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                key = Some(v.trim().to_string());
            }
        }
    }
    let Some(key) = key else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "missing Sec-WebSocket-Key",
        ));
    };
    let accept = ::zap::ws::accept_key(&key);
    let hs = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Protocol: zap\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    w.write_all(hs.as_bytes())?;
    w.flush()?;

    let mut h2 = [0u8; 2];
    reader.read_exact(&mut h2)?;
    let masked = (h2[1] & 0x80) != 0;
    let len7 = (h2[1] & 0x7F) as usize;
    let plen = if len7 == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext)?;
        u16::from_be_bytes(ext) as usize
    } else if len7 == 127 {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext)?;
        u64::from_be_bytes(ext) as usize
    } else {
        len7
    };
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask)?;
    }
    let mut buf = vec![0u8; plen];
    reader.read_exact(&mut buf)?;
    if masked {
        for (i, b) in buf.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok(buf)
}

fn write_zap_frame(stream: &mut UnixStream, frame: &[u8]) -> std::io::Result<()> {
    let mut hdr = Vec::with_capacity(10);
    hdr.push(0x82); // FIN | OP_BIN
    if frame.len() <= 125 {
        hdr.push(frame.len() as u8);
    } else if frame.len() <= 65_535 {
        hdr.push(126);
        hdr.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    } else {
        hdr.push(127);
        hdr.extend_from_slice(&(frame.len() as u64).to_be_bytes());
    }
    stream.write_all(&hdr)?;
    stream.write_all(frame)?;
    stream.flush()
}

#[derive(Clone)]
enum MockMode {
    Healthy {
        version: String,
        name: String,
        chain_running: bool,
    },
    BadWireVersion(u16),
    GarbageBytes,
    MissingRoutes {
        version: String,
    },
}

struct MockZapDaemon {
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
    socket_path: PathBuf,
}

impl MockZapDaemon {
    fn start(data_dir: &Path, mode: MockMode) -> Self {
        std::fs::create_dir_all(data_dir).unwrap();
        let socket_path = data_dir.join("hanzod.zap.sock");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind mock ZAP socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock listener");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let requests_bg = requests.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        requests_bg.fetch_add(1, Ordering::Relaxed);

                        match &mode {
                            MockMode::GarbageBytes => {
                                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nnot-zap");
                                let _ = stream.flush();
                            }
                            MockMode::BadWireVersion(ver) => {
                                if read_zap_frame(&mut stream).is_ok() {
                                    let resp = encode_zap_response(*ver, 200, br#"{"ok":true}"#);
                                    let _ = write_zap_frame(&mut stream, &resp);
                                }
                            }
                            MockMode::Healthy {
                                version,
                                name,
                                chain_running,
                            } => {
                                if let Ok(frame) = read_zap_frame(&mut stream) {
                                    let target =
                                        decode_zap_request_target(&frame).unwrap_or_default();
                                    let (status, body) = match target.as_str() {
                                        "/healthz" => (200u16, json!({ "ok": true })),
                                        "/v1/node" => (
                                            200,
                                            json!({
                                                "name": name,
                                                "version": version,
                                                "harness": "hanzo-gen",
                                                "harness_version": "0.2.0",
                                                "mesh_placement": {
                                                    "datacenter": "hanzo-mesh",
                                                    "healthy_nodes": 5,
                                                    "self_rack": "test-rack-1"
                                                },
                                                "sync": {
                                                    "compute_mining": false,
                                                    "compute_registered": false,
                                                    "daemon_version": version
                                                },
                                                "tasks_worker": {
                                                    "enabled": true,
                                                    "linked": true,
                                                    "worker_id": "test-hanzod"
                                                },
                                                "routes": [
                                                    { "prefix": "/v1/platform", "name": "platform", "running": true },
                                                    { "prefix": "/v1/node", "name": "node", "running": true },
                                                    { "prefix": "/v1/dev", "name": "dev", "running": true },
                                                    { "prefix": "/v1/chain", "name": "chain", "running": true }
                                                ]
                                            }),
                                        ),
                                        "/v1/dev/health" => (
                                            200,
                                            json!({
                                                "ok": true,
                                                "runtime": "hanzo-gen",
                                                "version": version,
                                                "sessions": 2,
                                                "active_sessions": 1,
                                                "sqlite_path": "/tmp/mock-dev.sqlite"
                                            }),
                                        ),
                                        "/v1/ai/catalog" => (200, json!({ "models": [] })),
                                        "/v1/chain" => (
                                            200,
                                            json!({
                                                "enabled": chain_running,
                                                "running": chain_running,
                                                "network": if *chain_running { json!("testnet") } else { Value::Null },
                                                "version": "0.2.6"
                                            }),
                                        ),
                                        _ => (
                                            404,
                                            json!({ "error": format!("unknown route {target}") }),
                                        ),
                                    };
                                    let bytes = serde_json::to_vec(&body).unwrap();
                                    let resp = encode_zap_response(2, status, &bytes);
                                    let _ = write_zap_frame(&mut stream, &resp);
                                }
                            }
                            MockMode::MissingRoutes { version } => {
                                if let Ok(frame) = read_zap_frame(&mut stream) {
                                    let target =
                                        decode_zap_request_target(&frame).unwrap_or_default();
                                    let (status, body) = match target.as_str() {
                                        "/healthz" => (200u16, json!({ "ok": true })),
                                        "/v1/node" => (
                                            200,
                                            json!({
                                                "name": "hanzod",
                                                "version": version
                                            }),
                                        ),
                                        _ => (404, json!({ "error": "not found" })),
                                    };
                                    let bytes = serde_json::to_vec(&body).unwrap();
                                    let resp = encode_zap_response(2, status, &bytes);
                                    let _ = write_zap_frame(&mut stream, &resp);
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            stop,
            requests,
            handle: Some(handle),
            socket_path,
        }
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

impl Drop for MockZapDaemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

// ---- Test harness with spy `hanzod` binary ----------------------------------

struct TestEnv {
    _dir: tempfile::TempDir,
    home: PathBuf,
    data_dir: PathBuf,
    config_file: PathBuf,
    spawn_log: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("hzn-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        let data_dir = dir.path().join("data");
        let cfg_dir = dir.path().join("cfg");
        let spy_bin_dir = home.join(".hanzo").join("bin");
        for d in [&home, &data_dir, &cfg_dir, &spy_bin_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let spawn_log = dir.path().join("hanzod-spawns.log");

        // Install a spy `hanzod` binary at `$HOME/.hanzo/bin/hanzod` so ANY
        // unsolicited spawn attempt leaves an unmistakable receipt.
        let spy_script = spy_bin_dir.join("hanzod");
        std::fs::write(
            &spy_script,
            format!(
                "#!/bin/sh\necho \"spawned pid=$$ args=$*\" >> \"{}\"\nexit 1\n",
                spawn_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&spy_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        Self {
            _dir: dir,
            home,
            data_dir,
            config_file: cfg_dir.join("config.toml"),
            spawn_log,
        }
    }

    fn hanzo(&self) -> Command {
        let mut cmd = Command::cargo_bin("hanzo").expect("hanzo binary builds");
        cmd.env("DO_NOT_TRACK", "1");
        cmd.env("HANZO_TELEMETRY", "0");
        cmd.env("NO_COLOR", "1");
        cmd.env("HANZO_NO_ANIMATION", "1");
        cmd.env("HOME", &self.home);
        cmd.env("USERPROFILE", &self.home);
        cmd.env("HANZO_DATA_DIR", &self.data_dir);
        cmd.env("XDG_DATA_HOME", self.home.join(".local/share"));
        cmd.env("XDG_CONFIG_HOME", self.home.join(".config"));
        cmd.env("XDG_CACHE_HOME", self.home.join(".cache"));
        cmd.env("XDG_STATE_HOME", self.home.join(".state"));
        cmd.env_remove("HANZO_HERMETIC_TEST");
        cmd.env_remove("HANZO_API_KEY");
        cmd.arg("--config").arg(&self.config_file);
        cmd
    }

    fn spawn_count(&self) -> usize {
        std::fs::read_to_string(&self.spawn_log)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }
}

// ---- Lifecycle Case 1: Existing daemon reused -------------------------------

#[test]
fn case1_existing_daemon_reused_pid_unchanged_no_duplicate_spawn() {
    let env = TestEnv::new();
    let daemon = MockZapDaemon::start(
        &env.data_dir,
        MockMode::Healthy {
            version: "0.6.2".into(),
            name: "hanzod".into(),
            chain_running: false,
        },
    );
    let expected_pid = std::process::id();
    let pid_file = env.data_dir.join("hanzod.pid");
    std::fs::write(&pid_file, expected_pid.to_string()).unwrap();

    // Run `hanzo network status --json` twice to prove repeated attachment reuses
    // the exact same running daemon without spawning a duplicate.
    for _ in 0..2 {
        let out = env
            .hanzo()
            .args(["cloud", "network", "status", "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["running"], Value::Bool(true));
        assert_eq!(json["status"].as_str(), Some("running"));
        assert_eq!(json["pid"].as_u64(), Some(u64::from(expected_pid)));
        assert_eq!(json["hanzod"]["version"].as_str(), Some("0.6.2"));
        assert_eq!(json["dev"]["runtime"].as_str(), Some("hanzo-gen"));
        assert_eq!(
            json["discovery"]["mesh_placement"]["healthy_nodes"].as_u64(),
            Some(5)
        );
        assert_eq!(json["roles"]["node_operator"]["active"], Value::Bool(true));
        assert_eq!(
            json["roles"]["compute_provider"]["active"],
            Value::Bool(false)
        );
        assert_eq!(
            json["roles"]["consensus_validator"]["active"],
            Value::Bool(false)
        );
    }

    assert_eq!(
        std::fs::read_to_string(&pid_file).unwrap().trim(),
        expected_pid.to_string(),
        "hanzod.pid must remain unchanged"
    );
    assert!(
        daemon.request_count() >= 6,
        "CLI must have talked directly to existing daemon socket"
    );
    assert_eq!(
        env.spawn_count(),
        0,
        "zero duplicate hanzod processes may be spawned"
    );
}

// ---- Lifecycle Case 2: Missing daemon ---------------------------------------

#[test]
fn case2_missing_daemon_reports_not_running_with_no_rogue_spawn() {
    let env = TestEnv::new();

    let out_json = env
        .hanzo()
        .args(["cloud", "network", "status", "--json"])
        .output()
        .unwrap();
    assert!(
        out_json.status.success(),
        "missing daemon status should exit cleanly; stderr: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let json: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(json["running"], Value::Bool(false));
    assert_eq!(json["status"].as_str(), Some("not_running"));
    assert!(json["pid"].is_null());
    assert_eq!(json["stale_socket_detected"], Value::Bool(false));
    assert_eq!(json["stale_socket_cleaned"], Value::Bool(false));
    assert_eq!(json["roles"]["node_operator"]["active"], Value::Bool(false));
    assert_eq!(
        json["roles"]["consensus_validator"]["active"],
        Value::Bool(false)
    );

    let out_human = env
        .hanzo()
        .args(["cloud", "network", "status"])
        .output()
        .unwrap();
    assert!(out_human.status.success());
    let stdout = String::from_utf8_lossy(&out_human.stdout);
    assert!(stdout.contains("hanzod not running"), "{stdout}");
    assert!(stdout.contains("hanzo host start"), "{stdout}");

    assert_eq!(
        env.spawn_count(),
        0,
        "read-only `hanzo network status` must NEVER spawn a rogue hanzod"
    );
}

// ---- Lifecycle Case 3: Stale socket detection & safe cleanup ----------------

#[test]
fn case3_stale_socket_detected_and_cleaned_safely_without_spawning() {
    let env = TestEnv::new();
    let sock = env.data_dir.join("hanzod.zap.sock");
    let pid_file = env.data_dir.join("hanzod.pid");

    // Bind a real Unix socket and drop the listener so the path remains on disk
    // and returns ECONNREFUSED — exact simulation of a crashed/SIGKILL'd daemon.
    let listener = UnixListener::bind(&sock).unwrap();
    drop(listener);
    assert!(std::fs::symlink_metadata(&sock).is_ok());
    std::fs::write(&pid_file, "99999999").unwrap();

    let out = env
        .hanzo()
        .args(["cloud", "network", "status", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["running"], Value::Bool(false));
    assert_eq!(json["stale_socket_detected"], Value::Bool(true));
    assert_eq!(json["stale_socket_cleaned"], Value::Bool(true));
    assert_eq!(json["stale_pid"].as_i64(), Some(99_999_999));

    assert!(
        std::fs::symlink_metadata(&sock).is_err(),
        "stale socket must be removed safely"
    );
    assert!(
        !pid_file.exists(),
        "stale dead pidfile must be removed safely"
    );
    assert_eq!(
        env.spawn_count(),
        0,
        "stale socket cleanup during status must NEVER spawn hanzod"
    );
}

#[test]
fn case3b_socket_refusing_connections_with_live_pid_is_not_deleted() {
    let env = TestEnv::new();
    let sock = env.data_dir.join("hanzod.zap.sock");
    let pid_file = env.data_dir.join("hanzod.pid");

    let listener = UnixListener::bind(&sock).unwrap();
    drop(listener);
    // Live PID (our test process) still recorded in hanzod.pid.
    std::fs::write(&pid_file, std::process::id().to_string()).unwrap();

    let out = env
        .hanzo()
        .args(["cloud", "network", "status"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "dead socket with live pid must surface error instead of silently deleting"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("incompatible hanzod runtime"), "{stderr}");
    assert!(stderr.contains("still alive"), "{stderr}");
    assert!(
        std::fs::symlink_metadata(&sock).is_ok(),
        "socket must NOT be deleted while recorded PID is alive"
    );
    assert_eq!(env.spawn_count(), 0);
}

// ---- Lifecycle Case 4: Concurrent `hanzo network status` invocations --------

#[test]
fn case4_concurrent_network_status_reuses_single_daemon_and_handles_stale_race() {
    // 4a: 8 concurrent invocations against a live running daemon
    let env = Arc::new(TestEnv::new());
    let _daemon = MockZapDaemon::start(
        &env.data_dir,
        MockMode::Healthy {
            version: "0.6.2".into(),
            name: "hanzod".into(),
            chain_running: false,
        },
    );
    let expected_pid = std::process::id();
    std::fs::write(env.data_dir.join("hanzod.pid"), expected_pid.to_string()).unwrap();

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let env = env.clone();
            thread::spawn(move || {
                env.hanzo()
                    .args(["cloud", "network", "status", "--json"])
                    .output()
                    .unwrap()
            })
        })
        .collect();

    for h in handles {
        let out = h.join().unwrap();
        assert!(
            out.status.success(),
            "concurrent status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["running"], Value::Bool(true));
        assert_eq!(json["pid"].as_u64(), Some(u64::from(expected_pid)));
        assert_eq!(json["hanzod"]["version"].as_str(), Some("0.6.2"));
    }
    assert_eq!(
        env.spawn_count(),
        0,
        "concurrent status calls must NEVER spawn duplicate hanzod"
    );

    // 4b: 8 concurrent invocations racing on a stale socket cleanup
    let env_stale = Arc::new(TestEnv::new());
    let sock = env_stale.data_dir.join("hanzod.zap.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    drop(listener);
    std::fs::write(env_stale.data_dir.join("hanzod.pid"), "99999998").unwrap();

    let stale_handles: Vec<_> = (0..8)
        .map(|_| {
            let env = env_stale.clone();
            thread::spawn(move || {
                env.hanzo()
                    .args(["cloud", "network", "status", "--json"])
                    .output()
                    .unwrap()
            })
        })
        .collect();

    for h in stale_handles {
        let out = h.join().unwrap();
        assert!(
            out.status.success(),
            "concurrent stale status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["running"], Value::Bool(false));
    }
    assert!(std::fs::symlink_metadata(&sock).is_err());
    assert_eq!(env_stale.spawn_count(), 0);
}

// ---- Lifecycle Case 5: Incompatible runtime / version mismatch errors -------

#[test]
fn case5_incompatible_runtime_and_version_mismatch_surface_clean_errors() {
    // 5a: Unsupported ZAP wire protocol version (v99)
    {
        let env = TestEnv::new();
        let _daemon = MockZapDaemon::start(&env.data_dir, MockMode::BadWireVersion(99));
        let out = env
            .hanzo()
            .args(["cloud", "network", "status"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "bad wire version must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("incompatible hanzod runtime"), "{stderr}");
        assert!(stderr.contains("ZAP frame version 99"), "{stderr}");
        assert_eq!(env.spawn_count(), 0);
    }

    // 5b: Non-ZAP service listening on hanzod.zap.sock (garbage/HTTP bytes)
    {
        let env = TestEnv::new();
        let _daemon = MockZapDaemon::start(&env.data_dir, MockMode::GarbageBytes);
        let out = env
            .hanzo()
            .args(["cloud", "network", "status"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "non-ZAP peer must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("incompatible hanzod runtime"), "{stderr}");
        assert_eq!(env.spawn_count(), 0);
    }

    // 5c: Legacy pre-0.2.6 version reported by daemon
    {
        let env = TestEnv::new();
        let _daemon = MockZapDaemon::start(
            &env.data_dir,
            MockMode::Healthy {
                version: "0.2.5".into(),
                name: "hanzod".into(),
                chain_running: false,
            },
        );
        let out = env
            .hanzo()
            .args(["cloud", "network", "status"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "legacy v0.2.5 daemon must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("0.2.5"), "{stderr}");
        assert!(stderr.contains("minimum supported"), "{stderr}");
        assert_eq!(env.spawn_count(), 0);
    }

    // 5d: Unsupported future major version (v2.0.0)
    {
        let env = TestEnv::new();
        let _daemon = MockZapDaemon::start(
            &env.data_dir,
            MockMode::Healthy {
                version: "2.0.0".into(),
                name: "hanzod".into(),
                chain_running: false,
            },
        );
        let out = env
            .hanzo()
            .args(["cloud", "network", "status"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "major v2.0.0 daemon must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("2.0.0"), "{stderr}");
        assert!(stderr.contains("major version"), "{stderr}");
        assert_eq!(env.spawn_count(), 0);
    }

    // 5e: Wrong service name or missing canonical routes table
    {
        let env = TestEnv::new();
        let _daemon = MockZapDaemon::start(
            &env.data_dir,
            MockMode::Healthy {
                version: "0.6.2".into(),
                name: "other-daemon".into(),
                chain_running: false,
            },
        );
        let out = env
            .hanzo()
            .args(["cloud", "network", "status"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "wrong service name must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("other-daemon"), "{stderr}");
        assert_eq!(env.spawn_count(), 0);
    }

    {
        let env = TestEnv::new();
        let _daemon = MockZapDaemon::start(
            &env.data_dir,
            MockMode::MissingRoutes {
                version: "0.6.2".into(),
            },
        );
        let out = env
            .hanzo()
            .args(["cloud", "network", "status"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "missing routes table must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("routes"), "{stderr}");
        assert_eq!(env.spawn_count(), 0);
    }
}

// ---- Full Lifecycle & 4-Role Separation + Independent Proof Verification ----

#[test]
fn full_node_network_lifecycle_roles_and_independent_proof_verification() {
    let operator = TestEnv::new();
    let verifier = TestEnv::new(); // Separate identity & data dir (no prover private key!)

    let _daemon = MockZapDaemon::start(
        &operator.data_dir,
        MockMode::Healthy {
            version: "0.6.2".into(),
            name: "hanzod".into(),
            chain_running: false,
        },
    );
    std::fs::write(
        operator.data_dir.join("hanzod.pid"),
        std::process::id().to_string(),
    )
    .unwrap();

    // 1. Discover node identity & capabilities
    let disc = operator
        .hanzo()
        .args(["cloud", "discover", "--json"])
        .output()
        .unwrap();
    assert!(disc.status.success());
    let caps: Value = serde_json::from_slice(&disc.stdout).unwrap();
    let node_id = caps["node_id"].as_str().unwrap().to_string();
    assert!(node_id.starts_with("node-"));
    assert_eq!(caps["hanzod_socket_present"], Value::Bool(true));

    // 2. Signed testnet join admission (dry-run; never enrolls remote customers)
    let join = operator
        .hanzo()
        .args([
            "cloud",
            "network",
            "join",
            "testnet",
            "--class",
            "inference",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(join.status.success());
    let join_val: Value = serde_json::from_slice(&join.stdout).unwrap();
    assert_eq!(
        join_val["admission"]["node_id"].as_str(),
        Some(node_id.as_str())
    );
    assert_eq!(join_val["admission"]["network"].as_str(), Some("testnet"));
    assert_eq!(join_val["admission"]["network_id"].as_u64(), Some(36962));
    assert_eq!(join_val["admission"]["chain_id"].as_u64(), Some(36962));

    // 3. Opt-in compute provider registration (explicit consent required)
    let contrib = operator
        .hanzo()
        .args([
            "cloud",
            "contribute",
            "enable",
            "--consent",
            "--network",
            "testnet",
            "--class",
            "inference",
            "--max-cpu-cores",
            "4",
            "--max-gpu-percent",
            "50",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(contrib.status.success());

    // 4. Prover role: generate signed metered compute receipt on testnet
    let receipt_path = operator.data_dir.join("testnet-workload-receipt.json");
    let gen = operator
        .hanzo()
        .args([
            "cloud",
            "prove",
            "generate",
            "--network",
            "testnet",
            "--workload-id",
            "wl-testnet-qual-001",
            "--model",
            "Qwen4-35B-A3B-3bit-text",
            "--input-tokens",
            "128",
            "--output-tokens",
            "256",
            "--compute-ms",
            "840",
            "--out",
            receipt_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(gen.status.success());

    // 5. Status clearly distinguishes all 4 roles:
    //    node_operator=true, compute_provider=true, prover=true, consensus_validator=false
    let status = operator
        .hanzo()
        .args(["cloud", "network", "status", "--json"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let st: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(st["identity"]["node_id"].as_str(), Some(node_id.as_str()));
    assert_eq!(st["roles"]["node_operator"]["active"], Value::Bool(true));
    assert_eq!(st["roles"]["compute_provider"]["active"], Value::Bool(true));
    assert_eq!(st["roles"]["prover"]["active"], Value::Bool(true));
    assert_eq!(st["roles"]["prover"]["total_receipts"].as_u64(), Some(1));
    assert_eq!(
        st["roles"]["consensus_validator"]["active"],
        Value::Bool(false),
        "consensus validator MUST remain inactive unless explicitly opted in"
    );

    // 6. Independent verifier (different HOME / no prover private key!) verifies receipt
    let v1 = verifier
        .hanzo()
        .args([
            "cloud",
            "prove",
            "verify",
            receipt_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        v1.status.success(),
        "independent verifier stderr: {}",
        String::from_utf8_lossy(&v1.stderr)
    );
    let v1_json: Value = serde_json::from_slice(&v1.stdout).unwrap();
    assert_eq!(v1_json["verified"], Value::Bool(true));
    assert_eq!(v1_json["node_id"].as_str(), Some(node_id.as_str()));
    assert_eq!(v1_json["network"].as_str(), Some("testnet"));

    // 7. Replay protection: re-verifying identical receipt on verifier fails
    let v2 = verifier
        .hanzo()
        .args(["cloud", "prove", "verify", receipt_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!v2.status.success(), "replayed receipt must be rejected");
    assert!(String::from_utf8_lossy(&v2.stderr).contains("replay check failed"));

    // 8. Tamper rejection: mutate output_tokens & verify fails fraud check
    let mut tampered: Value =
        serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
    tampered["output_tokens"] = json!(999_999);
    let tampered_path = verifier.data_dir.join("tampered-receipt.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let vt = verifier
        .hanzo()
        .args([
            "cloud",
            "prove",
            "verify",
            tampered_path.to_str().unwrap(),
            "--check-replay=false",
        ])
        .output()
        .unwrap();
    assert!(!vt.status.success(), "tampered receipt must be rejected");
    assert!(String::from_utf8_lossy(&vt.stderr).contains("fraud check failed"));

    // 9. Clean leave & contribution disable
    let disable = operator
        .hanzo()
        .args(["cloud", "contribute", "disable", "--json"])
        .output()
        .unwrap();
    assert!(disable.status.success());
    let leave = operator
        .hanzo()
        .args([
            "cloud",
            "network",
            "leave",
            "testnet",
            "--no-drain",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(leave.status.success());
    let leave_json: Value = serde_json::from_slice(&leave.stdout).unwrap();
    assert_eq!(leave_json["node_id"].as_str(), Some(node_id.as_str()));
    assert_eq!(operator.spawn_count(), 0);
}
