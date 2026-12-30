//! Several `hanzo` processes that need a refresh at the same moment, against the
//! shipped binary and a stand-in IAM that rotates single-use refresh tokens and
//! revokes the family on a replay, as hanzo.ai does. Config and credentials sit
//! under a throwaway `HOME`.

#![cfg(unix)]

use base64::Engine;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod support;

const HANZO: &str = env!("CARGO_BIN_EXE_hanzo");
const PROCESSES: usize = 8;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A token as the stand-in IAM mints it: its own issuer, the principal, the
/// client it was issued to, and when it runs out.
fn jwt(iss: &str, exp: u64, serial: usize) -> String {
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let claims = format!(
        r#"{{"iss":"{iss}","owner":"hanzo","name":"z","sub":"u-1","azp":"hanzo-cli","exp":{exp},"jti":"{serial}"}}"#
    );
    format!(
        "{}.{}.c2ln",
        b64(br#"{"alg":"none","typ":"JWT"}"#),
        b64(claims.as_bytes())
    )
}

#[derive(Default)]
struct Iam {
    /// The refresh token IAM will accept next.
    current: String,
    served: usize,
    replays: usize,
    /// Every refresh token a sign-out revoked (RFC 7009).
    revoked: Vec<String>,
}

/// The stand-in IAM: answers every refresh slowly, so a second process that has
/// not waited for the first is in flight with it.
fn serve(listener: TcpListener, origin: String, iam: Arc<Mutex<Iam>>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { break };
        let (origin, iam) = (origin.clone(), Arc::clone(&iam));
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let form = String::from_utf8_lossy(&body).into_owned();
            if form.contains("token_type_hint=refresh_token") {
                // A revocation kills the whole family: nothing refreshes after it.
                let token = form
                    .split('&')
                    .find_map(|p| p.strip_prefix("token="))
                    .unwrap_or_default()
                    .to_string();
                let mut iam = iam.lock().unwrap();
                iam.revoked.push(token);
                iam.current = String::new();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
                );
                return;
            }
            let Some(presented) = form
                .split('&')
                .find_map(|p| p.strip_prefix("refresh_token="))
            else {
                // Anything else a command asks of IAM is not a refresh.
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                return;
            };
            let presented = presented.to_string();
            std::thread::sleep(Duration::from_millis(500));
            let answer = {
                let mut iam = iam.lock().unwrap();
                if presented == iam.current {
                    iam.served += 1;
                    iam.current = format!("rt-{}", iam.served);
                    let next = (jwt(&origin, now() + 3600, iam.served), iam.current.clone());
                    Some(next)
                } else {
                    iam.replays += 1;
                    None
                }
            };
            let (status, payload) = match answer {
                Some((access, refresh)) => (
                    "200 OK",
                    format!(
                        r#"{{"access_token":"{access}","token_type":"Bearer","refresh_token":"{refresh}"}}"#
                    ),
                ),
                None => (
                    "400 Bad Request",
                    r#"{"error":"invalid_grant"}"#.to_string(),
                ),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                payload.len()
            );
        });
    }
}

struct Home {
    dir: tempfile::TempDir,
    /// Previous process-global env values restored on drop when `Home::new()` mutated them.
    saved_env: Option<(
        Option<std::ffi::OsString>,
        Option<std::ffi::OsString>,
        Option<std::ffi::OsString>,
    )>,
}

impl Home {
    /// A throwaway HOME + `HANZO_HOME` backed by a fresh `tempfile::TempDir`,
    /// taken by this process as well as by every `hanzo` it starts. Call it
    /// under `ALONE`: it sets this process's environment and restores it on drop.
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("hanzo-refresh-")
            .tempdir()
            .expect("create isolated TempDir");
        let hanzo_home = dir.path().join(".hanzo");
        std::fs::create_dir_all(&hanzo_home).unwrap();
        let prev_home = std::env::var_os("HOME");
        let prev_hanzo_home = std::env::var_os("HANZO_HOME");
        let prev_hanzo_data = std::env::var_os("HANZO_DATA_DIR");
        std::env::set_var("HOME", dir.path());
        std::env::set_var("HANZO_HOME", &hanzo_home);
        std::env::remove_var("HANZO_DATA_DIR");
        std::env::remove_var("XDG_CONFIG_HOME");
        std::env::remove_var("XDG_DATA_HOME");
        Self {
            dir,
            saved_env: Some((prev_home, prev_hanzo_home, prev_hanzo_data)),
        }
    }

    /// A throwaway HOME + `HANZO_HOME` backed by a fresh `tempfile::TempDir`
    /// without mutating this process's environment (for tests that only spawn
    /// child `hanzo` processes).
    fn isolated(prefix: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .expect("create isolated TempDir");
        std::fs::create_dir_all(dir.path().join(".hanzo")).unwrap();
        Self {
            dir,
            saved_env: None,
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn hanzo_home(&self) -> PathBuf {
        self.dir.path().join(".hanzo")
    }

    /// The credential store the binary under test writes, resolved by the
    /// product's own resolver against the same environment the binary sees. The
    /// path is the platform's data dir, so it is not spelled out here:
    /// `~/.local/share` on Linux and `~/Library/Application Support` on macOS
    /// (hanzoai/cli#70).
    fn credentials(&self) -> PathBuf {
        let store = hanzo_identity::token::FileVault::resolve().unwrap();
        assert!(
            store.path().starts_with(self.path()),
            "the store resolved outside the throwaway HOME: {}",
            store.path().display()
        );
        store.path().to_path_buf()
    }

    fn hanzo(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(HANZO);
        cmd.env("HOME", self.path())
            .env("HANZO_HOME", self.hanzo_home())
            // `make test` sets it, and a hermetic run never tells IAM about a
            // sign-out. The issuer here is this file's own stand-in.
            .env_remove("HANZO_HERMETIC_TEST")
            .env_remove("HANZO_DATA_DIR")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env("NO_COLOR", "1")
            .env("HANZO_NO_ANIMATION", "1")
            .env(support::LOOPBACK.0, support::LOOPBACK.1);
        cmd
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // A command here may have started `hanzod`; it ends with the HOME it runs in.
        support::reap(self.path());
        if let Some((prev_home, prev_hanzo_home, prev_hanzo_data)) = self.saved_env.take() {
            match prev_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match prev_hanzo_home {
                Some(v) => std::env::set_var("HANZO_HOME", v),
                None => std::env::remove_var("HANZO_HOME"),
            }
            match prev_hanzo_data {
                Some(v) => std::env::set_var("HANZO_DATA_DIR", v),
                None => std::env::remove_var("HANZO_DATA_DIR"),
            }
        }
    }
}

/// A throwaway HOME, the stand-in IAM and a way to run `hanzo` under that HOME.
struct Rig {
    home: Home,
    origin: String,
    iam: Arc<Mutex<Iam>>,
    /// One rig at a time: each takes this process's `HOME`.
    _alone: std::sync::MutexGuard<'static, ()>,
}

static ALONE: Mutex<()> = Mutex::new(());

impl Rig {
    fn new() -> Self {
        let alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
        let home = Home::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let iam = Arc::new(Mutex::new(Iam {
            current: "rt-0".into(),
            ..Iam::default()
        }));
        {
            let (origin, iam) = (origin.clone(), Arc::clone(&iam));
            std::thread::spawn(move || serve(listener, origin, iam));
        }
        Self {
            home,
            origin,
            iam,
            _alone: alone,
        }
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> std::process::Output {
        let mut cmd = self.home.hanzo();
        cmd.args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(s) = stdin {
            child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    /// Signed in against the stand-in with an access token that runs out at
    /// `exp`, then given the refresh token a sign-in through the browser leaves
    /// beside it.
    fn sign_in(&self, exp: u64) {
        let name = "refresh-race";
        let added = self.run(
            &[
                "cloud",
                "network",
                "add",
                name,
                "--network-id",
                "1337",
                "--chain-id",
                "1337",
                "--rpc",
                "http://127.0.0.1:1",
                "--api",
                "http://127.0.0.1:1",
                "--iam",
                &self.origin,
            ],
            None,
        );
        assert!(
            added.status.success(),
            "{}",
            String::from_utf8_lossy(&added.stderr)
        );
        assert!(self
            .run(&["cloud", "network", "use", name], None)
            .status
            .success());
        let access = jwt(&self.origin, exp, 0);
        let signed = self.run(
            &["auth", "login", "--provider", "hanzo", "--token", "-"],
            Some(&format!("{access}\n")),
        );
        assert!(
            signed.status.success(),
            "{}",
            String::from_utf8_lossy(&signed.stderr)
        );
        let credentials = self.home.credentials();
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&std::fs::read(&credentials).unwrap()).unwrap();
        for value in map.values_mut() {
            let mut held: serde_json::Value =
                serde_json::from_str(value.as_str().unwrap()).unwrap();
            held["refresh_token"] = "rt-0".into();
            *value = serde_json::Value::String(held.to_string());
        }
        std::fs::write(&credentials, serde_json::to_vec(&map).unwrap()).unwrap();
    }

    /// `auth list --json`, as the tools that read the one store read it.
    fn listed(&self) -> serde_json::Value {
        let out = self.run(&["auth", "list", "--json"], None);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

/// N processes whose access token has run out all ask for one: IAM is asked once,
/// and every one of them gets the fresh credential.
#[test]
fn processes_that_need_a_refresh_at_once_spend_the_refresh_token_once() {
    let rig = Rig::new();
    rig.sign_in(now() - 3600);
    assert_eq!(
        rig.listed()[0]["live"],
        true,
        "an expired token with a refresh token is signed in"
    );

    let outputs: Vec<_> = std::thread::scope(|s| {
        let spawned: Vec<_> = (0..PROCESSES)
            .map(|_| s.spawn(|| rig.run(&["auth", "token"], None)))
            .collect();
        spawned.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let iam = rig.iam.lock().unwrap();
    assert_eq!(
        (iam.served, iam.replays),
        (1, 0),
        "IAM was asked {} times and saw {} replays",
        iam.served,
        iam.replays
    );
    let mut tokens = std::collections::BTreeSet::new();
    for out in &outputs {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        tokens.insert(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    assert_eq!(
        tokens.len(),
        1,
        "the processes were handed {} different credentials",
        tokens.len()
    );
    let payload = tokens
        .iter()
        .next()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap()
        .to_string();
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    assert!(
        String::from_utf8_lossy(&claims).contains(r#""jti":"1""#),
        "not the refreshed credential"
    );
}

/// Signing out in one process signs out every other: IAM is told to end the
/// session, the store holds nothing, and no process is handed a credential
/// afterwards, nor can one refresh the old one.
#[test]
fn a_sign_out_in_one_process_ends_the_session_for_all() {
    let rig = Rig::new();
    rig.sign_in(now() + 3600);
    let rows = rig.listed();
    assert_eq!(rows[0]["key"], "hanzo/z");
    assert_eq!(rows[0]["live"], true);
    let token = rig.run(&["auth", "token"], None);
    assert!(
        token.status.success(),
        "{}",
        String::from_utf8_lossy(&token.stderr)
    );

    let out = rig.run(&["auth", "logout"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(
        rig.iam.lock().unwrap().revoked,
        ["rt-0"],
        "IAM was not told to end the session"
    );
    let held = std::fs::read_to_string(rig.home.credentials()).unwrap_or_default();
    assert!(!held.contains("rt-0"), "the refresh token is still on disk");
    assert_eq!(
        rig.listed(),
        serde_json::json!([]),
        "an identity survived the sign-out"
    );
    let outputs: Vec<_> = std::thread::scope(|s| {
        let spawned: Vec<_> = (0..PROCESSES)
            .map(|_| s.spawn(|| rig.run(&["auth", "token"], None)))
            .collect();
        spawned.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for out in &outputs {
        assert!(
            !out.status.success(),
            "a process was handed a credential after the sign-out"
        );
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("not signed in"), "{said}");
        assert!(
            out.stdout.is_empty(),
            "a token was printed after the sign-out"
        );
    }
    let iam = rig.iam.lock().unwrap();
    assert_eq!(
        (iam.served, iam.replays),
        (0, 0),
        "nothing refreshed after the sign-out"
    );
}

/// A session IAM ended (the refresh token is revoked elsewhere) is `signed out —
/// sign in` and the command that signs that identity in, never IAM's body.
#[test]
fn a_session_iam_ended_reads_as_signed_out_not_as_iams_body() {
    let rig = Rig::new();
    rig.sign_in(now() - 3600);
    rig.iam.lock().unwrap().current = "revoked-elsewhere".into();

    let out = rig.run(&["auth", "token"], None);
    assert!(
        !out.status.success(),
        "a token was handed out after the session ended"
    );
    assert!(out.stdout.is_empty());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("signed out — sign in (hanzo/z): hanzo auth login --account hanzo/z"),
        "{said}"
    );
    for raw in ["invalid_grant", "400", "Bad Request"] {
        assert!(!said.contains(raw), "{raw} leaked: {said}");
    }
    // What the refresh learned is the store's, so every reader sees the identity out.
    assert_eq!(
        rig.listed()[0]["live"],
        false,
        "an ended session still lists as signed in"
    );
}

/// A stand-in API that answers every request `200 {}` (or `403` when path ends
/// in `/deny`) and hands each one's request line and body to the test. `serve`
/// is the IAM and only answers a refresh, so it cannot do this.
fn record(listener: TcpListener, seen: std::sync::mpsc::Sender<(String, String)>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { break };
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        let _ = reader.read_line(&mut request_line);
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0; length];
        let _ = reader.read_exact(&mut body);
        let req_trimmed = request_line.trim().to_string();
        let deny = req_trimmed.contains("/secrets/DENY ");
        let _ = seen.send((req_trimmed, String::from_utf8_lossy(&body).into_owned()));
        let (status, payload) = if deny {
            ("403 Forbidden", r#"{"error":"forbidden"}"#)
        } else {
            ("200 OK", "{}")
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
            payload.len()
        );
    }
}

/// The value of a stored secret travels from standard input to the request body,
/// against the shipped binary: it is piped, never an argument, and the server
/// receives `{"value":"s"}`. The API is reached through `HTTP_PROXY` because a
/// loopback API origin would start a local host instead.
#[test]
fn a_piped_secret_value_reaches_the_request_body() {
    // A fresh TempDir HOME + HANZO_HOME of its own, created without touching
    // this process's environment or the developer's real ~/.hanzo/config.toml.
    let home = Home::isolated("hanzo-secret-");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || record(listener, tx));

    let run = |args: &[&str], stdin: &str| {
        let mut child = home
            .hanzo()
            .args(args)
            .env("HTTP_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env_remove("HANZO_API_KEY")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let added = run(
        &[
            "cloud",
            "network",
            "add",
            "secret-store",
            "--network-id",
            "1337",
            "--chain-id",
            "1337",
            "--rpc",
            "http://127.0.0.1:1",
            "--api",
            "http://api.secret-store.test",
            "--iam",
            "http://127.0.0.1:1",
        ],
        "",
    );
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    assert!(run(&["cloud", "network", "use", "secret-store"], "")
        .status
        .success());
    let token = jwt("http://127.0.0.1:1", now() + 3600, 0);
    let signed = run(
        &["auth", "login", "--provider", "hanzo", "--token", "-"],
        &format!("{token}\n"),
    );
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );

    let stored = run(&["cloud", "environment", "secrets", "set", "r", "N"], "s\n");
    assert!(
        stored.status.success(),
        "{}",
        String::from_utf8_lossy(&stored.stderr)
    );
    // The IAM the network names is reached through the same stand-in, so other
    // calls arrive too: the one under test is the PUT.
    let (line, body) = std::iter::from_fn(|| rx.recv_timeout(Duration::from_secs(10)).ok())
        .find(|(line, _)| line.starts_with("PUT "))
        .expect("the API received the PUT");
    assert!(
        line.starts_with("PUT http://api.secret-store.test/v1/environment/r/secrets/N "),
        "{line}"
    );
    assert_eq!(body, r#"{"value":"s"}"#);

    // Even when the server refuses with 403, the piped secret never leaks into stdout or stderr.
    let secret_marker = "super-secret-never-echo-99";
    let denied = run(
        &["cloud", "environment", "secrets", "set", "r", "DENY"],
        &format!("{secret_marker}\n"),
    );
    assert!(!denied.status.success());
    let out_text = String::from_utf8_lossy(&denied.stdout);
    let err_text = String::from_utf8_lossy(&denied.stderr);
    assert!(
        !out_text.contains(secret_marker),
        "secret leaked to stdout: {out_text}"
    );
    assert!(
        !err_text.contains(secret_marker),
        "secret leaked to stderr: {err_text}"
    );
    // Config must have been written strictly inside our isolated TempDir HANZO_HOME.
    let isolated_cfg = std::fs::read_to_string(home.hanzo_home().join("config.toml")).unwrap();
    assert!(
        isolated_cfg.contains("secret-store"),
        "expected secret-store network inside isolated HANZO_HOME config: {isolated_cfg}"
    );
}

/// Regression invariant: `refresh-race` and `secret-store` network operations MUST
/// always bind `HANZO_HOME` to a fresh `TempDir` and NEVER mutate an outer/developer
/// `HANZO_HOME/config.toml` even when `HANZO_HOME` is pre-set in the parent environment.
#[test]
fn refresh_race_and_secret_store_never_pollute_outer_hanzo_config() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    let outer = tempfile::Builder::new()
        .prefix("hanzo-outer-sentinel-")
        .tempdir()
        .unwrap();
    let sentinel_cfg_path = outer.path().join("config.toml");
    let sentinel_content = "[network]\nactive = \"mainnet\"\n";
    std::fs::write(&sentinel_cfg_path, sentinel_content).unwrap();

    let prev_hanzo_home = std::env::var_os("HANZO_HOME");
    std::env::set_var("HANZO_HOME", outer.path());

    // Spawn both refresh-race and secret-store style network mutations under Home::isolated.
    for net in ["refresh-race", "secret-store"] {
        let home = Home::isolated("hanzo-isolation-check-");
        let added = home
            .hanzo()
            .args([
                "cloud",
                "network",
                "add",
                net,
                "--network-id",
                "1337",
                "--chain-id",
                "1337",
                "--rpc",
                "http://127.0.0.1:1",
                "--api",
                "http://127.0.0.1:1",
                "--iam",
                "http://127.0.0.1:1",
            ])
            .output()
            .unwrap();
        assert!(
            added.status.success(),
            "network add {net} failed: {}",
            String::from_utf8_lossy(&added.stderr)
        );
        let used = home
            .hanzo()
            .args(["cloud", "network", "use", net])
            .output()
            .unwrap();
        assert!(used.status.success());

        let isolated_cfg =
            std::fs::read_to_string(home.hanzo_home().join("config.toml")).unwrap();
        assert!(
            isolated_cfg.contains(net),
            "expected {net} inside isolated TempDir config"
        );
    }

    // Restore parent env before asserting sentinel integrity.
    match prev_hanzo_home {
        Some(v) => std::env::set_var("HANZO_HOME", v),
        None => std::env::remove_var("HANZO_HOME"),
    }

    let after = std::fs::read_to_string(&sentinel_cfg_path).unwrap();
    assert_eq!(
        after, sentinel_content,
        "outer HANZO_HOME/config.toml was polluted by test!"
    );
}
