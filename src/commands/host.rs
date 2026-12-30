//! `hanzo host` — the LOCAL cloud, so every cloud command works with no server.
//!
//! The local cloud is served by `hanzod`, the one daemon per machine (HIP-1330),
//! which starts the cloud host as its own child on the first request and stops
//! it when idle. This module is a CLIENT of that daemon: every cloud call
//! resolves WHERE through [`origin`], and when the active network points at
//! loopback that resolution guarantees `hanzod` is answering on its ZAP socket,
//! starting it if it is not. Nothing here launches or supervises the host.
//!
//! WHY a unix socket, and WHY ZAP: the daemon serves the SAME routes on two wires
//! — ZAP, the fleet's primary transport, and a loopback HTTP view for third
//! parties who cannot speak it. The CLI is first party, so locally it speaks ZAP
//! ([`crate::zap`]) over the daemon's socket in the user's own state directory
//! (mode 0600): no HTTP grammar, no second serialization, no port. Windows has no
//! unix socket to speak it over, so there the payload is the loopback base URL.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use colored::*;
use hanzo_client::Method;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::commands::network;
use crate::config::Config;

/// Default loopback HTTP address served by `hanzod` (overrideable via `hanzod.json`).
pub(crate) const HANZOD_HTTP_ADDR: &str = "127.0.0.1:3690";

/// Minimum unified `hanzod` version compatible with this CLI (pre-0.2.6 was the
/// legacy standalone L1 validator binary).
const MIN_COMPATIBLE_HANZOD_VERSION: (u64, u64, u64) = (0, 2, 6);

/// Highest `hanzod` major version compatible with this CLI's v1 API / ZAP client.
const MAX_COMPATIBLE_HANZOD_MAJOR: u64 = 1;

/// How long a freshly started daemon gets to answer `/healthz`.
const READY_TIMEOUT: Duration = Duration::from_secs(10);

/// How long hanzod gets to drain its children on SIGTERM.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

/// How long to wait on a single `/healthz` probe. Generous enough that a busy
/// local daemon does not trigger a false negative or duplicate spawn.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Number of trailing non-empty lines from `hanzod.log` included in startup errors.
const LOG_TAIL_LINES: usize = 8;

/// Where a cloud call goes, and over which wire.
pub enum Origin {
    /// THE LOCAL HOST — which is the fact every rule below actually asks about,
    /// so it is one variant and the wire is its payload, not a second variant.
    ///
    /// On unix that payload is the host's ZAP socket: ZAP is the fleet's PRIMARY
    /// transport and the CLI is first party, so locally it speaks the native wire —
    /// the HTTP view the host also serves exists for third parties, and we are not
    /// one. Windows has no unix socket to speak it over, so there the payload is
    /// the loopback base URL and the SAME host answers the SAME routes over that
    /// HTTP view. The wire differs; the peer does not.
    #[cfg(unix)]
    Local(PathBuf),
    #[cfg(not(unix))]
    Local(String),
    /// A configured Pure-PQ ZAP endpoint (`HANZO_ZAP_ENDPOINT`, `HANZO_ZAP_URL`,
    /// or network `zap`), spoken natively over TLS 1.3 or loopback Binary ZAP WebSocket.
    Zap(crate::zap::ZapEndpoint),
    /// A published `api.*` origin over HTTPS (or `/v1/ws` Binary ZAP WebSocket).
    Http(String),
}

/// The ONE origin resolver for every cloud call. Prefers a configured ZAP endpoint
/// when present; otherwise resolves loopback networks to the local `hanzod` ZAP host
/// and published networks to HTTPS.
pub async fn origin(cfg: &Config) -> Result<Origin> {
    let net = network::active(cfg);
    if let Some(ep) = crate::zap::configured_endpoint_for_network(&net)? {
        return Ok(Origin::Zap(ep));
    }
    let api = net.api.trim_end_matches('/').to_string();
    match loopback_addr(&api) {
        Some(addr) => {
            ensure(&addr).await?;
            local_wire(&addr)
        }
        None => Ok(Origin::Http(api)),
    }
}

/// How the local host is reached on this platform — the ONE place the two wires
/// diverge, so nothing downstream has to know which it got.
#[cfg(unix)]
fn local_wire(_addr: &str) -> Result<Origin> {
    Ok(Origin::Local(zap_socket()?))
}

#[cfg(not(unix))]
fn local_wire(addr: &str) -> Result<Origin> {
    Ok(Origin::Local(format!("http://{addr}")))
}

/// The daemon's ZAP socket, `~/.hanzo/node/hanzod.zap.sock` (or `$HANZO_DATA_DIR/hanzod.zap.sock`),
/// with safe legacy read fallback to `~/.local/share/hanzo/hanzod.zap.sock`.
/// Read-only path calculation — never creates directories as a side effect.
#[cfg(unix)]
pub fn zap_socket() -> Result<PathBuf> {
    Ok(crate::paths::resolve_existing_node_file("hanzod.zap.sock"))
}

/// The daemon's pidfile path (`~/.hanzo/node/hanzod.pid`, with safe legacy fallback). Read-only.
pub(crate) fn pid_path() -> Result<PathBuf> {
    Ok(crate::paths::resolve_existing_node_file("hanzod.pid"))
}

/// Effective loopback HTTP address for `hanzod` (reads `http_addr` from
/// `~/.hanzo/node/hanzod.json` or legacy `~/.local/share/hanzo/hanzod.json`).
pub(crate) fn http_addr() -> String {
    let path = crate::paths::resolve_existing_node_file("hanzod.json");
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| {
            v.get("http_addr")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| HANZOD_HTTP_ADDR.to_string())
}

/// Effective loopback Binary ZAP WebSocket address (`host:port`) for `hanzod`
/// on non-Unix platforms (reads `zap_ws_addr` or `http_addr` from
/// `hanzod.json`, defaulting to `HANZOD_HTTP_ADDR`).
#[cfg(not(unix))]
pub(crate) fn zap_ws_addr() -> String {
    let path = crate::paths::resolve_existing_node_file("hanzod.json");
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| {
            v.get("zap_ws_addr")
                .or_else(|| v.get("http_addr"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| HANZOD_HTTP_ADDR.to_string())
}

/// True when running under `HANZO_HERMETIC_TEST=1` without an explicit
/// `HANZO_DATA_DIR` override (so unit/integration tests without a mock daemon
/// stay isolated from the host machine's real `hanzod`).
pub(crate) fn hermetic_isolated() -> bool {
    crate::commands::lifecycle::client::hermetic_test_mode()
        && std::env::var_os("HANZO_DATA_DIR").is_none()
}

/// Outcome of a read-only attachment probe against the local `hanzod` runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DaemonProbe {
    /// A compatible `hanzod` is actively answering `/healthz`.
    Running {
        pid: Option<i32>,
        socket: Option<PathBuf>,
        http_addr: String,
    },
    /// No socket and no live daemon PID exist.
    NotRunning {
        socket: Option<PathBuf>,
        http_addr: String,
    },
    /// A leftover socket file exists on disk whose listener refused connections
    /// and whose recorded PID (if any) is not alive.
    #[cfg_attr(not(unix), allow(dead_code))]
    StaleSocket {
        socket: PathBuf,
        pid_file: Option<PathBuf>,
        stale_pid: Option<i32>,
    },
    /// A listener or recorded live PID exists, but it is unresponsive, refused
    /// connections despite a live PID, or speaks an incompatible wire/protocol.
    Incompatible {
        pid: Option<i32>,
        socket: Option<PathBuf>,
        reason: String,
    },
}

fn read_pid_from_file(path: &Path) -> Option<i32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(unix)]
fn error_has_io_kind(err: &anyhow::Error, kinds: &[ErrorKind]) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| kinds.contains(&io.kind()))
    })
}

/// Read-only probe against `hanzod` in the active data directory. Never spawns
/// a daemon and never mutates files on disk.
pub(crate) async fn probe_daemon(addr: &str) -> DaemonProbe {
    let effective_addr = if addr.trim().is_empty() {
        http_addr()
    } else {
        addr.to_string()
    };
    if hermetic_isolated() {
        return DaemonProbe::NotRunning {
            #[cfg(unix)]
            socket: zap_socket().ok(),
            #[cfg(not(unix))]
            socket: None,
            http_addr: effective_addr,
        };
    }
    let Ok(dir) = data_dir_path() else {
        return DaemonProbe::NotRunning {
            socket: None,
            http_addr: effective_addr,
        };
    };
    probe_daemon_in(&dir, &effective_addr).await
}

/// Probe a `hanzod` instance rooted in `dir` (read-only; never spawns or mutates).
pub(crate) async fn probe_daemon_in(dir: &Path, addr: &str) -> DaemonProbe {
    let pid_file = dir.join("hanzod.pid");
    let raw_pid = read_pid_from_file(&pid_file);
    let live_pid = raw_pid.filter(|&p| alive(p));

    #[cfg(unix)]
    {
        let sock = dir.join("hanzod.zap.sock");
        let sock_exists = std::fs::symlink_metadata(&sock).is_ok();
        if !sock_exists {
            if let Some(pid) = live_pid {
                return DaemonProbe::Incompatible {
                    pid: Some(pid),
                    socket: Some(sock.clone()),
                    reason: format!(
                        "recorded hanzod pid {pid} is alive, but its ZAP socket {} is missing",
                        sock.display()
                    ),
                };
            }
            return DaemonProbe::NotRunning {
                socket: Some(sock),
                http_addr: addr.to_string(),
            };
        }

        let probe = crate::zap::send(&sock, &Method::GET, "/healthz", "", None);
        match tokio::time::timeout(PROBE_TIMEOUT, probe).await {
            Ok(Ok(reply)) if (200..300).contains(&reply.status) => {
                // Verify the health reply is JSON/null (not an HTML error page or
                // non-hanzod service answering over ZAP).
                let ok_shape = matches!(reply.body, Value::Object(_) | Value::Null);
                if !ok_shape {
                    return DaemonProbe::Incompatible {
                        pid: live_pid,
                        socket: Some(sock.clone()),
                        reason: format!(
                            "peer at {} returned unexpected /healthz payload: {}",
                            sock.display(),
                            reply.body
                        ),
                    };
                }
                DaemonProbe::Running {
                    pid: live_pid,
                    socket: Some(sock),
                    http_addr: addr.to_string(),
                }
            }
            Ok(Ok(reply)) => DaemonProbe::Incompatible {
                pid: live_pid,
                socket: Some(sock.clone()),
                reason: format!(
                    "peer at {} answered /healthz with HTTP {} ({})",
                    sock.display(),
                    reply.status,
                    reply.body
                ),
            },
            Ok(Err(err)) => {
                // `ConnectionRefused` / `NotFound` / `AddrNotAvailable` on connect
                // means no listener owns the socket path.
                let is_dead_socket = error_has_io_kind(
                    &err,
                    &[
                        ErrorKind::ConnectionRefused,
                        ErrorKind::NotFound,
                        ErrorKind::AddrNotAvailable,
                    ],
                ) && err
                    .to_string()
                    .contains("connecting to the local cloud host");
                if is_dead_socket {
                    if let Some(pid) = live_pid {
                        return DaemonProbe::Incompatible {
                            pid: Some(pid),
                            socket: Some(sock.clone()),
                            reason: format!(
                                "socket {} refused connections while recorded hanzod pid {pid} is still alive",
                                sock.display()
                            ),
                        };
                    }
                    return DaemonProbe::StaleSocket {
                        socket: sock,
                        pid_file: pid_file.exists().then_some(pid_file),
                        stale_pid: raw_pid,
                    };
                }
                // Connected to a live listener, but wire framing / ZAP version /
                // permissions failed -> incompatible runtime (never treat as absent
                // and never spawn a duplicate).
                DaemonProbe::Incompatible {
                    pid: live_pid,
                    socket: Some(sock.clone()),
                    reason: format!("incompatible runtime on {}: {err:#}", sock.display()),
                }
            }
            Err(_) => DaemonProbe::Incompatible {
                pid: live_pid,
                socket: Some(sock.clone()),
                reason: format!(
                    "peer on {} accepted connections but did not answer /healthz within {}ms",
                    sock.display(),
                    PROBE_TIMEOUT.as_millis()
                ),
            },
        }
    }

    #[cfg(not(unix))]
    {
        let probe = crate::zap::send_ws_addr(addr, &Method::GET, "/healthz", "", None, None);
        match tokio::time::timeout(PROBE_TIMEOUT, probe).await {
            Ok(Ok(reply)) if (200..300).contains(&reply.status) => DaemonProbe::Running {
                pid: live_pid,
                socket: None,
                http_addr: addr.to_string(),
            },
            Ok(Ok(reply)) => DaemonProbe::Incompatible {
                pid: live_pid,
                socket: None,
                reason: format!(
                    "peer at ws://{addr}/v1/ws answered /healthz with status {}",
                    reply.status
                ),
            },
            Ok(Err(_)) => {
                if let Some(pid) = live_pid {
                    DaemonProbe::Incompatible {
                        pid: Some(pid),
                        socket: None,
                        reason: format!(
                            "recorded hanzod pid {pid} is alive, but ws://{addr}/v1/ws is unreachable"
                        ),
                    }
                } else {
                    DaemonProbe::NotRunning {
                        socket: None,
                        http_addr: addr.to_string(),
                    }
                }
            }
            Err(_) => DaemonProbe::Incompatible {
                pid: live_pid,
                socket: None,
                reason: format!(
                    "peer at http://{addr} did not answer /healthz within {}ms",
                    PROBE_TIMEOUT.as_millis()
                ),
            },
        }
    }
}

/// Safely remove a stale Unix socket (and optional stale pidfile) under an
/// advisory cross-process lock, re-checking inside the lock that no live daemon
/// bound the socket or owns the pidfile concurrently.
///
/// Returns `Ok(true)` if the stale socket was removed (or already removed by a
/// sibling cleaner), `Ok(false)` if a live daemon now owns the socket/pidfile.
#[cfg(unix)]
pub(crate) fn cleanup_stale_socket(socket: &Path, pid_file: Option<&Path>) -> Result<bool> {
    let _guard = crate::config::Lock::acquire(socket)?;
    if let Some(pf) = pid_file {
        if read_pid_from_file(pf).is_some_and(alive) {
            return Ok(false);
        }
    }
    if std::os::unix::net::UnixStream::connect(socket).is_ok() {
        return Ok(false);
    }
    match std::fs::remove_file(socket) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("removing stale socket {}", socket.display()));
        }
    }
    if let Some(pf) = pid_file {
        if !read_pid_from_file(pf).is_some_and(alive) {
            match std::fs::remove_file(pf) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(_) => {}
            }
        }
    }
    Ok(true)
}

/// Parse `<major>.<minor>.<patch>` from a version string (with optional leading `v`
/// and optional pre-release/build suffix).
pub(crate) fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let ver = raw.trim().trim_start_matches('v');
    let mut nums = ver.splitn(3, '.');
    let major = nums.next()?.parse().ok()?;
    let minor = nums.next()?.parse().ok()?;
    let patch = nums
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

/// Validate the metadata returned by `GET /v1/node` (or `/v1/hanzod`) so an
/// incompatible daemon, legacy validator, or unsupported major version is
/// surfaced cleanly instead of silently misbehaving.
pub(crate) fn validate_daemon_info(info: &Value) -> Result<()> {
    let obj = info.as_object().ok_or_else(|| {
        anyhow!("incompatible hanzod runtime: /v1/node returned non-object payload")
    })?;
    if let Some(name) = obj.get("name").and_then(Value::as_str) {
        if name != "hanzod" {
            bail!(
                "incompatible runtime attached on hanzod socket: expected service `hanzod`, got `{name}`"
            );
        }
    }
    if let Some(api_ver) = obj.get("api_version").and_then(Value::as_str) {
        if api_ver != "1" {
            bail!("incompatible hanzod API version `{api_ver}` (this CLI requires API v1)");
        }
    }
    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("incompatible hanzod runtime: daemon did not report a version on /v1/node")
        })?;
    let parsed = parse_semver(version)
        .ok_or_else(|| anyhow!("incompatible hanzod runtime: unrecognized version `{version}`"))?;
    if parsed < MIN_COMPATIBLE_HANZOD_VERSION {
        bail!(
            "incompatible hanzod runtime version `{version}` (minimum supported is {}.{}.{}; \
             run `hanzo upgrade hanzod`)",
            MIN_COMPATIBLE_HANZOD_VERSION.0,
            MIN_COMPATIBLE_HANZOD_VERSION.1,
            MIN_COMPATIBLE_HANZOD_VERSION.2
        );
    }
    if parsed.0 > MAX_COMPATIBLE_HANZOD_MAJOR {
        bail!(
            "incompatible hanzod runtime version `{version}` (major version {} exceeds \
             supported major <= {}; upgrade `hanzo` CLI with `hanzo upgrade`)",
            parsed.0,
            MAX_COMPATIBLE_HANZOD_MAJOR
        );
    }
    if !obj.get("routes").is_some_and(Value::is_array) {
        bail!(
            "incompatible hanzod runtime v{version}: missing canonical `routes` table on /v1/node"
        );
    }
    Ok(())
}

/// The `host:port` to bind when `origin` is loopback, else `None`. The host binds
/// `tcp4`, so this always names the v4 loopback whatever spelling the URL used.
fn loopback_addr(origin: &str) -> Option<String> {
    let url = reqwest::Url::parse(origin).ok()?;
    // An IPv6 host arrives spelled with its brackets, which is not what parses as
    // an address. Everything loopback answers here — all of 127.0.0.0/8 and ::1 —
    // so the test is the address's own, not a list of spellings.
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    local.then(|| format!("127.0.0.1:{}", url.port_or_known_default().unwrap_or(80)))
}

/// True when a host answers `/healthz`. Liveness is the HOST's own route — it
/// answers while every plugin is still cold — so this asks whether the router is
/// up, never whether any subsystem is.
pub(crate) async fn healthy(addr: &str) -> bool {
    matches!(probe_daemon(addr).await, DaemonProbe::Running { .. })
}

/// On managed Linux hosts systemd owns startup, including during a restart.
/// A private or temporary HOME cannot see the service user's socket.
#[cfg(target_os = "linux")]
fn check_startup(systemd: &Path, unit: &Path) -> Result<()> {
    if systemd.is_dir() && unit.is_file() {
        bail!(
            "{} manages hanzod on this host. Its local socket is unavailable to this session.",
            crate::commands::daemon::SYSTEMD_SERVICE_NAME
        );
    }
    Ok(())
}

/// Reuse a running daemon, or start one under a cross-process single-flight
/// lock and wait for it to answer. Never double-starts when a daemon is already
/// serving, starting concurrently, or incompatible.
pub(crate) async fn ensure(addr: &str) -> Result<()> {
    match probe_daemon(addr).await {
        DaemonProbe::Running { .. } => return Ok(()),
        DaemonProbe::Incompatible { reason, .. } => {
            bail!(
                "incompatible hanzod runtime: {reason}\n\
                 Inspect with `hanzo network status` or restart cleanly with `hanzo host stop && hanzo host start`."
            );
        }
        DaemonProbe::NotRunning { .. } | DaemonProbe::StaleSocket { .. } => {}
    }

    #[cfg(target_os = "linux")]
    check_startup(
        Path::new("/run/systemd/system"),
        Path::new(crate::commands::daemon::SYSTEMD_UNIT_PATH),
    )?;

    // Serialize daemon startup across concurrent CLI invocations so two callers
    // never race to spawn duplicate `hanzod` processes.
    let lock_target = data_dir()?.join("hanzod.start");
    let _lock = tokio::task::spawn_blocking(move || crate::config::Lock::acquire(&lock_target))
        .await
        .context("joining hanzod startup lock task")??;

    // Double-check after acquiring the lock: a sibling process may have started
    // `hanzod` while we waited.
    match probe_daemon(addr).await {
        DaemonProbe::Running { .. } => return Ok(()),
        DaemonProbe::Incompatible { reason, .. } => {
            bail!(
                "incompatible hanzod runtime: {reason}\n\
                 Inspect with `hanzo network status` or restart cleanly with `hanzo host stop && hanzo host start`."
            );
        }
        #[cfg(unix)]
        DaemonProbe::StaleSocket {
            socket, pid_file, ..
        } => {
            if !cleanup_stale_socket(&socket, pid_file.as_deref())? && healthy(addr).await {
                return Ok(());
            }
        }
        #[cfg(not(unix))]
        DaemonProbe::StaleSocket { .. } => {}
        DaemonProbe::NotRunning { .. } => {}
    }

    let bin = binary()?;
    if let Some(detail) = is_legacy_chain_binary(&bin) {
        return Err(legacy_chain_error(&bin, &detail));
    }
    let mut child = spawn(&bin)?;
    let log = log_path()?;
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if healthy(addr).await {
            return Ok(());
        }
        if let Some(status) = child.try_wait().context("waiting on hanzod")? {
            // If an externally started daemon won the socket bind race while we
            // were spawning, attach to it rather than failing.
            if healthy(addr).await {
                return Ok(());
            }
            return Err(format_start_failure(
                &bin,
                &log,
                &format!("hanzod exited ({status})"),
            ));
        }
        if Instant::now() >= deadline {
            return Err(format_start_failure(
                &bin,
                &log,
                &format!("hanzod did not answer within {}s", READY_TIMEOUT.as_secs()),
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Read the last `max_lines` non-empty lines of `path`, or `None` if absent/empty.
fn log_tail(path: &Path, max_lines: usize) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let mut lines: Vec<&str> = raw
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    if lines.len() > max_lines {
        lines.drain(..lines.len() - max_lines);
    }
    Some(lines.join("\n"))
}

/// Detect output from the legacy L1 chain validator binary (split into
/// `hanzo-chain` in `hanzoai/node` v0.2.6+, previously published as `hanzod` v0.2.5).
fn looks_like_legacy_chain_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("no validators")
        || lower.contains("--committee")
        || lower.contains("hanzo-chain")
}

/// Parse `<major>.<minor>.<patch>` from the second whitespace token of a
/// `hanzod <ver>` version line.
fn parse_hanzod_semver(line: &str) -> Option<(u64, u64, u64)> {
    let mut parts = line.split_whitespace();
    let name = parts.next()?.to_ascii_lowercase();
    if name != "hanzod" {
        return None;
    }
    let ver = parts.next()?.trim_start_matches('v');
    let mut nums = ver.splitn(3, '.');
    let major = nums.next()?.parse().ok()?;
    let minor = nums.next()?.parse().ok()?;
    let patch = nums
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

/// Classify `hanzod --version` output. Returns `Some(reason)` when the binary is
/// the old L1 chain validator (or otherwise not the unified `hanzod` daemon).
fn classify_version_output(stdout: &str, stderr: &str, success: bool) -> Option<String> {
    let combined = format!("{stdout}\n{stderr}");
    let first_line = combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    if looks_like_legacy_chain_text(&combined) {
        return Some(format!("reported legacy validator output: `{first_line}`"));
    }
    let lower = combined.to_ascii_lowercase();
    let mentions_daemon = lower.contains("hanzod") || lower.contains("daemon");
    if !success {
        if !mentions_daemon {
            return Some(if first_line.is_empty() {
                "`--version` exited non-zero without identifying `hanzod`".into()
            } else {
                format!("`--version` failed: `{first_line}`")
            });
        }
        return None;
    }
    if !mentions_daemon {
        return Some(if first_line.is_empty() {
            "`--version` produced no output identifying `hanzod`".into()
        } else {
            format!("`--version` printed `{first_line}`, not the unified `hanzod` daemon")
        });
    }
    // `hanzod` releases <= 0.2.5 (e.g. Nov-11 GitHub Release v0.2.5) were the
    // standalone L1 validator binary before `hanzoai/node` split `chain/` and `daemon/`.
    if !lower.contains("dev=") && !lower.contains("daemon") {
        if let Some(ver) = parse_hanzod_semver(first_line) {
            if ver < (0, 2, 6) {
                return Some(format!(
                    "`--version` reported `{first_line}` (pre-0.2.6 L1 validator release)"
                ));
            }
        }
    }
    None
}

/// Probe `bin --version` before spawning so a stale chain-validator binary is
/// caught with an actionable diagnostic rather than failing after spawn.
fn is_legacy_chain_binary(bin: &Path) -> Option<String> {
    let out = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    classify_version_output(&stdout, &stderr, out.status.success())
}

fn legacy_chain_error(bin: &Path, detail: &str) -> anyhow::Error {
    anyhow!(
        "installed binary at {} is the legacy L1 chain validator (now `hanzo-chain`), \
         not the unified `hanzod` daemon ({detail}).\n\
         Install the unified `hanzod` daemon with:\n  \
           hanzo upgrade hanzod\n\
         Or build and install it from source (hanzoai/node `daemon/`):\n  \
           cargo install --git https://github.com/hanzoai/node --locked hanzod --root ~/.hanzo",
        bin.display()
    )
}

fn format_start_failure(bin: &Path, log: &Path, headline: &str) -> anyhow::Error {
    match log_tail(log, LOG_TAIL_LINES) {
        Some(tail) if looks_like_legacy_chain_text(&tail) => {
            let indented = tail
                .lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n");
            anyhow!(
                "{}\n\nlast lines of {}:\n{indented}",
                legacy_chain_error(bin, &format!("{headline}; log mentions validator flags")),
                log.display()
            )
        }
        Some(tail) => {
            let indented = tail
                .lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n");
            anyhow!(
                "{headline} — see {}\nlast lines of {}:\n{indented}",
                log.display(),
                log.display()
            )
        }
        None => anyhow!("{headline} — see {}", log.display()),
    }
}

/// Locate `hanzod`: `~/.hanzo/bin/hanzod` (the one binary on the machine), else
/// beside this executable, else `PATH`. Never a checkout: the daemon runs only
/// programs whose digest it has pinned, and the same holds for starting it.
fn binary() -> Result<PathBuf> {
    let home = dirs::home_dir().unwrap_or_default();
    let name = if cfg!(windows) {
        "hanzod.exe"
    } else {
        "hanzod"
    };
    let mut candidates = vec![home.join(".hanzo").join("bin").join(name)];
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
    {
        candidates.push(dir.join(name));
    }
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    if let Ok(found) = which::which("hanzod") {
        return Ok(found);
    }
    bail!(
        "hanzod is not installed at {}.\nInstall it with `hanzo upgrade hanzod`.",
        candidates[0].display()
    );
}

/// Start the daemon detached, appending logs to the data dir so concurrent
/// readers or prior failures are never truncated away.
fn spawn(bin: &Path) -> Result<Child> {
    let lp = log_path()?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lp)
        .with_context(|| format!("opening {}", lp.display()))?;
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(
            log.try_clone()
                .context("duplicating the hanzod log handle")?,
        ))
        .stderr(Stdio::from(log));
    detach(&mut cmd);
    cmd.spawn()
        .with_context(|| format!("starting {}", bin.display()))
}

/// Put the daemon in its own process group so the Ctrl-C that interrupts the CLI
/// does not also kill the daemon it just started.
#[cfg(unix)]
fn detach(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

#[cfg(windows)]
fn detach(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
}

#[cfg(all(not(unix), not(windows)))]
fn detach(_cmd: &mut Command) {}

// ---- the at-rest key -----------------------------------------------------------

/// SHA-256 of the fixed development key that pre-release builds of `hanzo up`
/// wrote to `~/.hanzo/cloud/master.key`. An at-rest key belongs to one install,
/// so this one is recognised by its digest and never used.
const SHARED_KEY_SHA256: &str = "cd80b74bd7fc76170d3355339fbe4797ac5ae226aa5f28adff8512b990e48faf";

/// 32 fresh bytes, base64 — the shape the cloud reads its at-rest key in. From
/// the OS generator, never a derivation: a key a second machine could guess is
/// not one.
pub fn key() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn shared(key: &str) -> bool {
    format!("{:x}", Sha256::digest(key.trim().as_bytes())) == SHARED_KEY_SHA256
}

/// Retire the local cloud state pre-release builds of `hanzo up` kept in
/// `~/.hanzo/cloud`: a store sealed under the shared development key, and that
/// key. Nothing reads the directory any more, and only the cloud that wrote a
/// store can re-seal it, so both are removed; the local host seals a fresh
/// store under this install's own key. Runs on every invocation, and once it
/// has run it costs one failed open.
pub fn retire_shared() {
    let Some(home) = dirs::home_dir() else { return };
    let dir = home.join(".hanzo").join("cloud");
    match retire(&dir, shared) {
        Ok(true) => eprintln!(
            "{} removed the local cloud state in {} and its development key; the local host now keeps a key of its own",
            "→".cyan(),
            dir.display()
        ),
        Ok(false) => {}
        Err(e) => eprintln!("{} {e:#}", "warning:".yellow()),
    }
}

/// Remove `dir`'s store and key when `is_shared` recognises the key. The store
/// goes first: the key file is the marker, so a removal that fails part-way is
/// taken up again by the next invocation.
fn retire(dir: &Path, is_shared: fn(&str) -> bool) -> Result<bool> {
    let key = dir.join("master.key");
    match std::fs::read_to_string(&key) {
        Ok(k) if is_shared(&k) => {}
        _ => return Ok(false),
    }
    let data = dir.join("data");
    if data.exists() {
        std::fs::remove_dir_all(&data).with_context(|| format!("removing {}", data.display()))?;
    }
    std::fs::remove_file(&key).with_context(|| format!("removing {}", key.display()))?;
    Ok(true)
}

/// `$HANZO_DATA_DIR` or `~/.hanzo/node` (`$HANZO_HOME/node`) — read-only path matching `hanzod/src/paths.rs`.
pub(crate) fn data_dir_path() -> Result<PathBuf> {
    Ok(crate::paths::node_dir_path())
}

/// `~/.hanzo/node` (or `$HANZO_DATA_DIR`) — the daemon's socket, pid and log.
pub(crate) fn data_dir() -> Result<PathBuf> {
    let dir = data_dir_path()?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

fn log_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("hanzod.log"))
}

/// The pid hanzod recorded at start, if the process is still alive (read-only).
pub(crate) fn running_pid() -> Option<i32> {
    if hermetic_isolated() {
        return None;
    }
    let path = pid_path().ok()?;
    let pid = read_pid_from_file(&path)?;
    alive(pid).then_some(pid)
}

/// Liveness check shared with `vm::alive` (signal 0 + zombie filtering on Unix,
/// tasklist on Windows).
fn alive(pid: i32) -> bool {
    crate::commands::vm::alive(pid)
}

#[cfg(windows)]
pub(crate) fn win_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let filter = format!("PID eq {pid}");
    Command::new("tasklist")
        .args(["/FI", &filter, "/NH", "/FO", "CSV"])
        .output()
        .is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains(&format!(",\"{pid}\""))
        })
}

// ---- `hanzo host <verb>` ------------------------------------------------------

/// `hanzo host start` — bring the local host up (and warm nothing else: its
/// plugins still start on the first request that needs them).
pub async fn start(cfg: &Config) -> Result<()> {
    let (api, addr) = local_origin(cfg)?;
    let existed = healthy(&addr).await;
    origin(cfg).await?;
    let verb = if existed {
        "already running"
    } else {
        "started"
    };
    println!(
        "{} hanzod {} — local cloud at {}",
        "✓".green(),
        verb,
        api.cyan()
    );
    Ok(())
}

/// `hanzo host status` — is it up, where, and as which pid. Read-only (never spawns).
pub async fn status(cfg: &Config) -> Result<()> {
    let (api, addr) = local_origin(cfg)?;
    match probe_daemon(&addr).await {
        DaemonProbe::Running { pid, .. } => {
            match pid {
                Some(pid) => println!("{} running at {} (pid {pid})", "●".green(), api.cyan()),
                // Serving, but not by a process this CLI started — a `make run`, a
                // container, whatever. Reported honestly rather than claimed.
                None => println!(
                    "{} running at {} (started elsewhere)",
                    "●".green(),
                    api.cyan()
                ),
            }
            println!(
                "  logs {}",
                data_dir_path()?
                    .join("hanzod.log")
                    .display()
                    .to_string()
                    .dimmed()
            );
        }
        DaemonProbe::NotRunning { .. } => {
            println!("{} not running ({})", "○".dimmed(), api.dimmed());
        }
        DaemonProbe::StaleSocket {
            socket,
            pid_file,
            stale_pid,
        } => {
            #[cfg(unix)]
            let cleaned = cleanup_stale_socket(&socket, pid_file.as_deref()).unwrap_or(false);
            #[cfg(not(unix))]
            let cleaned = {
                let _ = (&socket, &pid_file);
                false
            };
            let detail = match (cleaned, stale_pid) {
                (true, Some(p)) => {
                    format!("cleaned stale socket {} (dead pid {p})", socket.display())
                }
                (true, None) => format!("cleaned stale socket {}", socket.display()),
                (false, _) => format!("stale socket at {}", socket.display()),
            };
            println!("{} not running ({api} · {detail})", "○".dimmed());
        }
        DaemonProbe::Incompatible { reason, .. } => {
            bail!("incompatible hanzod runtime at {api}: {reason}");
        }
    }
    Ok(())
}

/// `hanzo host stop` — SIGTERM the host, which drains zip's shutdown hooks and
/// stops every plugin child it started.
pub async fn stop(cfg: &Config) -> Result<()> {
    let (api, addr) = local_origin(cfg)?;
    // Liveness is checked BEFORE the pidfile is trusted. A pid alone is not proof:
    // pids are recycled, so a stale file plus an unlucky wrap would aim SIGTERM at
    // whatever process inherited the number. Nothing serving means nothing to stop,
    // whatever the file says.
    if !healthy(&addr).await {
        let _ = std::fs::remove_file(data_dir()?.join("hanzod.pid"));
        println!("{} not running", "○".dimmed());
        return Ok(());
    }
    let Some(pid) = running_pid() else {
        bail!("{api} is served by a host this CLI did not start — stop it where it was started");
    };
    terminate(pid)?;
    let deadline = Instant::now() + STOP_TIMEOUT;
    while alive(pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if alive(pid) {
        bail!(
            "hanzod (pid {pid}) did not exit within {}s",
            STOP_TIMEOUT.as_secs()
        );
    }
    let _ = std::fs::remove_file(data_dir()?.join("hanzod.pid"));
    println!("{} hanzod stopped", "✓".green());
    Ok(())
}

/// SIGTERM, never SIGKILL: the host's whole shutdown contract is that the signal
/// reaches its children, and SIGKILL is precisely what leaves them orphaned.
#[cfg(unix)]
fn terminate(pid: i32) -> Result<()> {
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        bail!("signalling pid {pid}: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn terminate(pid: i32) -> Result<()> {
    let status = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("terminating local cloud host pid {pid}"))?;
    if !status.success() && alive(pid) {
        bail!("taskkill failed for pid {pid} ({status})");
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn stop_recorded_pid() -> Result<Option<i32>> {
    if crate::commands::lifecycle::client::hermetic_test_mode() {
        return Ok(None);
    }
    let Some(pid) = running_pid() else {
        return Ok(None);
    };
    terminate(pid)?;
    let _ = std::fs::remove_file(data_dir()?.join("hanzod.pid"));
    Ok(Some(pid))
}

#[cfg(all(not(unix), not(windows)))]
fn terminate(_pid: i32) -> Result<()> {
    bail!("the local cloud host is a unix daemon")
}

/// The active network's api origin, refused unless it is local — `hanzo host` is
/// about the LOCAL host, and silently operating on `mainnet` would be a trap.
/// Returns the origin as written AND the `host:port` it resolves to: the first is
/// what a human is shown, the second is what a probe dials, and deriving the
/// second twice is how they drift.
fn local_origin(cfg: &Config) -> Result<(String, String)> {
    let api = network::active(cfg).api.trim_end_matches('/').to_string();
    let Some(addr) = loopback_addr(&api) else {
        bail!(
            "the active network points at {api}, which is not local — \
             run `hanzo network use local` to work against a local cloud host"
        );
    };
    Ok((api, addr))
}

// ---- `hanzo host serve` -------------------------------------------------------

/// Resolve the ONE cloud binary (`HANZO_CLOUD_BIN`, then PATH), shared with
/// `hanzo chain up --with-cloud` — so "where is cloud?" is answered in exactly
/// one place.
pub fn resolve_cloud_bin() -> Option<PathBuf> {
    crate::commands::launch::resolve("HANZO_CLOUD_BIN", &["hanzo-cloud", "cloud"])
}

/// `hanzo host serve [service] [-- args…]` — the Hanzo Cloud API in the
/// FOREGROUND: the whole API (`cloud`, the default) or one subsystem alone
/// (iam | kms | gateway | storage | pubsub). The service name is the Go
/// binary's own subcommand, and the binary is the authority on which names it
/// serves — an unknown one is its error, not a guess here. We never BUILD it
/// (CI/CD does). This is what `hanzo up` used to do; `up` now boots k3s, and
/// the old spelling forwards here for one release.
pub async fn serve(service: String, passthrough: Vec<String>) -> Result<()> {
    let bin = resolve_cloud_bin().ok_or_else(|| {
        anyhow!(
            "cloud binary not found. Set HANZO_CLOUD_BIN=/path/to/hanzo-cloud or put \
             `hanzo-cloud` on PATH (we do not build it here — CI/CD does)."
        )
    })?;
    if service == "cloud" {
        println!("{} running the Hanzo Cloud API", "→".cyan());
    } else {
        println!(
            "{} running the {} service",
            "→".cyan(),
            service.cyan().bold()
        );
    }
    let mut argv = vec![service];
    argv.extend(passthrough);
    crate::commands::launch::exec(&bin, &argv)
}

/// Tell hanzod where the cloud is when something other than its own child serves
/// it (`hanzo up`'s k3s VM publishes the cloud on a private loopback port).
/// `None` withdraws the registration, and hanzod goes back to starting its own
/// host on demand. Unix only: the registration rides the daemon's socket.
#[cfg(unix)]
pub async fn register_upstream(addr: Option<&str>) -> Result<()> {
    ensure("").await?;
    let sock = zap_socket()?;
    let (method, body) = match addr {
        Some(a) => (Method::PUT, Some(serde_json::json!({ "addr": a }))),
        None => (Method::DELETE, None),
    };
    let r = crate::zap::send(&sock, &method, "/v1/hanzod/upstream", "", body.as_ref()).await?;
    if !(200..300).contains(&r.status) {
        bail!(
            "hanzod refused the cloud upstream ({}): {}",
            r.status,
            r.body
        );
    }
    Ok(())
}

#[cfg(not(unix))]
pub async fn register_upstream(_addr: Option<&str>) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_system_unit_owns_startup_even_with_an_empty_home() {
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("hanzo.service");
        let runtime = dir.path().join("system");
        std::fs::create_dir(&runtime).unwrap();
        check_startup(&runtime, &unit).unwrap();
        std::fs::write(&unit, "[Service]\nUser=hanzo\n").unwrap();
        let error = check_startup(&runtime, &unit).unwrap_err();
        assert!(error.to_string().contains("hanzo.service"));
        std::fs::remove_dir(&runtime).unwrap();
        check_startup(&runtime, &unit).unwrap();
    }

    #[test]
    fn loopback_is_recognised_by_every_spelling() {
        assert_eq!(
            loopback_addr("http://localhost:3690").as_deref(),
            Some("127.0.0.1:3690")
        );
        assert_eq!(
            loopback_addr("http://127.0.0.1:3690").as_deref(),
            Some("127.0.0.1:3690")
        );
        // The host binds tcp4, so a v6 spelling still resolves to the v4 loopback.
        assert_eq!(
            loopback_addr("http://[::1]:3690").as_deref(),
            Some("127.0.0.1:3690")
        );
    }

    #[test]
    fn a_default_port_is_filled_in() {
        assert_eq!(
            loopback_addr("http://localhost").as_deref(),
            Some("127.0.0.1:80")
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "hanzo-host-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// An install holding a key of its own is left alone; one holding the
    /// shared key loses its store and key, store first, exactly once.
    #[test]
    fn only_a_shared_install_is_retired() {
        let dir = scratch("retire");
        std::fs::create_dir_all(dir.join("data").join("kms")).unwrap();
        std::fs::write(dir.join("data").join("kms").join("org.db"), b"sealed").unwrap();
        std::fs::write(dir.join("master.key"), key()).unwrap();

        assert!(!retire(&dir, shared).unwrap());
        assert!(dir.join("master.key").exists() && dir.join("data").exists());

        assert!(retire(&dir, |_| true).unwrap());
        assert!(!dir.join("master.key").exists());
        assert!(!dir.join("data").exists());
        assert!(!retire(&dir, |_| true).unwrap(), "nothing left to retire");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_origins_start_nothing() {
        // The predicate that gates every spawn: a remote origin must never match,
        // or `hanzo` against mainnet would try to boot a cloud on the laptop.
        assert_eq!(loopback_addr("https://api.hanzo.ai"), None);
        assert_eq!(loopback_addr("https://localhost.attacker.example"), None);
        assert_eq!(loopback_addr("not a url"), None);
    }

    #[test]
    fn classifies_unified_vs_legacy_chain_version_output() {
        // Unified daemon builds (0.2.6+ and 0.5.0+) are accepted.
        assert_eq!(
            classify_version_output(
                "hanzod 0.5.0 (dev=hanzo-gen harness=hanzo-gen/0.2.1 chain=steward engine=managed)\n",
                "",
                true,
            ),
            None
        );
        assert_eq!(classify_version_output("hanzod 0.2.7\n", "", true), None);
        assert_eq!(
            classify_version_output("hanzod daemon 0.3.0\n", "", true),
            None
        );

        // Stale v0.2.5 release (the old L1 validator) is flagged.
        let v025 = classify_version_output("hanzod 0.2.5\n", "", true)
            .expect("v0.2.5 must be detected as legacy validator");
        assert!(v025.contains("0.2.5"), "{v025}");

        // Explicit hanzo-chain or --committee errors are flagged.
        let chain = classify_version_output("hanzo-chain 0.2.6\n", "", true)
            .expect("hanzo-chain must be detected");
        assert!(chain.contains("hanzo-chain"), "{chain}");

        let committee = classify_version_output("", "no validators: --committee <file>\n", false)
            .expect("--committee error must be detected");
        assert!(committee.contains("--committee"), "{committee}");

        // Unrelated binary that mentions neither hanzod nor daemon is flagged.
        let other = classify_version_output("some-other-bin 1.0.0\n", "", true)
            .expect("unrelated binary must be flagged");
        assert!(other.contains("some-other-bin"), "{other}");
    }

    #[test]
    fn start_failure_surfaces_legacy_chain_fix_and_log_tail() {
        let dir = scratch("start-fail");
        let bin = dir.join("hanzod");
        let log = dir.join("hanzod.log");

        // Legacy chain validator signature produces actionable upgrade/build fix.
        std::fs::write(&log, "hanzod: no validators: --committee <file>\n").unwrap();
        let err = format_start_failure(&bin, &log, "hanzod exited (exit status: 1)").to_string();
        assert!(err.contains("legacy L1 chain validator"), "{err}");
        assert!(err.contains("hanzo-chain"), "{err}");
        assert!(err.contains("hanzo upgrade hanzod"), "{err}");
        assert!(err.contains("hanzoai/node"), "{err}");
        assert!(err.contains("--committee"), "{err}");

        // Non-validator error includes only the last 8 non-empty log lines.
        let lines = (1..=12)
            .map(|i| format!("line-{i}\n\n"))
            .collect::<String>();
        std::fs::write(&log, lines).unwrap();
        let err = format_start_failure(&bin, &log, "hanzod exited (exit status: 2)").to_string();
        assert!(!err.contains("legacy L1 chain validator"), "{err}");
        assert!(!err.contains("line-4"), "{err}");
        assert!(err.contains("line-5"), "{err}");
        assert!(err.contains("line-12"), "{err}");

        // Missing log falls back cleanly without panicking.
        std::fs::remove_file(&log).unwrap();
        let err = format_start_failure(&bin, &log, "hanzod did not answer within 10s").to_string();
        assert!(err.contains("hanzod did not answer within 10s"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn legacy_chain_binary_probe_rejects_fake_validator_script() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("probe");
        let fake_validator = dir.join("hanzod-old");
        std::fs::write(
            &fake_validator,
            "#!/bin/sh\necho 'no validators: --committee <file>' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_validator, std::fs::Permissions::from_mode(0o755)).unwrap();
        let reason = is_legacy_chain_binary(&fake_validator)
            .expect("validator script must be flagged before spawn");
        assert!(reason.contains("--committee"), "{reason}");

        let fake_daemon = dir.join("hanzod-new");
        std::fs::write(
            &fake_daemon,
            "#!/bin/sh\necho 'hanzod 0.5.0 (dev=hanzo-gen harness=hanzo-gen/0.2.1 chain=steward engine=managed)'\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_daemon, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(is_legacy_chain_binary(&fake_daemon), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_daemon_info_checks_service_version_and_routes() {
        let valid = serde_json::json!({
            "name": "hanzod",
            "version": "0.6.2",
            "routes": [{ "prefix": "/v1/node", "name": "node", "running": true }]
        });
        assert!(validate_daemon_info(&valid).is_ok());

        let legacy = serde_json::json!({
            "name": "hanzod",
            "version": "0.2.5",
            "routes": []
        });
        assert!(validate_daemon_info(&legacy)
            .unwrap_err()
            .to_string()
            .contains("minimum supported"));

        let future_major = serde_json::json!({
            "name": "hanzod",
            "version": "2.0.0",
            "routes": []
        });
        assert!(validate_daemon_info(&future_major)
            .unwrap_err()
            .to_string()
            .contains("major version"));

        let wrong_service = serde_json::json!({
            "name": "not-hanzod",
            "version": "0.6.2",
            "routes": []
        });
        assert!(validate_daemon_info(&wrong_service)
            .unwrap_err()
            .to_string()
            .contains("not-hanzod"));

        let missing_routes = serde_json::json!({
            "name": "hanzod",
            "version": "0.6.2"
        });
        assert!(validate_daemon_info(&missing_routes)
            .unwrap_err()
            .to_string()
            .contains("routes"));
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_stale_socket_removes_dead_socket_and_preserves_live_listener() {
        let dir = tempfile::Builder::new()
            .prefix("hzs-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = dir.path().join("hanzod.zap.sock");
        let pid_file = dir.path().join("hanzod.pid");

        // Live listener: cleanup must refuse and leave socket untouched.
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::fs::write(&pid_file, std::process::id().to_string()).unwrap();
        assert!(!cleanup_stale_socket(&sock, Some(&pid_file)).unwrap());
        assert!(std::fs::symlink_metadata(&sock).is_ok());

        // Drop listener and record a dead PID: cleanup removes both safely.
        drop(listener);
        std::fs::write(&pid_file, "99999999").unwrap();
        assert!(cleanup_stale_socket(&sock, Some(&pid_file)).unwrap());
        assert!(std::fs::symlink_metadata(&sock).is_err());
        assert!(!pid_file.exists());
    }
}
