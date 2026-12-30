//! Loopback-only `.zt` HTTP CONNECT & direct HTTP proxy (`hanzo link browser`).
//!
//! Allows Chrome, Firefox, Safari, and the Hanzo Browser Extension to resolve
//! and connect to `https://git.zt`, `https://git.hanzo.zt`, `https://sql.zt`,
//! `https://o11y.zt`, and any unpublished private `<service>.zt` over the
//! native Hanzo ZT fabric without exposing a general-purpose proxy.
//!
//! Security invariants (fail-closed):
//! - Listens strictly on loopback (`127.0.0.1` / `::1`); non-loopback bind
//!   addresses are refused before opening a socket.
//! - Permits ONLY `.zt` target hostnames (`*.zt` and `zt`); IP literals,
//!   `localhost`, and all public/non-`.zt` domains are rejected with `403`.
//! - Probe endpoints (`GET /healthz`, `GET /v1/zt/status`) emit CORS headers
//!   strictly for browser extension origins (`chrome-extension://`,
//!   `moz-extension://`, `safari-web-extension://`).
//! - On-demand `zt tunnel proxy` tunnels enforce `--bind 127.0.0.1` and
//!   `--dial-only` (or controller `dial_only` verification) so a browser proxy
//!   never becomes an unintended terminator for hosted services.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use colored::*;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::{watch, Mutex};

use crate::config::Config;

use super::{fabric, network, stopped, zt, Caller, Signer};

/// Default loopback listen port for `hanzo link browser`.
pub const DEFAULT_PORT: u16 = 9998;
/// Default loopback bind address for `hanzo link browser`.
pub const DEFAULT_BIND: &str = "127.0.0.1";
/// Mode string returned by `/healthz` and `/v1/zt/status`.
pub const PROXY_MODE: &str = "local-zt";
/// Exclusive TLD handled by this proxy.
pub const ZT_TLD: &str = ".zt";

const MAX_HEADER_BYTES: usize = 64 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
const NATIVE_DNS_TIMEOUT: Duration = Duration::from_millis(500);
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const TUNNEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// JSON payload returned by `GET /healthz` and `GET /v1/zt/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub ok: bool,
    pub mode: String,
    pub port: u16,
    pub tld: String,
}

impl ProxyStatus {
    pub fn live(port: u16) -> Self {
        Self {
            ok: true,
            mode: PROXY_MODE.to_string(),
            port,
            tld: ZT_TLD.to_string(),
        }
    }
}

/// Async dialer abstraction for `.zt` targets so production uses the Hanzo ZT
/// fabric while tests inject a deterministic mock loopback dialer.
pub trait ZtDialer: Send + Sync + 'static {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<TcpStream>> + Send + 'a>>;
}

/// Validate that `bind` is strictly a loopback IP (`127.0.0.1`, `::1`, or
/// `127.0.0.0/8`) and construct the listening [`SocketAddr`].
pub fn parse_loopback_bind(bind: &str, port: u16) -> Result<SocketAddr> {
    let raw = bind.trim();
    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let ip: IpAddr = unbracketed.parse().map_err(|_| {
        anyhow!(
            "refusing non-loopback bind address {bind:?}: `hanzo link browser` binds strictly to loopback (`127.0.0.1` or `::1`)"
        )
    })?;
    if !ip.is_loopback() {
        bail!(
            "refusing non-loopback bind address {ip}: `hanzo link browser` binds strictly to loopback (`127.0.0.1` or `::1`)"
        );
    }
    Ok(SocketAddr::new(ip, port))
}

/// Strict `.zt` hostname predicate.
///
/// Permits ONLY `*.zt` and `zt` with valid RFC-1123 DNS labels. Strictly
/// rejects IP literals (`127.0.0.1`, `169.254.169.254`, `[::1]`), `localhost`,
/// and any public or non-`.zt` hostname (`evil.zt.com`, `example.com`).
pub fn is_zt_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return false;
    }
    let normalized = host.strip_suffix('.').unwrap_or(host);
    if normalized.is_empty() || normalized.len() > 253 {
        return false;
    }
    let lower = normalized.to_ascii_lowercase();
    if lower == "localhost" {
        return false;
    }
    if lower != "zt" && !lower.ends_with(ZT_TLD) {
        return false;
    }
    lower.split('.').all(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Canonical lowercase `.zt` hostname with any trailing root dot stripped.
pub fn canonical_zt_host(host: &str) -> Option<String> {
    if !is_zt_host(host) {
        return None;
    }
    Some(
        host.strip_suffix('.')
            .unwrap_or(host)
            .to_ascii_lowercase(),
    )
}

/// Whether `origin` is a browser extension origin permitted to read the
/// loopback status probe via CORS.
pub fn allowed_extension_origin(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("chrome-extension://")
        .or_else(|| origin.strip_prefix("moz-extension://"))
        .or_else(|| origin.strip_prefix("safari-web-extension://"));
    let Some(authority) = rest else {
        return false;
    };
    !authority.is_empty()
        && authority.len() <= 253
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Map a `.zt` hostname to its Hanzo ZT fabric service name.
///
/// - `git.zt` in org `hanzo` -> `git.hanzo`
/// - `git.hanzo.zt` -> `git.hanzo`
/// - `my-private-app.zt` in org `acme` -> `my-private-app.acme`
pub fn zt_service_name(host: &str, org: &str) -> Result<String> {
    let canonical = canonical_zt_host(host)
        .ok_or_else(|| anyhow!("{host:?} is not a valid .zt hostname"))?;
    let stripped = canonical.strip_suffix(ZT_TLD).unwrap_or(&canonical);
    network::scope(stripped, org)
}

/// Whether `ip` falls inside RFC 6598 (`100.64.0.0/10`), the default ZT TUN
/// DNS intercept range (`zt tunnel --dnsSvcIpRange`).
pub fn is_zt_cgnat(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (b & 0b1100_0000) == 64
        }
        IpAddr::V6(_) => false,
    }
}

/// Parse a comma-separated local ZT service map (`host.zt=127.0.0.1:8443,...`).
///
/// Only `.zt` keys and loopback or ZT CGNAT target addresses are accepted.
pub fn parse_service_map(raw: &str) -> Result<HashMap<String, SocketAddr>> {
    let mut out = HashMap::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (raw_host, raw_addr) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid ZT service map entry {entry:?}: want host.zt=ip:port"))?;
        let host = canonical_zt_host(raw_host.trim())
            .ok_or_else(|| anyhow!("invalid .zt host in service map: {raw_host:?}"))?;
        let addr: SocketAddr = raw_addr
            .trim()
            .parse()
            .with_context(|| format!("invalid target socket address for {host}: {raw_addr:?}"))?;
        if !addr.ip().is_loopback() && !is_zt_cgnat(addr.ip()) {
            bail!(
                "refusing non-loopback/non-ZT target {addr} for {host} in ZT service map"
            );
        }
        out.insert(host, addr);
    }
    Ok(out)
}

fn load_configured_service_map() -> HashMap<String, SocketAddr> {
    let mut map = HashMap::new();
    if let Some(home) = dirs::home_dir() {
        let path = home.join(".hanzo/zt-services.json");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(entries) = serde_json::from_str::<HashMap<String, String>>(&text) {
                for (raw_host, raw_addr) in entries {
                    if let (Some(host), Ok(addr)) = (
                        canonical_zt_host(raw_host.trim()),
                        raw_addr.trim().parse::<SocketAddr>(),
                    ) {
                        if addr.ip().is_loopback() || is_zt_cgnat(addr.ip()) {
                            map.insert(host, addr);
                        }
                    }
                }
            }
        }
    }
    if let Ok(raw) = std::env::var("HANZO_ZT_SERVICE_MAP") {
        match parse_service_map(&raw) {
            Ok(env_map) => map.extend(env_map),
            Err(e) => crate::warn(&format!("ignoring invalid HANZO_ZT_SERVICE_MAP: {e}")),
        }
    }
    map
}

struct ZtTunnelBackend {
    bin: PathBuf,
    caps: zt::ProxyCaps,
    token_command: String,
}

struct CachedTunnel {
    port: u16,
    child: Child,
}

impl Drop for CachedTunnel {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

/// Production `.zt` dialer backed by:
/// 1. Configured local ZT service map (`HANZO_ZT_SERVICE_MAP` / `~/.hanzo/zt-services.json`).
/// 2. Native ZT DNS intercept (`100.64.0.0/10` when `zt tunnel run` is active).
/// 3. Pooled on-demand `zt tunnel proxy <service>:<port> --bind 127.0.0.1 --dial-only`.
pub struct NativeZtDialer {
    org: String,
    service_map: HashMap<String, SocketAddr>,
    backend: Option<ZtTunnelBackend>,
    tunnels: Arc<Mutex<HashMap<String, CachedTunnel>>>,
}

impl NativeZtDialer {
    async fn connect_for_cli(cfg: &mut Config, signer: &Signer) -> Result<Self> {
        let service_map = load_configured_service_map();
        let caller = match Caller::sign_in(cfg, signer.token_command.as_deref()).await {
            Ok(c) => c,
            Err(err) if !service_map.is_empty() => {
                crate::warn(&format!(
                    "not signed in to Hanzo IAM ({err}); serving configured local ZT service map only"
                ));
                return Ok(Self {
                    org: cfg.org.clone().unwrap_or_else(|| "hanzo".to_string()),
                    service_map,
                    backend: None,
                    tunnels: Arc::new(Mutex::new(HashMap::new())),
                });
            }
            Err(err) => return Err(err),
        };

        let who = format!("{}/{}", caller.who.owner, caller.who.name);
        let bin = zt::resolve_or_install().await?;
        let caps = zt::proxy_caps(&bin)?;
        if !caps.bind {
            bail!(
                "{} cannot keep its listener on loopback (no `tunnel proxy --bind`): upgrade zt",
                bin.display()
            );
        }

        let mut session = zt::Session::open(&caller.token).await?;
        if session.is_none() {
            fabric::join(&caller, None).await?;
            session = zt::Session::open(&caller.token).await?;
        }
        let session = session.ok_or_else(|| {
            anyhow!("{who} has no identity on Hanzo ZT: run `hanzo link` to join the fabric")
        })?;
        // Older zt builds host Bind-permitted services even in proxy mode; only
        // skip the preflight refusal when `zt tunnel proxy --dial-only` is supported.
        let checked = if caps.dial_only {
            Ok(())
        } else {
            session.dial_only(&who).await
        };
        session.close().await;
        checked?;

        let token_command = signer.tunnel_command(cfg)?;
        Ok(Self {
            org: caller.org,
            service_map,
            backend: Some(ZtTunnelBackend {
                bin,
                caps,
                token_command,
            }),
            tunnels: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Terminate all spawned on-demand `zt tunnel proxy` processes cleanly.
    pub async fn shutdown(&self) {
        let mut guard = self.tunnels.lock().await;
        for (_, mut tunnel) in guard.drain() {
            let _ = tunnel.child.kill().await;
        }
    }

    async fn dial_native_dns(host: &str, port: u16) -> Option<TcpStream> {
        let addrs = tokio::time::timeout(NATIVE_DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
            .await
            .ok()?
            .ok()?;
        for addr in addrs {
            if is_zt_cgnat(addr.ip()) {
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(addr)).await
                {
                    let _ = stream.set_nodelay(true);
                    return Some(stream);
                }
            }
        }
        None
    }

    async fn dial_via_zt_tunnel(&self, host: &str) -> Result<TcpStream> {
        let Some(backend) = &self.backend else {
            bail!("no Hanzo ZT dial backend available for {host} (run `hanzo auth login`)");
        };
        let service = zt_service_name(host, &self.org)?;

        // Fast path: reuse an already-running loopback tunnel for this service.
        let existing_port = {
            let mut guard = self.tunnels.lock().await;
            let alive_port = guard
                .get_mut(&service)
                .and_then(|t| t.child.try_wait().ok().flatten().is_none().then_some(t.port));
            if alive_port.is_none() {
                guard.remove(&service);
            }
            alive_port
        };
        if let Some(local_port) = existing_port {
            if let Ok(stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, local_port)).await {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
        }

        // Cold path: start a loopback-only `--dial-only` tunnel for this service.
        let mut guard = self.tunnels.lock().await;
        if let Some(t) = guard.get_mut(&service) {
            if t.child.try_wait().ok().flatten().is_none() {
                if let Ok(stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, t.port)).await {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
            }
            guard.remove(&service);
        }

        let local_port = free_loopback_port()?;
        let argv = zt::proxy_args(&service, local_port, &backend.token_command, backend.caps);
        let mut child = Command::from(hanzo_gen::exe::command(&backend.bin))
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("starting {} for {service}", backend.bin.display()))?;

        let stream = wait_for_tunnel_stream(&mut child, local_port, &service).await?;
        guard.insert(
            service,
            CachedTunnel {
                port: local_port,
                child,
            },
        );
        Ok(stream)
    }
}

impl ZtDialer for NativeZtDialer {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<TcpStream>> + Send + 'a>> {
        Box::pin(async move {
            let canonical = canonical_zt_host(host)
                .ok_or_else(|| anyhow!("refusing to dial non-.zt host {host:?}"))?;

            if let Some(mapped) = self.service_map.get(&canonical).copied() {
                let stream = TcpStream::connect(mapped)
                    .await
                    .with_context(|| format!("dialing mapped ZT target {canonical} -> {mapped}"))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }

            if let Some(stream) = Self::dial_native_dns(&canonical, port).await {
                return Ok(stream);
            }

            self.dial_via_zt_tunnel(&canonical).await
        })
    }
}

fn free_loopback_port() -> Result<u16> {
    let listener =
        StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("finding a free loopback port")?;
    Ok(listener.local_addr()?.port())
}

async fn wait_for_tunnel_stream(
    child: &mut Child,
    port: u16,
    service: &str,
) -> Result<TcpStream> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let start = Instant::now();
    while start.elapsed() < DIAL_TIMEOUT {
        if let Some(status) = child.try_wait()? {
            bail!("zt tunnel proxy for {service} exited ({status}) before opening 127.0.0.1:{port}");
        }
        if let Ok(stream) = TcpStream::connect(addr).await {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
        tokio::time::sleep(TUNNEL_POLL_INTERVAL).await;
    }
    let _ = child.kill().await;
    bail!(
        "zt tunnel proxy for {service} did not open 127.0.0.1:{port} within {}s",
        DIAL_TIMEOUT.as_secs()
    )
}

/// Handle to a running loopback `.zt` browser proxy listener.
pub struct ProxyHandle {
    pub addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ProxyHandle {
    /// Gracefully stop accepting connections and cancel all active tunnels.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// Bind strictly to a loopback address and spawn the `.zt` HTTP CONNECT proxy.
pub async fn spawn_proxy<D: ZtDialer>(
    bind: &str,
    port: u16,
    dialer: Arc<D>,
) -> Result<ProxyHandle> {
    let addr = parse_loopback_bind(bind, port)?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding .zt browser proxy on {addr}"))?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let conn_shutdown = shutdown_rx.clone();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let dialer = dialer.clone();
                            let rx = conn_shutdown.clone();
                            let listen_port = local_addr.port();
                            tokio::spawn(async move {
                                handle_connection(stream, listen_port, dialer, rx).await;
                            });
                        }
                        Err(e) => {
                            tracing::debug!(".zt browser proxy accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    Ok(ProxyHandle {
        addr: local_addr,
        shutdown: shutdown_tx,
        task: Some(task),
    })
}

/// `hanzo link browser [--port 9998] [--bind 127.0.0.1]`.
pub async fn run(cfg: &mut Config, port: u16, bind: String, signer: Signer) -> Result<()> {
    // Fail fast on non-loopback bind before touching IAM or spawning anything.
    let _ = parse_loopback_bind(&bind, port)?;
    let dialer = Arc::new(NativeZtDialer::connect_for_cli(cfg, &signer).await?);
    let handle = spawn_proxy(&bind, port, dialer.clone()).await?;
    println!(
        "{} .zt browser proxy listening on http://{} (mode={}, tld={})",
        "→".green(),
        handle.addr.to_string().cyan().bold(),
        PROXY_MODE,
        ZT_TLD,
    );
    println!(
        "  {} http://{}/healthz  ·  http://{}/v1/zt/status",
        "probe".dimmed(),
        handle.addr,
        handle.addr,
    );
    stopped().await;
    handle.shutdown().await;
    dialer.shutdown().await;
    Ok(())
}

/// Probe a local `.zt` browser proxy at `bind:port` (`GET /v1/zt/status`).
///
/// Returns `Some(ProxyStatus)` in `<5ms` when a live `hanzo link browser`
/// instance answers on loopback, or `None` when none is running.
pub async fn probe_status(bind: &str, port: u16) -> Option<ProxyStatus> {
    let addr = parse_loopback_bind(bind, port).ok()?;
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        let _ = stream.set_nodelay(true);
        let req = format!(
            "GET /v1/zt/status HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        stream.flush().await.ok()?;
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        while buf.len() < 8192 {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => return None,
            }
        }
        let text = std::str::from_utf8(&buf).ok()?;
        let (head, body) = text.split_once("\r\n\r\n")?;
        let status_line = head.lines().next()?;
        if !status_line.contains(" 200 ") {
            return None;
        }
        let status: ProxyStatus = serde_json::from_str(body.trim()).ok()?;
        (status.ok && status.mode == PROXY_MODE).then_some(status)
    };
    tokio::time::timeout(PROBE_TIMEOUT, fut).await.ok().flatten()
}

/// Format a human-readable status line for `hanzo link status` / `hanzo link`.
pub fn format_status_line(status: Option<&ProxyStatus>, bind: &str, port: u16) -> String {
    match status {
        Some(s) => format!(
            "running on {bind}:{} (mode={}, tld={})",
            s.port, s.mode, s.tld
        ),
        None => format!("not running on {bind}:{port} (start with `hanzo link browser`)"),
    }
}

// ── HTTP Request Parsing & Tunnel Handling ───────────────────────────────────

struct ParsedRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    trailing: Vec<u8>,
}

impl ParsedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

enum ReadError {
    Eof,
    TooLarge,
    Malformed,
    Timeout,
}

async fn read_http_head(stream: &mut TcpStream) -> std::result::Result<ParsedRequest, ReadError> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(ReadError::TooLarge);
        }
        let read_res = tokio::time::timeout(HEADER_READ_TIMEOUT, stream.read(&mut tmp)).await;
        match read_res {
            Err(_) => return Err(ReadError::Timeout),
            Ok(Err(_)) => return Err(ReadError::Eof),
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return Err(ReadError::Eof);
                }
                return Err(ReadError::Malformed);
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
        }
    };

    let head_str = std::str::from_utf8(&buf[..head_end]).map_err(|_| ReadError::Malformed)?;
    let trailing = buf[head_end + 4..].to_vec();
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().ok_or(ReadError::Malformed)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(ReadError::Malformed)?.to_string();
    let target = parts.next().ok_or(ReadError::Malformed)?.to_string();
    let version = parts.next().ok_or(ReadError::Malformed)?.to_string();
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(ReadError::Malformed);
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or(ReadError::Malformed)?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }

    Ok(ParsedRequest {
        method,
        target,
        version,
        headers,
        trailing,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parse `<host>:<port>` for HTTP `CONNECT`.
fn parse_connect_authority(authority: &str) -> std::result::Result<(&str, u16), &'static str> {
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err("malformed CONNECT authority");
    }
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (inner, after) = rest
            .split_once("]:")
            .ok_or("malformed bracketed CONNECT authority")?;
        // Include brackets so IPv6 literals are preserved and rejected cleanly by is_zt_host.
        let host_len = inner.len() + 2;
        (&authority[..host_len], after)
    } else {
        authority
            .rsplit_once(':')
            .ok_or("CONNECT authority requires host:port")?
    };
    if host.is_empty() {
        return Err("empty host in CONNECT authority");
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid port in CONNECT authority")?;
    if port == 0 {
        return Err("port 0 is not allowed");
    }
    Ok((host, port))
}

/// Parse `http://<host>[:port][/path[?query]]` for direct HTTP proxy requests.
fn parse_http_proxy_uri(
    uri: &str,
) -> std::result::Result<(String, u16, String, String), &'static str> {
    let rest = if uri.len() >= 7 && uri[..7].eq_ignore_ascii_case("http://") {
        &uri[7..]
    } else {
        return Err("only http:// absolute-URI proxy requests or CONNECT are supported");
    };
    let split_at = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_at];
    let raw_path = &rest[split_at..];
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("invalid authority in proxy URI");
    }
    let (host, port) = parse_host_optional_port(authority, 80)?;
    let path_and_query = if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('?') {
        format!("/{raw_path}")
    } else {
        raw_path.to_string()
    };
    Ok((host.to_string(), port, path_and_query, authority.to_string()))
}

fn parse_host_optional_port(
    authority: &str,
    default_port: u16,
) -> std::result::Result<(&str, u16), &'static str> {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((inner, after)) = rest.split_once(']') {
            let host_slice = &authority[..inner.len() + 2];
            if after.is_empty() {
                return Ok((host_slice, default_port));
            }
            let port_str = after
                .strip_prefix(':')
                .ok_or("malformed bracketed host:port")?;
            let port: u16 = port_str.parse().map_err(|_| "invalid port")?;
            if port == 0 {
                return Err("port 0 is not allowed");
            }
            return Ok((host_slice, port));
        }
        return Err("unclosed bracket in host");
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err("empty host");
        }
        let port: u16 = port_str.parse().map_err(|_| "invalid port")?;
        if port == 0 {
            return Err("port 0 is not allowed");
        }
        Ok((host, port))
    } else {
        if authority.is_empty() {
            return Err("empty host");
        }
        Ok((authority, default_port))
    }
}

async fn handle_connection<D: ZtDialer>(
    mut client: TcpStream,
    listen_port: u16,
    dialer: Arc<D>,
    shutdown: watch::Receiver<bool>,
) {
    let req = match read_http_head(&mut client).await {
        Ok(req) => req,
        Err(ReadError::Eof | ReadError::Timeout) => return,
        Err(ReadError::TooLarge) => {
            let _ = write_json_response(
                &mut client,
                431,
                "Request Header Fields Too Large",
                r#"{"error":"header_too_large"}"#,
                None,
            )
            .await;
            return;
        }
        Err(ReadError::Malformed) => {
            let _ = write_json_response(
                &mut client,
                400,
                "Bad Request",
                r#"{"error":"bad_request"}"#,
                None,
            )
            .await;
            return;
        }
    };

    if req.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(&mut client, &req, &dialer, shutdown).await;
        return;
    }

    if req.target.starts_with('/') {
        let path = req.target.split('?').next().unwrap_or(&req.target);
        let host_hdr = req.header("host");
        let host_only = host_hdr
            .and_then(|h| parse_host_optional_port(h, 80).ok())
            .map(|(h, _)| h);

        if matches!(path, "/healthz" | "/v1/zt/status")
            && !host_only.is_some_and(is_zt_host)
        {
            handle_status_probe(&mut client, &req, listen_port).await;
            return;
        }

        if let Some(hdr) = host_hdr {
            if let Ok((host, port)) = parse_host_optional_port(hdr, 80) {
                if is_zt_host(host) {
                    let host_owned = host.to_string();
                    let authority = hdr.to_string();
                    handle_direct_http(
                        &mut client,
                        &req,
                        &host_owned,
                        port,
                        &req.target,
                        &authority,
                        &dialer,
                        shutdown,
                    )
                    .await;
                    return;
                }
                if !is_loopback_host_name(host) {
                    let _ = write_forbidden_non_zt(&mut client, host).await;
                    return;
                }
            }
        }

        let _ = write_json_response(
            &mut client,
            404,
            "Not Found",
            r#"{"error":"not_found"}"#,
            None,
        )
        .await;
        return;
    }

    // Absolute-URI HTTP proxy request (`GET http://<service>.zt/...`).
    let (host, port, path_and_query, authority) = match parse_http_proxy_uri(&req.target) {
        Ok(parsed) => parsed,
        Err(reason) => {
            let body = serde_json::json!({ "error": "bad_request", "detail": reason }).to_string();
            let _ = write_json_response(&mut client, 400, "Bad Request", &body, None).await;
            return;
        }
    };
    if !is_zt_host(&host) {
        let _ = write_forbidden_non_zt(&mut client, &host).await;
        return;
    }

    handle_direct_http(
        &mut client,
        &req,
        &host,
        port,
        &path_and_query,
        &authority,
        &dialer,
        shutdown,
    )
    .await;
}

fn is_loopback_host_name(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

async fn handle_status_probe(client: &mut TcpStream, req: &ParsedRequest, listen_port: u16) {
    let cors_origin = req
        .header("origin")
        .filter(|origin| allowed_extension_origin(origin));

    if req.method.eq_ignore_ascii_case("OPTIONS") {
        let mut resp = String::from("HTTP/1.1 204 No Content\r\n");
        if let Some(origin) = cors_origin {
            resp.push_str(&format!(
                "Access-Control-Allow-Origin: {origin}\r\n\
                 Vary: Origin\r\n\
                 Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n\
                 Access-Control-Allow-Headers: Content-Type\r\n"
            ));
        }
        resp.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = client.write_all(resp.as_bytes()).await;
        let _ = client.flush().await;
        return;
    }

    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        let _ = write_json_response(
            client,
            405,
            "Method Not Allowed",
            r#"{"error":"method_not_allowed"}"#,
            cors_origin,
        )
        .await;
        return;
    }

    let body = serde_json::to_string(&ProxyStatus::live(listen_port))
        .unwrap_or_else(|_| r#"{"ok":true,"mode":"local-zt","port":9998,"tld":".zt"}"#.to_string());
    if req.method.eq_ignore_ascii_case("HEAD") {
        let _ = write_head_response(client, 200, "OK", body.len(), cors_origin).await;
    } else {
        let _ = write_json_response(client, 200, "OK", &body, cors_origin).await;
    }
}

async fn handle_connect<D: ZtDialer>(
    client: &mut TcpStream,
    req: &ParsedRequest,
    dialer: &Arc<D>,
    shutdown: watch::Receiver<bool>,
) {
    let (host, port) = match parse_connect_authority(&req.target) {
        Ok(parsed) => parsed,
        Err(reason) => {
            let body = serde_json::json!({ "error": "bad_request", "detail": reason }).to_string();
            let _ = write_json_response(client, 400, "Bad Request", &body, None).await;
            return;
        }
    };
    let Some(canonical_host) = canonical_zt_host(host) else {
        let _ = write_forbidden_non_zt(client, host).await;
        return;
    };

    let mut upstream = match dial_with_timeout(dialer, &canonical_host, port).await {
        Ok(s) => s,
        Err((status, reason, detail)) => {
            let body = serde_json::json!({ "error": "dial_failed", "detail": detail }).to_string();
            let _ = write_json_response(client, status, reason, &body, None).await;
            return;
        }
    };

    let established =
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: hanzo-zt-browser-proxy\r\n\r\n";
    if client.write_all(established).await.is_err() || client.flush().await.is_err() {
        return;
    }
    if !req.trailing.is_empty()
        && (upstream.write_all(&req.trailing).await.is_err() || upstream.flush().await.is_err())
    {
        return;
    }

    tunnel_bidirectional(client, &mut upstream, shutdown, &canonical_host, port).await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_direct_http<D: ZtDialer>(
    client: &mut TcpStream,
    req: &ParsedRequest,
    host: &str,
    port: u16,
    path_and_query: &str,
    authority: &str,
    dialer: &Arc<D>,
    shutdown: watch::Receiver<bool>,
) {
    let Some(canonical_host) = canonical_zt_host(host) else {
        let _ = write_forbidden_non_zt(client, host).await;
        return;
    };

    let mut upstream = match dial_with_timeout(dialer, &canonical_host, port).await {
        Ok(s) => s,
        Err((status, reason, detail)) => {
            let body = serde_json::json!({ "error": "dial_failed", "detail": detail }).to_string();
            let _ = write_json_response(client, status, reason, &body, None).await;
            return;
        }
    };

    let is_upgrade = req
        .header("connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"))
        || req.header("upgrade").is_some();

    let mut out = format!("{} {} {}\r\n", req.method, path_and_query, req.version);
    let mut saw_host = false;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("proxy-authenticate")
        {
            continue;
        }
        if k.eq_ignore_ascii_case("connection") && !is_upgrade {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !saw_host {
        out.push_str(&format!("Host: {authority}\r\n"));
    }
    if !is_upgrade {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");

    let mut wire = out.into_bytes();
    if !req.trailing.is_empty() {
        wire.extend_from_slice(&req.trailing);
    }
    if upstream.write_all(&wire).await.is_err() || upstream.flush().await.is_err() {
        return;
    }

    tunnel_bidirectional(client, &mut upstream, shutdown, &canonical_host, port).await;
}

async fn dial_with_timeout<D: ZtDialer>(
    dialer: &Arc<D>,
    host: &str,
    port: u16,
) -> std::result::Result<TcpStream, (u16, &'static str, String)> {
    match tokio::time::timeout(DIAL_TIMEOUT, dialer.dial(host, port)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) => Err((502, "Bad Gateway", format!("{err:#}"))),
        Err(_) => Err((
            504,
            "Gateway Timeout",
            format!("timed out dialing {host}:{port} over Hanzo ZT"),
        )),
    }
}

async fn tunnel_bidirectional(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    mut shutdown: watch::Receiver<bool>,
    host: &str,
    port: u16,
) {
    if *shutdown.borrow() {
        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;
        return;
    }
    tokio::select! {
        res = tokio::io::copy_bidirectional(client, upstream) => {
            if let Err(e) = res {
                tracing::debug!(".zt tunnel closed for {host}:{port}: {e}");
            }
        }
        _ = shutdown.changed() => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
    }
}

async fn write_forbidden_non_zt(client: &mut TcpStream, host: &str) -> std::io::Result<()> {
    let body = serde_json::json!({
        "error": "forbidden",
        "detail": format!("refusing non-.zt host {host:?}: only *.zt targets are permitted")
    })
    .to_string();
    write_json_response(client, 403, "Forbidden", &body, None).await
}

async fn write_json_response(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    cors_origin: Option<&str>,
) -> std::io::Result<()> {
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n",
        body.len()
    );
    if let Some(origin) = cors_origin {
        resp.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"
        ));
    }
    resp.push_str("Connection: close\r\n\r\n");
    resp.push_str(body);
    client.write_all(resp.as_bytes()).await?;
    client.flush().await
}

async fn write_head_response(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    content_length: usize,
    cors_origin: Option<&str>,
) -> std::io::Result<()> {
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {content_length}\r\n"
    );
    if let Some(origin) = cors_origin {
        resp.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"
        ));
    }
    resp.push_str("Connection: close\r\n\r\n");
    client.write_all(resp.as_bytes()).await?;
    client.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockDialer {
        targets: HashMap<(String, u16), SocketAddr>,
        calls: Arc<AtomicUsize>,
    }

    impl MockDialer {
        fn new(targets: impl IntoIterator<Item = ((&'static str, u16), SocketAddr)>) -> Self {
            Self {
                targets: targets
                    .into_iter()
                    .map(|((h, p), a)| ((h.to_string(), p), a))
                    .collect(),
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl ZtDialer for MockDialer {
        fn dial<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<TcpStream>> + Send + 'a>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let addr = self
                    .targets
                    .get(&(host.to_string(), port))
                    .copied()
                    .ok_or_else(|| anyhow!("no mock target for {host}:{port}"))?;
                Ok(TcpStream::connect(addr).await?)
            })
        }
    }

    async fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        s.flush().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn is_zt_host_allows_only_strict_zt_hostnames() {
        for allowed in [
            "zt",
            "ZT",
            "git.zt",
            "git.hanzo.zt",
            "sql.zt",
            "o11y.zt",
            "my-private-app.zt",
            "a.b.c.zt",
            "Git.Hanzo.ZT",
            "git.zt.",
        ] {
            assert!(is_zt_host(allowed), "expected allowed: {allowed:?}");
        }

        for rejected in [
            "",
            ".",
            ".zt",
            "git..zt",
            "git.zt..",
            "-bad.zt",
            "bad-.zt",
            "bad_name.zt",
            "evil.zt.com",
            "zt.com",
            "localhost",
            "localhost.localdomain",
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "[::1]",
            "example.com",
            "git.zt:443",
            "git.zt/path",
            "user@git.zt",
            " git.zt",
            "git.zt ",
        ] {
            assert!(!is_zt_host(rejected), "expected rejected: {rejected:?}");
        }
    }

    #[test]
    fn loopback_bind_enforcement_rejects_non_loopback_addresses() {
        assert_eq!(
            parse_loopback_bind("127.0.0.1", 9998).unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 9998))
        );
        assert!(parse_loopback_bind("::1", 9998).unwrap().ip().is_loopback());
        assert!(parse_loopback_bind("[::1]", 9998).unwrap().ip().is_loopback());

        for bad in [
            "0.0.0.0",
            "::",
            "192.168.1.10",
            "10.0.0.5",
            "169.254.169.254",
            "8.8.8.8",
            "example.com",
            "localhost",
            "",
        ] {
            let err = parse_loopback_bind(bad, 9998).unwrap_err();
            assert!(
                err.to_string().contains("non-loopback"),
                "expected loopback error for {bad:?}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn spawn_proxy_refuses_non_loopback_bind() {
        let dialer = Arc::new(MockDialer::new([]));
        let err = spawn_proxy("0.0.0.0", 0, dialer).await.err().unwrap();
        assert!(err.to_string().contains("non-loopback"), "{err}");
    }

    #[test]
    fn extension_cors_origins_are_strictly_restricted() {
        assert!(allowed_extension_origin("chrome-extension://abcdefghijklmnop"));
        assert!(allowed_extension_origin("moz-extension://1234-abcd-5678"));
        assert!(allowed_extension_origin("safari-web-extension://hanzo.ext"));

        for bad in [
            "https://example.com",
            "http://127.0.0.1:9998",
            "http://localhost:3000",
            "chrome-extension://",
            "chrome-extension://bad\r\nInjected: 1",
            "chrome-extension://bad/path",
            "*",
        ] {
            assert!(!allowed_extension_origin(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn zt_service_name_and_service_map_validation() {
        assert_eq!(zt_service_name("git.zt", "hanzo").unwrap(), "git.hanzo");
        assert_eq!(
            zt_service_name("git.hanzo.zt", "acme").unwrap(),
            "git.hanzo"
        );
        assert_eq!(
            zt_service_name("my-private-app.zt", "acme").unwrap(),
            "my-private-app.acme"
        );
        assert!(zt_service_name("example.com", "hanzo").is_err());

        let map = parse_service_map("git.zt=127.0.0.1:8443,sql.zt=100.64.0.5:5432").unwrap();
        assert_eq!(
            map.get("git.zt"),
            Some(&SocketAddr::from(([127, 0, 0, 1], 8443)))
        );
        assert_eq!(
            map.get("sql.zt"),
            Some(&SocketAddr::from(([100, 64, 0, 5], 5432)))
        );
        assert!(parse_service_map("example.com=127.0.0.1:80").is_err());
        assert!(parse_service_map("git.zt=8.8.8.8:443").is_err());
        assert!(is_zt_cgnat(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))));
        assert!(is_zt_cgnat(IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254))));
        assert!(!is_zt_cgnat(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
        assert!(!is_zt_cgnat(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    }

    #[tokio::test]
    async fn healthz_and_zt_status_return_expected_json_and_extension_cors() {
        let dialer = Arc::new(MockDialer::new([]));
        let proxy = spawn_proxy("127.0.0.1", 0, dialer).await.unwrap();
        let port = proxy.addr.port();

        for path in ["/healthz", "/v1/zt/status"] {
            let req = format!(
                "GET {path} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Origin: chrome-extension://hanzoext123\r\n\
                 Connection: close\r\n\r\n"
            );
            let resp = send_raw(proxy.addr, req.as_bytes()).await;
            let (head, body) = resp.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
            assert!(
                head.contains("Access-Control-Allow-Origin: chrome-extension://hanzoext123"),
                "{head}"
            );
            let parsed: ProxyStatus = serde_json::from_str(body).unwrap();
            assert_eq!(
                parsed,
                ProxyStatus {
                    ok: true,
                    mode: "local-zt".into(),
                    port,
                    tld: ".zt".into(),
                }
            );
        }

        // Untrusted web origin gets NO Access-Control-Allow-Origin header.
        let evil_req = format!(
            "GET /v1/zt/status HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: https://evil.example\r\n\
             Connection: close\r\n\r\n"
        );
        let evil_resp = send_raw(proxy.addr, evil_req.as_bytes()).await;
        assert!(!evil_resp.contains("Access-Control-Allow-Origin"), "{evil_resp}");

        // OPTIONS preflight for Firefox extension origin succeeds with 204.
        let opt_req = format!(
            "OPTIONS /v1/zt/status HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: moz-extension://abc-123\r\n\
             Connection: close\r\n\r\n"
        );
        let opt_resp = send_raw(proxy.addr, opt_req.as_bytes()).await;
        assert!(opt_resp.starts_with("HTTP/1.1 204 No Content"), "{opt_resp}");
        assert!(
            opt_resp.contains("Access-Control-Allow-Origin: moz-extension://abc-123"),
            "{opt_resp}"
        );

        // Built-in probe_status helper detects the live proxy in <5ms.
        let probed = probe_status("127.0.0.1", port).await.expect("live probe");
        assert_eq!(probed.port, port);
        assert_eq!(probed.mode, "local-zt");
        assert_eq!(probed.tld, ".zt");
        assert!(format_status_line(Some(&probed), "127.0.0.1", port).contains("running on"));

        proxy.shutdown().await;
        assert!(probe_status("127.0.0.1", port).await.is_none());
    }

    #[tokio::test]
    async fn non_zt_targets_are_rejected_with_403_and_never_dialed() {
        let dialer = Arc::new(MockDialer::new([]));
        let calls = dialer.calls.clone();
        let proxy = spawn_proxy("127.0.0.1", 0, dialer).await.unwrap();

        for target in [
            "evil.zt.com:443",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "[::1]:443",
            "localhost:8080",
            "example.com:443",
        ] {
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            let resp = send_raw(proxy.addr, req.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "CONNECT {target} must return 403, got: {resp}"
            );
        }

        for url in [
            "http://evil.zt.com/secret",
            "http://127.0.0.1:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://example.com/",
        ] {
            let req = format!("GET {url} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let resp = send_raw(proxy.addr, req.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "GET {url} must return 403, got: {resp}"
            );
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "dialer must never be called for rejected non-.zt hosts"
        );
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn connect_git_zt_443_tunnels_bidirectionally_against_mock_target() {
        // Mock echo backend representing the remote `git.zt:443` service.
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"HELLO-FROM-BROWSER-TLS");
            sock.write_all(b"ACK-FROM-GIT-ZT-443").await.unwrap();
            sock.flush().await.unwrap();
            let n2 = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n2], b"SECOND-FRAME");
            sock.write_all(b"SECOND-ACK").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let dialer = Arc::new(MockDialer::new([(("git.zt", 443), backend_addr)]));
        let calls = dialer.calls.clone();
        let proxy = spawn_proxy("127.0.0.1", 0, dialer).await.unwrap();

        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client
            .write_all(b"CONNECT git.zt:443 HTTP/1.1\r\nHost: git.zt:443\r\n\r\n")
            .await
            .unwrap();
        client.flush().await.unwrap();

        // Read the 200 Connection Established header.
        let mut hdr = Vec::new();
        let mut byte = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            let n = client.read(&mut byte).await.unwrap();
            assert_eq!(n, 1);
            hdr.push(byte[0]);
        }
        let hdr_str = String::from_utf8(hdr).unwrap();
        assert!(
            hdr_str.starts_with("HTTP/1.1 200 Connection Established"),
            "{hdr_str}"
        );

        // Stream bidirectionally through the CONNECT tunnel.
        client.write_all(b"HELLO-FROM-BROWSER-TLS").await.unwrap();
        client.flush().await.unwrap();
        let mut reply = [0u8; 64];
        let n = client.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], b"ACK-FROM-GIT-ZT-443");

        client.write_all(b"SECOND-FRAME").await.unwrap();
        client.flush().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"SECOND-ACK");

        backend_task.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn direct_http_requests_to_zt_hosts_are_forwarded_cleanly() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 512];
            while !buf.ends_with(br#"{"sql":"SELECT 1"}"#) {
                let n = sock.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF reading forwarded POST");
                buf.extend_from_slice(&chunk[..n]);
            }
            let req = String::from_utf8_lossy(&buf);
            assert!(req.starts_with("POST /v1/query?fmt=json HTTP/1.1\r\n"), "{req}");
            assert!(req.contains("Host: sql.zt:8080\r\n"), "{req}");
            assert!(!req.to_ascii_lowercase().contains("proxy-connection"), "{req}");
            assert!(req.ends_with(r#"{"sql":"SELECT 1"}"#), "{req}");
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"rows\":1}";
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let dialer = Arc::new(MockDialer::new([(("sql.zt", 8080), backend_addr)]));
        let proxy = spawn_proxy("127.0.0.1", 0, dialer).await.unwrap();

        let body = r#"{"sql":"SELECT 1"}"#;
        let req = format!(
            "POST http://sql.zt:8080/v1/query?fmt=json HTTP/1.1\r\n\
             Host: sql.zt:8080\r\n\
             Proxy-Connection: keep-alive\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = send_raw(proxy.addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.ends_with(r#"{"rows":1}"#), "{resp}");

        backend_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[test]
    fn cli_parses_hanzo_link_browser_defaults_and_flags() {
        use clap::Parser;

        let default_cli =
            crate::Cli::try_parse_from(["hanzo", "link", "browser"]).expect("default parse");
        let Some(crate::Commands::Link {
            command: Some(crate::LinkCommands::Browser { port, bind, .. }),
            ..
        }) = default_cli.command
        else {
            panic!("expected LinkCommands::Browser");
        };
        assert_eq!(port, DEFAULT_PORT);
        assert_eq!(bind, DEFAULT_BIND);

        let custom_cli = crate::Cli::try_parse_from([
            "hanzo",
            "link",
            "browser",
            "--port",
            "19998",
            "--bind",
            "::1",
        ])
        .expect("custom flags parse");
        let Some(crate::Commands::Link {
            command: Some(crate::LinkCommands::Browser { port, bind, .. }),
            ..
        }) = custom_cli.command
        else {
            panic!("expected LinkCommands::Browser");
        };
        assert_eq!(port, 19998);
        assert_eq!(bind, "::1");
    }
}
