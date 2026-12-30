//! Pure Binary Zero-Copy ZAP (`ZAP\0` v2) over Binary WebSocket (`OP_BIN = 0x2`).
//!
//! Powered by `hanzoai/zap` (`::zap::ws::tokio_ws`) — zero duplicate SHA-1, Base64,
//! or RFC 6455 WebSocket code, zero `ZAP-HTTP`, zero `"HTTP/1.1"` inside ZAP frames:
//! - Connects to local `hanzod.zap.sock` Unix socket, loopback TCP (`zap://127.0.0.1[:port]`),
//!   or Pure-PQ TLS 1.3 (`zap+pq://host[:port]`), upgrades to an RFC 6455 Binary WebSocket
//!   (`Sec-WebSocket-Protocol: zap`), and exchanges pure binary `ZAP\0` v2
//!   `FRAME_RPC_REQ (0x10)` / `FRAME_RPC_RESP (0x11)` frames inside `OP_BIN (0x2)`.

use anyhow::{anyhow, bail, Context, Result};
use hanzo_client::{Method, Reply};
use serde_json::Value;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

const MAGIC: &[u8; 4] = b"ZAP\0";
const HEADER: usize = 16;
const VERSION_2: u16 = 2;

/// Pure binary `ZAP\0` v2 RPC frame kinds (`flags >> 8`).
pub(crate) const FRAME_RPC_REQ: u16 = 0x10;
pub(crate) const FRAME_RPC_RESP: u16 = 0x11;
pub(crate) const FRAME_STREAM_HEAD: u16 = 0x12;

const REQ_ROOT_SIZE: usize = 40;
const REQ_VERB: usize = 0;
const REQ_ID: usize = 4;
const REQ_TARGET: usize = 8;
const REQ_BEARER: usize = 16;
const REQ_ORG: usize = 24;
const REQ_PAYLOAD: usize = 32;

const RESP_ROOT_SIZE: usize = 24;
const RESP_STATUS: usize = 0;
const RESP_PAYLOAD: usize = 16;

#[cfg(test)]
const WS_OP_BIN: u8 = ::zap::ws::OP_BIN;

/// Default port for remote TLS Pure-PQ ZAP endpoints (`zap+pq://host`).
pub(crate) const DEFAULT_ZAP_TLS_PORT: u16 = 9651;
/// Default port for loopback plaintext ZAP endpoints (`zap://127.0.0.1`).
pub(crate) const DEFAULT_ZAP_TCP_PORT: u16 = 9650;

/// A validated ZAP transport endpoint (cross-platform, Windows-safe).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZapEndpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    /// Loopback-only TCP Binary ZAP WebSocket (cross-platform local daemon transport).
    TcpLoopback { host: String, port: u16 },
    /// Remote or local TLS 1.3 Pure-PQ Binary ZAP WebSocket (`zap+pq://`, `zaps://`, `zap+tls://`).
    Tls {
        host: String,
        port: u16,
        sni: String,
    },
}

impl ZapEndpoint {
    /// Human-readable display URI for diagnostics and error messages.
    pub fn display_uri(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => format!("unix://{}", p.display()),
            Self::TcpLoopback { host, port } => format!("zap://{host}:{port}"),
            Self::Tls { host, port, .. } => format!("zap+pq://{host}:{port}"),
        }
    }

    /// Approximate HTTP fallback base URL (used only for SSE streams that require HTTP).
    pub fn http_fallback_base(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => format!("http://{}", crate::commands::host::http_addr()),
            Self::TcpLoopback { .. } => format!("http://{}", crate::commands::host::http_addr()),
            Self::Tls { host, .. } => format!("https://{host}"),
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let authority = authority.split('/').next().unwrap_or(authority).trim();
    if authority.is_empty() {
        bail!("ZAP endpoint is missing a host");
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            bail!("malformed IPv6 host in ZAP endpoint `{authority}`");
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .with_context(|| format!("invalid port `{p}` in ZAP endpoint"))?
        } else if after.is_empty() {
            default_port
        } else {
            bail!("unexpected trailing characters `{after}` in ZAP endpoint");
        };
        if host.is_empty() {
            bail!("empty IPv6 host in ZAP endpoint");
        }
        return Ok((host.to_string(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if !host.contains(':') {
            let port = port_str
                .parse::<u16>()
                .with_context(|| format!("invalid port `{port_str}` in ZAP endpoint"))?;
            if host.is_empty() {
                bail!("empty host in ZAP endpoint");
            }
            return Ok((host.to_string(), port));
        }
    }
    Ok((authority.to_string(), default_port))
}

/// Parse a ZAP endpoint URI (`zap+pq://`, `zaps://`, `zap+tls://`, loopback `zap://`,
/// or `unix://` / filesystem path on Unix). Rejects remote plaintext `zap://` fail-closed.
pub fn parse_endpoint(raw: &str) -> Result<ZapEndpoint> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("ZAP endpoint cannot be empty");
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("zap+pq://")
        || lower.starts_with("zaps://")
        || lower.starts_with("zap+tls://")
    {
        let rest = s.split_once("://").map(|(_, r)| r).unwrap_or_default();
        let (host, port) = parse_host_port(rest, DEFAULT_ZAP_TLS_PORT)?;
        let sni = host.clone();
        return Ok(ZapEndpoint::Tls { host, port, sni });
    }
    if lower.starts_with("zap://") || lower.starts_with("zap+tcp://") {
        let rest = s.split_once("://").map(|(_, r)| r).unwrap_or_default();
        let (host, port) = parse_host_port(rest, DEFAULT_ZAP_TCP_PORT)?;
        if !is_loopback_host(&host) {
            bail!(
                "fail-closed: remote plaintext ZAP endpoint `{s}` is forbidden; use `zap+pq://{host}:{port}`"
            );
        }
        return Ok(ZapEndpoint::TcpLoopback { host, port });
    }
    if lower.starts_with("unix://") || lower.starts_with("zap+unix://") {
        let path = s.split_once("://").map(|(_, r)| r).unwrap_or_default();
        if path.is_empty() {
            bail!("unix ZAP endpoint is missing a socket path");
        }
        #[cfg(unix)]
        {
            return Ok(ZapEndpoint::Unix(PathBuf::from(path)));
        }
        #[cfg(not(unix))]
        {
            bail!("unix socket ZAP endpoints are not supported on this platform; use zap+pq:// or zap://127.0.0.1:PORT");
        }
    }
    #[cfg(unix)]
    if s.starts_with('/') {
        return Ok(ZapEndpoint::Unix(PathBuf::from(s)));
    }
    bail!(
        "unsupported ZAP endpoint `{s}` (expected `zap+pq://host[:port]`, loopback `zap://127.0.0.1[:port]`, or `unix:///path`)"
    )
}

/// Raw configured ZAP endpoint string from environment (`HANZO_ZAP_ENDPOINT` /
/// `HANZO_ZAP_URL`) or the network descriptor's `zap` field.
pub(crate) fn configured_endpoint_raw_for_network(
    net: &crate::config::StoredNetwork,
) -> Option<String> {
    for var in ["HANZO_ZAP_ENDPOINT", "HANZO_ZAP_URL"] {
        if let Ok(v) = std::env::var(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    net.zap
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parsed ZAP endpoint for `net`, if configured via env or network config.
pub(crate) fn configured_endpoint_for_network(
    net: &crate::config::StoredNetwork,
) -> Result<Option<ZapEndpoint>> {
    match configured_endpoint_raw_for_network(net) {
        Some(raw) => Ok(Some(parse_endpoint(&raw)?)),
        None => Ok(None),
    }
}

/// Parsed ZAP endpoint from environment (`HANZO_ZAP_ENDPOINT` / `HANZO_ZAP_URL`), if set.
pub(crate) fn configured_env_endpoint() -> Result<Option<ZapEndpoint>> {
    for var in ["HANZO_ZAP_ENDPOINT", "HANZO_ZAP_URL"] {
        if let Ok(v) = std::env::var(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Ok(Some(parse_endpoint(trimmed)?));
            }
        }
    }
    Ok(None)
}

fn tls_client_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CONFIG.get() {
        return Ok(Arc::clone(cfg));
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configuring TLS 1.3 for Pure-PQ ZAP")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let arc = Arc::new(cfg);
    let _ = CONFIG.set(Arc::clone(&arc));
    Ok(arc)
}

#[inline]
fn verb_code(method: &str) -> u8 {
    match method {
        m if m.eq_ignore_ascii_case("GET") => 0,
        m if m.eq_ignore_ascii_case("POST") => 1,
        m if m.eq_ignore_ascii_case("PUT") => 2,
        m if m.eq_ignore_ascii_case("DELETE") => 3,
        m if m.eq_ignore_ascii_case("PATCH") => 4,
        m if m.eq_ignore_ascii_case("HEAD") => 5,
        m if m.eq_ignore_ascii_case("OPTIONS") => 6,
        _ => 0,
    }
}

#[cfg(test)]
pub(crate) fn ws_accept_key(key: &str) -> String {
    ::zap::ws::accept_key(key)
}

#[cfg(unix)]
pub(crate) async fn send(
    sock: &Path,
    method: &Method,
    target: &str,
    token: &str,
    body: Option<&Value>,
) -> Result<Reply> {
    send_with_org(sock, method, target, token, None, body).await
}

#[cfg(unix)]
pub(crate) async fn send_with_org(
    sock: &Path,
    method: &Method,
    target: &str,
    token: &str,
    org: Option<&str>,
    body: Option<&Value>,
) -> Result<Reply> {
    send_endpoint_with_org(
        &ZapEndpoint::Unix(sock.to_path_buf()),
        method,
        target,
        token,
        org,
        body,
    )
    .await
}

#[cfg(unix)]
pub(crate) async fn send_bytes_with_org(
    sock: &Path,
    method: &Method,
    target: &str,
    token: &str,
    org: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Vec<u8>)> {
    send_endpoint_bytes_with_org(
        &ZapEndpoint::Unix(sock.to_path_buf()),
        method,
        target,
        token,
        org,
        body,
    )
    .await
}

/// Send one request over any validated [`ZapEndpoint`] (Unix, loopback TCP, or TLS 1.3 Pure-PQ).
pub(crate) async fn send_endpoint_with_org(
    endpoint: &ZapEndpoint,
    method: &Method,
    target: &str,
    token: &str,
    org: Option<&str>,
    body: Option<&Value>,
) -> Result<Reply> {
    let (status, body) =
        send_endpoint_bytes_with_org(endpoint, method, target, token, org, body).await?;
    if body.is_empty() {
        return Ok(Reply {
            status,
            body: Value::Null,
        });
    }
    let value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()));
    Ok(Reply {
        status,
        body: value,
    })
}

/// Send one request over any validated [`ZapEndpoint`] and return `(status, raw_body)`.
pub(crate) async fn send_endpoint_bytes_with_org(
    endpoint: &ZapEndpoint,
    method: &Method,
    target: &str,
    token: &str,
    org: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Vec<u8>)> {
    let payload = match body {
        Some(v) => serde_json::to_vec(v).context("encoding request payload")?,
        None => Vec::new(),
    };
    let frame = encode_rpc_request(
        1,
        method.as_str(),
        target,
        token,
        org.unwrap_or(""),
        &payload,
    );
    match endpoint {
        #[cfg(unix)]
        ZapEndpoint::Unix(sock) => {
            let conn = UnixStream::connect(sock).await.with_context(|| {
                format!("connecting to the local cloud host at {}", sock.display())
            })?;
            let (rh, wh) = conn.into_split();
            exchange_ws_stream(rh, wh, "localhost", &frame).await
        }
        ZapEndpoint::TcpLoopback { host, port } => {
            let conn = TcpStream::connect((host.as_str(), *port))
                .await
                .with_context(|| format!("connecting to local ZAP host at {host}:{port}"))?;
            let _ = conn.set_nodelay(true);
            let (rh, wh) = conn.into_split();
            let host_hdr = format!("{host}:{port}");
            exchange_ws_stream(rh, wh, &host_hdr, &frame).await
        }
        ZapEndpoint::Tls { host, port, sni } => {
            let tcp = TcpStream::connect((host.as_str(), *port))
                .await
                .with_context(|| format!("connecting to Pure-PQ ZAP host at {host}:{port}"))?;
            let _ = tcp.set_nodelay(true);
            let server_name = rustls::pki_types::ServerName::try_from(sni.clone())
                .map_err(|_| anyhow!("invalid TLS server name `{sni}`"))?;
            let connector = tokio_rustls::TlsConnector::from(tls_client_config()?);
            let tls = connector
                .connect(server_name, tcp)
                .await
                .with_context(|| format!("TLS 1.3 handshake failed for ZAP host {host}:{port}"))?;
            let (rh, wh) = tokio::io::split(tls);
            let host_hdr = format!("{host}:{port}");
            exchange_ws_stream(rh, wh, &host_hdr, &frame).await
        }
    }
}

async fn exchange_ws_stream<R, W>(
    rh: R,
    mut wh: W,
    host_hdr: &str,
    frame: &[u8],
) -> Result<(u16, Vec<u8>)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(64 * 1024, rh);
    ::zap::ws::tokio_ws::connect_handshake(
        &mut reader,
        &mut wh,
        host_hdr,
        "/v1/ws",
        *b"hanzo-cli-local!",
    )
    .await
    .context("upgrading ZAP Binary WebSocket")?;
    let mut scratch = Vec::new();
    ::zap::ws::tokio_ws::write_client_bin(&mut wh, frame, [0x5A, 0x41, 0x50, 0x02], &mut scratch)
        .await
        .context("sending binary ZAP frame")?;
    let mut reply = Vec::new();
    let ok = ::zap::ws::tokio_ws::read_bin_into(&mut reader, &mut wh, true, &mut reply)
        .await
        .context("reading binary ZAP response frame")?;
    if !ok {
        bail!("ZAP WebSocket closed before response");
    }
    let (status, body) = decode_rpc_response(&reply)?;
    Ok((status, body.to_vec()))
}

#[cfg(not(unix))]
pub(crate) async fn send_ws_bytes_with_org(
    addr: &str,
    method: &Method,
    target: &str,
    token: &str,
    org: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Vec<u8>)> {
    let conn = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting to the local cloud host at {addr}"))?;
    let _ = conn.set_nodelay(true);
    let payload = match body {
        Some(v) => serde_json::to_vec(v).context("encoding request payload")?,
        None => Vec::new(),
    };
    let frame = encode_rpc_request(
        1,
        method.as_str(),
        target,
        token,
        org.unwrap_or(""),
        &payload,
    );
    let (rh, wh) = conn.into_split();
    exchange_ws_stream(rh, wh, addr, &frame).await
}

#[cfg(not(unix))]
pub(crate) async fn send_ws_addr(
    addr: &str,
    method: &Method,
    target: &str,
    token: &str,
    org: Option<&str>,
    body: Option<&Value>,
) -> Result<Reply> {
    let (status, body) = send_ws_bytes_with_org(addr, method, target, token, org, body).await?;
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()))
    };
    Ok(Reply {
        status,
        body: value,
    })
}

// ---- Pure Binary Zero-Copy `ZAP\0` v2 RPC Codec -----------------------------

pub(crate) fn encode_rpc_request(
    req_id: u32,
    method: &str,
    target: &str,
    token: &str,
    org: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = Vec::with_capacity(
        HEADER + REQ_ROOT_SIZE + target.len() + token.len() + org.len() + payload.len() + 8,
    );
    f.extend_from_slice(MAGIC);
    f.extend_from_slice(&VERSION_2.to_le_bytes());
    f.extend_from_slice(&(FRAME_RPC_REQ << 8).to_le_bytes());
    f.extend_from_slice(&(HEADER as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());

    let root = HEADER;
    f.resize(root + REQ_ROOT_SIZE, 0);
    f[root + REQ_VERB] = verb_code(method);
    f[root + REQ_ID..root + REQ_ID + 4].copy_from_slice(&req_id.to_le_bytes());

    put_var(&mut f, root + REQ_TARGET, target.as_bytes());
    put_var(&mut f, root + REQ_BEARER, token.as_bytes());
    put_var(&mut f, root + REQ_ORG, org.as_bytes());
    put_var(&mut f, root + REQ_PAYLOAD, payload);

    let padded = (f.len() + 7) & !7;
    f.resize(padded, 0);
    let size = f.len() as u32;
    f[12..16].copy_from_slice(&size.to_le_bytes());
    f
}

pub(crate) fn decode_rpc_response(f: &[u8]) -> Result<(u16, &[u8])> {
    if f.len() < HEADER {
        bail!("short ZAP v2 frame: {} bytes", f.len());
    }
    if &f[0..4] != MAGIC {
        bail!("not a ZAP frame (bad magic)");
    }
    let version = u16::from_le_bytes([f[4], f[5]]);
    if version != VERSION_2 {
        bail!("ZAP frame version {version} is unsupported (expected pure binary ZAP v2)");
    }
    match u16::from_le_bytes([f[6], f[7]]) >> 8 {
        FRAME_RPC_RESP => {}
        FRAME_STREAM_HEAD => {
            bail!("host streamed this response; unary ZAP client reads single-frame replies")
        }
        other => bail!("expected FRAME_RPC_RESP (0x11), got {other:#04x}"),
    }
    let root = u32::from_le_bytes([f[8], f[9], f[10], f[11]]) as usize;
    let size = u32::from_le_bytes([f[12], f[13], f[14], f[15]]) as usize;
    if size < HEADER || size > f.len() {
        bail!("frame declares {size} bytes but {} arrived", f.len());
    }
    if root < HEADER || (root & 7) != 0 || root + RESP_ROOT_SIZE > size {
        bail!("root object at {root} does not fit in {size}-byte ZAP v2 frame");
    }
    let status = u16::from_le_bytes([f[root + RESP_STATUS], f[root + RESP_STATUS + 1]]);
    let body = read_var(f, size, root + RESP_PAYLOAD)?;
    Ok((status, body))
}

fn put_var(f: &mut Vec<u8>, slot: usize, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let start = f.len();
    f.extend_from_slice(data);
    patch(f, slot, start, data.len());
}

fn patch(f: &mut [u8], slot: usize, start: usize, len: usize) {
    let rel = (start - slot) as u32;
    let l = len as u32;
    f[slot..slot + 4].copy_from_slice(&rel.to_le_bytes());
    f[slot + 4..slot + 8].copy_from_slice(&l.to_le_bytes());
}

fn read_var(f: &[u8], size: usize, slot: usize) -> Result<&[u8]> {
    if slot + 8 > size {
        bail!("slot at {slot} runs past {size}-byte frame");
    }
    let rel = u32::from_le_bytes([f[slot], f[slot + 1], f[slot + 2], f[slot + 3]]) as usize;
    let len = u32::from_le_bytes([f[slot + 4], f[slot + 5], f[slot + 6], f[slot + 7]]) as usize;
    if rel == 0 {
        if len != 0 {
            bail!("null pointer with non-zero length");
        }
        return Ok(&[]);
    }
    let start = slot
        .checked_add(rel)
        .ok_or_else(|| anyhow!("slot offset overflow"))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| anyhow!("slot length overflow"))?;
    if start < HEADER || end > size {
        bail!("field at {start}+{len} runs past {size}-byte frame");
    }
    Ok(&f[start..end])
}

#[cfg(all(test, unix))]
mod tests;
