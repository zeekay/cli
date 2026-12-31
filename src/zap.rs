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
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

pub(crate) mod pq_tls;

const MAGIC: &[u8; 4] = b"ZAP\0";
const HEADER: usize = 16;
const VERSION_1: u16 = 1;
const VERSION_2: u16 = 2;

/// Native binary ZAP message types carried in `flags >> 8` (`0x82`/`0x83`/`0x84`).
const MSG_OP_REQUEST: u16 = 0x82;
const MSG_OP_RESPONSE: u16 = 0x83;
const MSG_STREAM_FRAME: u16 = 0x84;

const EDGE_FLAG_STREAMING: u32 = 1 << 2;
const STREAM_FLAG_END: u32 = 1 << 1;

/// Fixed root object layouts (matching `lux.network/zap` / `zap-proto.io/zip`).
const OP_REQ_OP_ID: usize = 16;
const OP_REQ_HEADERS: usize = 48;
const OP_REQ_PAYLOAD: usize = 56;
const OP_REQ_SLOTS: usize = 64;

const OP_RESP_STATUS: usize = 0;
const OP_RESP_EDGE_FLAGS: usize = 4;
const OP_RESP_PAYLOAD: usize = 16;
const OP_RESP_SLOTS: usize = 24;

const SF_FLAGS: usize = 8;
const SF_DATA: usize = 24;
const SF_SLOTS: usize = 32;

/// Maximum inbound/outbound native binary ZAP frame size (64 MiB).
const MAX_FRAME: u32 = 64 << 20;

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

// ---- Pure Native Binary ZAP (0x82 / 0x83 / 0x84) over Pure-PQ mTLS 1.3 ------

/// Send a pre-encoded Pure Native Binary ZAP `OpRequest (0x82)` frame over a
/// Strict Pure-PQ mTLS 1.3 (`ML-KEM-1024` + `ML-DSA-65`, empty ALPN) TCP
/// connection to `addr` and return `(status, response_bytes)`.
pub(crate) async fn send_pure_pq_frame(
    addr: &str,
    bundle: &pq_tls::PurePqTlsBundle,
    frame: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let mut tls_stream = pq_tls::connect_pure_pq_tcp(addr, bundle, timeout).await?;
    tokio::time::timeout(timeout, send_over_stream(&mut tls_stream, frame))
        .await
        .with_context(|| format!("timed out exchanging Pure-PQ ZAP frame with {addr}"))?
}

/// Send one Pure Native Binary ZAP `OpRequest (0x82)` frame over a Strict Pure-PQ
/// mTLS 1.3 (`ML-KEM-1024` + `ML-DSA-65`, empty ALPN) TCP connection to `addr`
/// (e.g. `iam.zt:9653` or `cloud.zt:9653`) and return `(status, response_bytes)`.
pub(crate) async fn send_pure_pq_raw(
    addr: &str,
    bundle: &pq_tls::PurePqTlsBundle,
    method: &str,
    target: &str,
    headers: &[(&str, String)],
    payload: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let frame = encode_op_request(method, target, headers, payload);
    send_pure_pq_frame(addr, bundle, &frame, timeout).await
}

/// Exchange one `OpRequest (0x82)` -> `OpResponse (0x83)` (+ optional `0x84` stream
/// chunks) over any async byte stream (Unix socket or Pure-PQ mTLS 1.3 stream).
pub(crate) async fn send_over_stream<S>(conn: &mut S, frame: &[u8]) -> Result<(u16, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_frame(conn, frame)
        .await
        .context("sending the OpRequest frame")?;
    let reply = read_frame(conn)
        .await
        .context("reading the OpResponse frame")?;

    let (status, edge_flags, first_payload) = decode_op_response(&reply)?;
    if edge_flags & EDGE_FLAG_STREAMING != 0 {
        let mut out = first_payload.to_vec();
        loop {
            let chunk_frame = read_frame(conn)
                .await
                .context("reading native ZAP StreamFrame")?;
            let (flags, data) = decode_stream_frame(&chunk_frame)?;
            out.extend_from_slice(data);
            if flags & STREAM_FLAG_END != 0 {
                break;
            }
        }
        return Ok((status, out));
    }
    Ok((status, first_payload.to_vec()))
}

async fn write_frame<S: AsyncWrite + Unpin>(conn: &mut S, frame: &[u8]) -> Result<()> {
    conn.write_all(&(frame.len() as u32).to_be_bytes()).await?;
    conn.write_all(frame).await?;
    conn.flush().await?;
    Ok(())
}

async fn read_frame<S: AsyncRead + Unpin>(conn: &mut S) -> Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    conn.read_exact(&mut prefix).await?;
    let n = u32::from_be_bytes(prefix);
    if n == 0 || n > MAX_FRAME {
        bail!("invalid native ZAP frame length {n}");
    }
    let mut buf = vec![0u8; n as usize];
    conn.read_exact(&mut buf).await?;
    Ok(buf)
}

fn encode_binary_headers(headers: &[(&str, String)]) -> Vec<u8> {
    if headers.is_empty() {
        return Vec::new();
    }
    let count = headers.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + count * 32);
    out.extend_from_slice(&(count as u16).to_le_bytes());
    for (k, v) in headers.iter().take(count) {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let kl = kb.len().min(u16::MAX as usize);
        let vl = vb.len().min(u16::MAX as usize);
        out.extend_from_slice(&(kl as u16).to_le_bytes());
        out.extend_from_slice(&kb[..kl]);
        out.extend_from_slice(&(vl as u16).to_le_bytes());
        out.extend_from_slice(&vb[..vl]);
    }
    out
}

pub(crate) fn encode_op_request(
    method: &str,
    target: &str,
    headers: &[(&str, String)],
    payload: &[u8],
) -> Vec<u8> {
    let op_id = format!("{method} {target}");
    let hdr_bytes = encode_binary_headers(headers);

    let mut f =
        Vec::with_capacity(HEADER + OP_REQ_SLOTS + op_id.len() + hdr_bytes.len() + payload.len());
    f.extend_from_slice(MAGIC);
    f.extend_from_slice(&VERSION_2.to_le_bytes());
    f.extend_from_slice(&(MSG_OP_REQUEST << 8).to_le_bytes());
    f.extend_from_slice(&(HEADER as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());

    let obj = f.len();
    f.resize(obj + OP_REQ_SLOTS, 0);

    put_var(&mut f, obj + OP_REQ_OP_ID, op_id.as_bytes());
    put_var(&mut f, obj + OP_REQ_HEADERS, &hdr_bytes);
    put_var(&mut f, obj + OP_REQ_PAYLOAD, payload);

    let padded = (f.len() + 7) & !7;
    f.resize(padded, 0);
    let size = f.len() as u32;
    f[12..16].copy_from_slice(&size.to_le_bytes());
    f
}

fn parse_op_header(f: &[u8], expected_type: u16, min_slots: usize) -> Result<(usize, usize)> {
    if f.len() < HEADER {
        bail!("short ZAP v2 frame: {} bytes", f.len());
    }
    if &f[0..4] != MAGIC {
        bail!("not a ZAP frame (bad magic)");
    }
    let version = u16::from_le_bytes([f[4], f[5]]);
    if version != VERSION_1 && version != VERSION_2 {
        bail!("ZAP wire version {version} is not supported (expected 1 or 2)");
    }
    let msg_type = u16::from_le_bytes([f[6], f[7]]) >> 8;
    if msg_type != expected_type {
        bail!("unexpected native ZAP frame type {msg_type:#04x}, expected {expected_type:#04x}");
    }
    let root = u32::from_le_bytes([f[8], f[9], f[10], f[11]]) as usize;
    let size = u32::from_le_bytes([f[12], f[13], f[14], f[15]]) as usize;
    if size < HEADER || size > f.len() {
        bail!("frame declares {size} bytes but {} arrived", f.len());
    }
    if root < HEADER || root + min_slots > size {
        bail!("root object at {root} ({min_slots} bytes) does not fit in {size} bytes");
    }
    Ok((root, size))
}

/// Zero-copy decode of an `OpResponse (0x83)` frame into `(status, edge_flags, payload)`.
pub(crate) fn decode_op_response(f: &[u8]) -> Result<(u16, u32, &[u8])> {
    let (root, size) = parse_op_header(f, MSG_OP_RESPONSE, OP_RESP_SLOTS)?;
    let status_u32 = u32::from_le_bytes([
        f[root + OP_RESP_STATUS],
        f[root + OP_RESP_STATUS + 1],
        f[root + OP_RESP_STATUS + 2],
        f[root + OP_RESP_STATUS + 3],
    ]);
    let status = u16::try_from(if status_u32 == 0 { 200 } else { status_u32 }).unwrap_or(500);
    let edge_flags = u32::from_le_bytes([
        f[root + OP_RESP_EDGE_FLAGS],
        f[root + OP_RESP_EDGE_FLAGS + 1],
        f[root + OP_RESP_EDGE_FLAGS + 2],
        f[root + OP_RESP_EDGE_FLAGS + 3],
    ]);
    let payload = read_var(f, size, root + OP_RESP_PAYLOAD)?;
    Ok((status, edge_flags, payload))
}

/// Zero-copy decode of a `StreamFrame (0x84)` into `(flags, data)`.
fn decode_stream_frame(f: &[u8]) -> Result<(u32, &[u8])> {
    let (root, size) = parse_op_header(f, MSG_STREAM_FRAME, SF_SLOTS)?;
    let flags = u32::from_le_bytes([
        f[root + SF_FLAGS],
        f[root + SF_FLAGS + 1],
        f[root + SF_FLAGS + 2],
        f[root + SF_FLAGS + 3],
    ]);
    let data = read_var(f, size, root + SF_DATA)?;
    Ok((flags, data))
}

#[cfg(test)]
pub(crate) type DecodedOpRequest = (String, Vec<(String, String)>, Vec<u8>);

#[cfg(test)]
pub(crate) fn decode_op_request_for_test(f: &[u8]) -> Result<DecodedOpRequest> {
    let (root, size) = parse_op_header(f, MSG_OP_REQUEST, OP_REQ_SLOTS)?;
    let op_id = String::from_utf8(read_var(f, size, root + OP_REQ_OP_ID)?.to_vec())
        .context("op_id UTF-8")?;
    let hdr_bytes = read_var(f, size, root + OP_REQ_HEADERS)?;
    let mut headers = Vec::new();
    if !hdr_bytes.is_empty() {
        if hdr_bytes.len() < 2 {
            bail!("truncated binary headers");
        }
        let count = u16::from_le_bytes([hdr_bytes[0], hdr_bytes[1]]) as usize;
        let mut off = 2usize;
        for _ in 0..count {
            if off + 2 > hdr_bytes.len() {
                bail!("truncated header key length");
            }
            let kl = u16::from_le_bytes([hdr_bytes[off], hdr_bytes[off + 1]]) as usize;
            off += 2;
            if off + kl + 2 > hdr_bytes.len() {
                bail!("truncated header key");
            }
            let k = String::from_utf8(hdr_bytes[off..off + kl].to_vec())?;
            off += kl;
            let vl = u16::from_le_bytes([hdr_bytes[off], hdr_bytes[off + 1]]) as usize;
            off += 2;
            if off + vl > hdr_bytes.len() {
                bail!("truncated header value");
            }
            let v = String::from_utf8(hdr_bytes[off..off + vl].to_vec())?;
            off += vl;
            headers.push((k, v));
        }
    }
    let payload = read_var(f, size, root + OP_REQ_PAYLOAD)?.to_vec();
    Ok((op_id, headers, payload))
}

#[cfg(all(test, unix))]
mod tests;
