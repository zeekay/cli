//! ZAP-HTTP — the native wire, spoken directly (Unix socket, loopback TCP, and
//! Pure-PQ TLS over TCP for cross-platform local & remote ZAP endpoints).
//!
//! ZAP is the fleet's primary transport; HTTP is a SECONDARY VIEW of the same
//! routes, kept for third parties who cannot speak it. The `hanzo` CLI is FIRST
//! PARTY, so it speaks the native wire directly whenever a local daemon socket
//! or a configured ZAP endpoint (`HANZO_ZAP_ENDPOINT`, `HANZO_ZAP_URL`, or
//! network `zap`) is available.
//!
//! # Wire (zap-proto.io/http, pinned by golden vectors)
//!
//! On the stream each message is `[u32 BE length][frame]` — big-endian, and the
//! ONLY big-endian quantity here; everything inside the frame is little-endian.
//!
//! # Security (fail-closed)
//! - Unix domain socket in a user-owned `0700`/`0600` directory: local boundary.
//! - `zap://` / `zap+tcp://`: permitted ONLY for loopback (`127.0.0.1`, `::1`,
//!   `localhost`) for Windows/cross-platform local daemon access. Any remote
//!   plaintext `zap://` target is rejected fail-closed.
//! - `zap+pq://` / `zaps://` / `zap+tls://`: TLS 1.3 over TCP via `rustls` +
//!   `webpki-roots` with ALPN `["zap/2", "zap/1"]` and strict SNI verification.

use anyhow::{anyhow, bail, Context, Result};
use hanzo_client::{Method, Reply};
use serde_json::Value;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

const MAGIC: &[u8; 4] = b"ZAP\0";
const HEADER: usize = 16;
const VERSION: u16 = 1;
/// The hardened runtime (luxfi/zap) stamps 2. Its data segment is identical for
/// these frames, and the reference decoder accepts both, so this client must too.
const VERSION_HARDENED: u16 = 2;

/// Frame type, carried in the header flags' high byte (`flags >> 8`).
const FRAME_REQUEST: u16 = 0x01;
const FRAME_RESPONSE: u16 = 0x02;
const FRAME_RESPONSE_HEAD: u16 = 0x03;

/// The root object's fixed section: six 8-byte slots, in declaration order.
const SLOTS: usize = 48;
const REQ_METHOD: usize = 0;
const REQ_TARGET: usize = 8;
const REQ_PROTO: usize = 16;
const REQ_HEADERS: usize = 24;
const REQ_BODY: usize = 32;
const RESP_STATUS: usize = 0;
const RESP_BODY: usize = 32;

/// The reference transport's ceiling. Matching it turns a corrupt or hostile
/// length prefix into a named error instead of a 4 GiB allocation.
const MAX_FRAME: u32 = 64 << 20;

/// Default port for remote TLS Pure-PQ ZAP endpoints (`zap+pq://host`).
pub(crate) const DEFAULT_ZAP_TLS_PORT: u16 = 9651;
/// Default port for loopback plaintext ZAP endpoints (`zap://127.0.0.1`).
pub(crate) const DEFAULT_ZAP_TCP_PORT: u16 = 9650;

/// A validated ZAP transport endpoint (cross-platform, Windows-safe).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZapEndpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    /// Loopback-only plaintext TCP ZAP (cross-platform local daemon transport).
    TcpLoopback { host: String, port: u16 },
    /// Remote or local TLS 1.3 Pure-PQ ZAP over TCP (`zap+pq://`, `zaps://`, `zap+tls://`).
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
    let authority = authority
        .split('/')
        .next()
        .unwrap_or(authority)
        .trim();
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
        let rest = s
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or_default();
        let (host, port) = parse_host_port(rest, DEFAULT_ZAP_TLS_PORT)?;
        let sni = host.clone();
        return Ok(ZapEndpoint::Tls { host, port, sni });
    }
    if lower.starts_with("zap://") || lower.starts_with("zap+tcp://") {
        let rest = s
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or_default();
        let (host, port) = parse_host_port(rest, DEFAULT_ZAP_TCP_PORT)?;
        if !is_loopback_host(&host) {
            bail!(
                "fail-closed: remote plaintext ZAP endpoint `{s}` is forbidden; use `zap+pq://{host}:{port}`"
            );
        }
        return Ok(ZapEndpoint::TcpLoopback { host, port });
    }
    if lower.starts_with("unix://") || lower.starts_with("zap+unix://") {
        let path = s
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or_default();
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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configuring TLS 1.3 for Pure-PQ ZAP")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"zap/2".to_vec(), b"zap/1".to_vec()];
    let arc = Arc::new(cfg);
    let _ = CONFIG.set(Arc::clone(&arc));
    Ok(arc)
}

/// Send one request over a local Unix ZAP socket and return a [`Reply`].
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

/// Same as [`send`], additionally forwarding `X-Org-Id` when an org selection is active.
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

/// The same exchange with the response body left as raw bytes (Unix socket).
#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn send_bytes(
    sock: &Path,
    method: &Method,
    target: &str,
    token: &str,
    body: Option<&Value>,
) -> Result<(u16, Vec<u8>)> {
    send_bytes_with_org(sock, method, target, token, None, body).await
}

/// Same as [`send_bytes`], additionally forwarding `X-Org-Id` (Unix socket).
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
    let reply = exchange_endpoint_raw(endpoint, method, target, token, org, body).await?;
    let (status, body) = decode_response(&reply)?;
    if body.is_empty() {
        return Ok(Reply {
            status,
            body: Value::Null,
        });
    }
    let value = serde_json::from_slice(body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(body).into_owned()));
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
    let reply = exchange_endpoint_raw(endpoint, method, target, token, org, body).await?;
    let (status, body) = decode_response(&reply)?;
    Ok((status, body.to_vec()))
}

async fn exchange_endpoint_raw(
    endpoint: &ZapEndpoint,
    method: &Method,
    target: &str,
    token: &str,
    org: Option<&str>,
    body: Option<&Value>,
) -> Result<Vec<u8>> {
    let payload = match body {
        Some(v) => serde_json::to_vec(v).context("encoding the request body")?,
        None => Vec::new(),
    };

    // Host, Content-Length and Trailer are FRAME-OWNED — the reference encoder
    // skips them because the frame already carries that information.
    let auth_header = (!token.is_empty()).then(|| format!("Bearer {token}"));
    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(3);
    if let Some(auth) = auth_header.as_deref() {
        headers.push(("Authorization", auth));
    }
    if let Some(o) = org.filter(|s| !s.is_empty()) {
        headers.push(("X-Org-Id", o));
    }
    if !payload.is_empty() {
        headers.push(("Content-Type", "application/json"));
    }

    let framed = encode_framed_request(method.as_str(), target, &headers, &payload);

    match endpoint {
        #[cfg(unix)]
        ZapEndpoint::Unix(sock) => {
            let mut conn = UnixStream::connect(sock).await.with_context(|| {
                format!("connecting to the local cloud host at {}", sock.display())
            })?;
            exchange_framed(&mut conn, &framed).await
        }
        ZapEndpoint::TcpLoopback { host, port } => {
            let mut conn = TcpStream::connect((host.as_str(), *port))
                .await
                .with_context(|| format!("connecting to local ZAP host at {host}:{port}"))?;
            let _ = conn.set_nodelay(true);
            exchange_framed(&mut conn, &framed).await
        }
        ZapEndpoint::Tls { host, port, sni } => {
            let tcp = TcpStream::connect((host.as_str(), *port))
                .await
                .with_context(|| format!("connecting to Pure-PQ ZAP host at {host}:{port}"))?;
            let _ = tcp.set_nodelay(true);
            let server_name = rustls::pki_types::ServerName::try_from(sni.clone())
                .map_err(|_| anyhow!("invalid TLS server name `{sni}`"))?;
            let connector = tokio_rustls::TlsConnector::from(tls_client_config()?);
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .with_context(|| format!("TLS 1.3 handshake failed for ZAP host {host}:{port}"))?;
            exchange_framed(&mut tls, &framed).await
        }
    }
}

async fn exchange_framed<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut S,
    framed: &[u8],
) -> Result<Vec<u8>> {
    conn.write_all(framed)
        .await
        .context("sending the request frame")?;
    conn.flush().await.context("flushing the request frame")?;
    read_frame(conn)
        .await
        .context("reading the response frame")
}

// ---- framing ----------------------------------------------------------------

#[cfg_attr(not(test), allow(dead_code))]
async fn write_frame<W: AsyncWrite + Unpin>(conn: &mut W, frame: &[u8]) -> Result<()> {
    // BIG endian, and only here: the length prefix is the transport's, the frame
    // body is the codec's, and they disagree on byte order by design.
    let mut framed = Vec::with_capacity(4 + frame.len());
    framed.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    framed.extend_from_slice(frame);
    conn.write_all(&framed).await?;
    conn.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(conn: &mut R) -> Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    conn.read_exact(&mut prefix).await?;
    let n = u32::from_be_bytes(prefix);
    if n == 0 {
        bail!("zero-length frame");
    }
    if n > MAX_FRAME {
        bail!("frame of {n} bytes exceeds the {MAX_FRAME}-byte maximum");
    }
    let mut buf = vec![0u8; n as usize];
    conn.read_exact(&mut buf).await?;
    Ok(buf)
}

// ---- codec ------------------------------------------------------------------

fn encode_request_into<V: AsRef<str>>(
    f: &mut Vec<u8>,
    method: &str,
    target: &str,
    headers: &[(&str, V)],
    body: &[u8],
) {
    let base = f.len();
    f.extend_from_slice(MAGIC);
    f.extend_from_slice(&VERSION.to_le_bytes());
    f.extend_from_slice(&(FRAME_REQUEST << 8).to_le_bytes());
    f.extend_from_slice(&(HEADER as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes()); // size — patched once the tail is known

    let obj = f.len();
    f.resize(obj + SLOTS, 0);

    put_var(f, obj + REQ_METHOD, method.as_bytes());
    put_var(f, obj + REQ_TARGET, target.as_bytes());
    // The reference encoder writes whatever the request reports, which is
    // HTTP/1.1 for one built the ordinary way. The golden vectors pin it.
    put_var(f, obj + REQ_PROTO, b"HTTP/1.1");

    if !headers.is_empty() {
        let start = f.len();
        f.extend_from_slice(&(headers.len() as u32).to_le_bytes());
        for (k, v) in headers {
            let v = v.as_ref();
            f.extend_from_slice(&(k.len() as u32).to_le_bytes());
            f.extend_from_slice(k.as_bytes());
            f.extend_from_slice(&(v.len() as u32).to_le_bytes());
            f.extend_from_slice(v.as_bytes());
        }
        patch(f, obj + REQ_HEADERS, start);
    }
    put_var(f, obj + REQ_BODY, body);
    // The trailer slot stays {0,0}: a CLI request has no trailers.

    let size = (f.len() - base) as u32;
    f[base + 12..base + 16].copy_from_slice(&size.to_le_bytes());
}

fn encode_framed_request(
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let hdr_bytes: usize = if headers.is_empty() {
        0
    } else {
        4 + headers
            .iter()
            .map(|(k, v)| 8 + k.len() + v.len())
            .sum::<usize>()
    };
    let mut f =
        Vec::with_capacity(4 + HEADER + SLOTS + method.len() + target.len() + 8 + hdr_bytes + body.len());
    f.extend_from_slice(&[0u8; 4]);
    encode_request_into(&mut f, method, target, headers, body);
    let frame_len = (f.len() - 4) as u32;
    f[0..4].copy_from_slice(&frame_len.to_be_bytes());
    f
}

#[cfg(test)]
fn encode_request(method: &str, target: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
    let hdr_bytes: usize = if headers.is_empty() {
        0
    } else {
        4 + headers
            .iter()
            .map(|(k, v)| 8 + k.len() + v.len())
            .sum::<usize>()
    };
    let mut f =
        Vec::with_capacity(HEADER + SLOTS + method.len() + target.len() + 8 + hdr_bytes + body.len());
    encode_request_into(&mut f, method, target, headers, body);
    f
}

/// Status and body. Header names/values are left in the frame — the CLI reads
/// neither, and decoding them would be work done to throw away.
fn decode_response(f: &[u8]) -> Result<(u16, &[u8])> {
    if f.len() < HEADER {
        bail!("short frame: {} bytes", f.len());
    }
    if &f[0..4] != MAGIC {
        bail!("not a ZAP frame (bad magic)");
    }
    let version = u16::from_le_bytes([f[4], f[5]]);
    if version != VERSION && version != VERSION_HARDENED {
        bail!("ZAP wire version {version} is not one this client reads (1 or 2)");
    }
    match u16::from_le_bytes([f[6], f[7]]) >> 8 {
        FRAME_RESPONSE => {}
        FRAME_RESPONSE_HEAD => {
            bail!("the host streamed this response; the ZAP client reads single-frame replies only")
        }
        other => bail!("expected a response frame, got type {other:#04x}"),
    }
    let root = u32::from_le_bytes([f[8], f[9], f[10], f[11]]) as usize;
    let size = u32::from_le_bytes([f[12], f[13], f[14], f[15]]) as usize;
    if size < HEADER || size > f.len() {
        bail!("frame declares {size} bytes but {} arrived", f.len());
    }
    if root < HEADER || root >= size {
        bail!("root offset {root} is outside the {size}-byte frame");
    }
    if root + SLOTS > size {
        bail!("root object at {root} does not fit in {size} bytes");
    }
    let status = u16::from_le_bytes([f[root + RESP_STATUS], f[root + RESP_STATUS + 1]]);
    let body = read_var(f, size, root + RESP_BODY)?;
    Ok((status, body))
}

fn put_var(f: &mut Vec<u8>, slot: usize, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let start = f.len();
    f.extend_from_slice(data);
    patch(f, slot, start);
}

fn patch(f: &mut [u8], slot: usize, start: usize) {
    let rel = (start - slot) as u32;
    let len = (f.len() - start) as u32;
    f[slot..slot + 4].copy_from_slice(&rel.to_le_bytes());
    f[slot + 4..slot + 8].copy_from_slice(&len.to_le_bytes());
}

fn read_var(f: &[u8], size: usize, slot: usize) -> Result<&[u8]> {
    if slot + 8 > size {
        bail!("slot at {slot} runs past the {size}-byte frame");
    }
    let rel = u32::from_le_bytes([f[slot], f[slot + 1], f[slot + 2], f[slot + 3]]) as usize;
    if rel == 0 {
        return Ok(&[]);
    }
    let len = u32::from_le_bytes([f[slot + 4], f[slot + 5], f[slot + 6], f[slot + 7]]) as usize;
    let start = slot
        .checked_add(rel)
        .ok_or_else(|| anyhow!("slot offset overflow"))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| anyhow!("slot length overflow"))?;
    if start < HEADER || end > size {
        bail!("field at {start}+{len} runs past the {size}-byte frame");
    }
    Ok(&f[start..end])
}

#[cfg(test)]
mod tests;
