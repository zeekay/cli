//! Native Binary ZAP RPC client (`Zap`, `ZapClient`, HIP-1501) built directly on
//! `hanzoai/zap` ([`::zap::transport::Conn`], [`::zap::rpc`], [`::zap::codec`]).
//!
//! Zero custom WebSocket wrappers, zero `ZAP-HTTP`, zero duplicate SHA-1 / Base64 /
//! RFC 6455 / router-envelope codecs:
//! - [`Zap`] is the default [`crate::Transport`] of [`crate::Client::new`], multiplexing
//!   concurrent calls by `PromiseID` over [`::zap::transport::Conn`].
//! - [`ZapClient`] drives session-authenticated `METHOD_ZAP_MCP (0x0021)`,
//!   `METHOD_ZAP_GRAPHQL (0x0020)`, and `METHOD_ZAP_PING (0x0002)` over `/v1/ws` with
//!   stateless `"ZPT1"` binary session tickets.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::error::Error;
use crate::http::{Method, Reply, Request, Transport};

pub const CANONICAL_ZAP_PATH: &str = "/v1/zap";
pub const CANONICAL_WS_PATH: &str = "/v1/ws";
pub const CANONICAL_ZAPFACE_PATH: &str = "/zap";
pub const ZAP_CONTENT_TYPE: &str = "application/x-zap";
pub const ZAP_CODEC_V1: u8 = 1;

pub const METHOD_ZAP_AUTH: u32 = 0x0001;
pub const METHOD_ZAP_PING: u32 = 0x0002;
pub const METHOD_ZAP_TICKET: u32 = 0x0003;
pub const METHOD_ZAP_SUBSCRIBE: u32 = 0x0010;
pub const METHOD_ZAP_UNSUBSCRIBE: u32 = 0x0011;
pub const METHOD_ZAP_ACK: u32 = 0x0012;
pub const METHOD_ZAP_EVENT_PUSH: u32 = 0x0013;
pub const METHOD_ZAP_GRAPHQL: u32 = 0x0020;
pub const METHOD_ZAP_MCP: u32 = 0x0021;

pub const ZAP_TICKET_MAGIC: &[u8; 4] = b"ZPT1";
pub const ZAP_TICKET_MIN_BYTES: usize = 32;
pub const ZAP_TICKET_DEFAULT_TTL: Duration = Duration::from_secs(300);
pub const ZAP_TICKET_REFRESH_MARGIN: Duration = Duration::from_secs(60);

const REQ_METHOD_OFF: usize = 0;
const REQ_PAYLOAD_OFF: usize = 8;
const REQ_FIXED_SIZE: usize = 16;

const REPLY_OK_OFF: usize = 0;
const REPLY_STATUS_OFF: usize = 4;
const REPLY_RESULT_OFF: usize = 8;
const REPLY_ERROR_JSON_OFF: usize = 16;
const REPLY_FIXED_SIZE: usize = 24;

/// Returns true if `raw` is a well-formed `"ZPT1"` stateless binary session ticket.
pub fn is_session_ticket(raw: &[u8]) -> bool {
    raw.len() >= ZAP_TICKET_MIN_BYTES && raw.starts_with(ZAP_TICKET_MAGIC)
}

/// Normalizes an API base (`https://...`, `http://...`, or `zap+pq://...`) into
/// an HTTP(S) base URL, rejecting plaintext `zap://` fail-closed.
pub fn http_base_for(api_base: &str) -> io::Result<String> {
    let raw = api_base.trim();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("zap://")
        || lower.starts_with("zap+plain://")
        || lower.starts_with("zap+insecure://")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("fail-closed: plain zap:// is forbidden ({raw}); use zap+pq:// or https://"),
        ));
    }
    let base = raw.trim_end_matches('/');
    if lower.starts_with("zap+pq://") {
        let h = raw["zap+pq://".len()..].trim_end_matches('/');
        if h.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zap+pq:// endpoint is missing host",
            ));
        }
        return Ok(format!("https://{h}"));
    }
    if base.starts_with("https://") || base.starts_with("http://") {
        return Ok(base.to_string());
    }
    if let Some(h) = base.strip_prefix("wss://") {
        return Ok(format!("https://{h}"));
    }
    if let Some(h) = base.strip_prefix("ws://") {
        return Ok(format!("http://{h}"));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("unsupported API base URL scheme: {base}"),
    ))
}

/// Converts an API base (`https://...`, `http://...`, `wss://...`, `ws://...`, or `zap+pq://...`)
/// into a Binary ZAP WebSocket URL, rejecting plaintext `zap://` fail-closed.
pub fn ws_url_for(api_base: &str, path: &str) -> io::Result<String> {
    let raw = api_base.trim();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("zap://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("fail-closed: plain zap:// is forbidden ({raw}); use zap+pq:// or wss://"),
        ));
    }
    let base = raw.trim_end_matches('/');
    let rest = if lower.starts_with("zap+pq://") {
        let h = raw["zap+pq://".len()..].trim_end_matches('/');
        if h.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zap+pq:// endpoint is missing host",
            ));
        }
        format!("zap+pq://{h}")
    } else if let Some(h) = base.strip_prefix("https://") {
        if h.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty https host",
            ));
        }
        format!("wss://{h}")
    } else if let Some(h) = base.strip_prefix("http://") {
        if h.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty http host",
            ));
        }
        format!("ws://{h}")
    } else if base.starts_with("wss://") || base.starts_with("ws://") {
        base.to_string()
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported scheme for ZAP WebSocket URL: {base}"),
        ));
    };
    if path.starts_with('/') {
        Ok(format!("{rest}{path}"))
    } else {
        Ok(format!("{rest}/{path}"))
    }
}

#[inline]
fn bad_frame(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

#[inline]
pub fn ws_accept_key(key: &str) -> String {
    ::zap::ws::accept_key(key)
}

#[inline]
pub fn router_request(method: u32, promise: u32, cap: &[u8], payload: &[u8]) -> Vec<u8> {
    ::zap::rpc::build_request_parts(method, promise, ::zap::rpc::NO_TARGET, cap, payload)
}

#[inline]
pub fn router_request_parts(f: &[u8]) -> io::Result<(u32, u32, &[u8], &[u8])> {
    let c = ::zap::rpc::parse_request_ref(f).map_err(|e| bad_frame(&e.to_string()))?;
    Ok((c.method, c.promise_id, c.cap, c.payload))
}

#[inline]
pub fn router_response(status: u32, promise: u32, body: &[u8]) -> Vec<u8> {
    ::zap::rpc::build_response(status, promise, body)
}

#[inline]
pub fn router_response_parts(f: &[u8]) -> io::Result<(u32, u32, &[u8])> {
    let r = ::zap::rpc::parse_response_ref(f).map_err(|e| bad_frame(&e.to_string()))?;
    Ok((r.status, r.promise_id, r.body))
}

/// Encodes `MethodMCP (0x0021)` per HIP-1501.
pub fn encode_mcp_req_bin(method: &str, params: &[u8]) -> Vec<u8> {
    let mb = method.as_bytes();
    let mn = mb.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(1 + 2 + mn + 4 + params.len());
    out.push(ZAP_CODEC_V1);
    out.extend_from_slice(&(mn as u16).to_le_bytes());
    out.extend_from_slice(&mb[..mn]);
    out.extend_from_slice(&(params.len() as u32).to_le_bytes());
    out.extend_from_slice(params);
    out
}

/// Zero-copy decode of `MethodMCP (0x0021)`.
pub fn decode_mcp_req_bin(raw: &[u8]) -> io::Result<(&str, &[u8])> {
    if raw.len() < 7 || raw[0] != ZAP_CODEC_V1 {
        return Err(bad_frame("bad MCP request frame"));
    }
    let mn = u16::from_le_bytes([raw[1], raw[2]]) as usize;
    if 3 + mn + 4 > raw.len() {
        return Err(bad_frame("truncated MCP method"));
    }
    let method =
        std::str::from_utf8(&raw[3..3 + mn]).map_err(|_| bad_frame("invalid UTF-8 MCP method"))?;
    let off = 3 + mn;
    let pn = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
    if off + 4 + pn > raw.len() {
        return Err(bad_frame("truncated MCP params"));
    }
    Ok((method, &raw[off + 4..off + 4 + pn]))
}

/// Encodes `MethodGraphQL (0x0020)` per HIP-1501.
pub fn encode_graphql_req_bin(query: &str, operation_name: &str, variables: &[u8]) -> Vec<u8> {
    let qb = query.as_bytes();
    let ob = operation_name.as_bytes();
    let qn = qb.len().min(u16::MAX as usize);
    let on = ob.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(1 + 2 + qn + 2 + on + 4 + variables.len());
    out.push(ZAP_CODEC_V1);
    out.extend_from_slice(&(qn as u16).to_le_bytes());
    out.extend_from_slice(&qb[..qn]);
    out.extend_from_slice(&(on as u16).to_le_bytes());
    out.extend_from_slice(&ob[..on]);
    out.extend_from_slice(&(variables.len() as u32).to_le_bytes());
    out.extend_from_slice(variables);
    out
}

/// Zero-copy decode of `MethodGraphQL (0x0020)`.
pub fn decode_graphql_req_bin(raw: &[u8]) -> io::Result<(&str, &str, &[u8])> {
    if raw.len() < 9 || raw[0] != ZAP_CODEC_V1 {
        return Err(bad_frame("bad GraphQL request frame"));
    }
    let qn = u16::from_le_bytes([raw[1], raw[2]]) as usize;
    if 3 + qn + 2 > raw.len() {
        return Err(bad_frame("truncated GraphQL query"));
    }
    let query =
        std::str::from_utf8(&raw[3..3 + qn]).map_err(|_| bad_frame("invalid UTF-8 query"))?;
    let mut off = 3 + qn;
    let on = u16::from_le_bytes([raw[off], raw[off + 1]]) as usize;
    if off + 2 + on + 4 > raw.len() {
        return Err(bad_frame("truncated GraphQL operationName"));
    }
    let op = std::str::from_utf8(&raw[off + 2..off + 2 + on])
        .map_err(|_| bad_frame("invalid UTF-8 op"))?;
    off += 2 + on;
    let vn = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
    if off + 4 + vn > raw.len() {
        return Err(bad_frame("truncated GraphQL variables"));
    }
    Ok((query, op, &raw[off + 4..off + 4 + vn]))
}

/// Encode `cloud/zapface` inner `ZapRequest` (`{ method @0 :Text, payload @8 :Text }`, v1).
pub fn encode_zapface_request(method_line: &str, payload: &str) -> Vec<u8> {
    let mut b = ::zap::Builder::new(REQ_FIXED_SIZE + method_line.len() + payload.len() + 32);
    {
        let mut ob = b.object(REQ_FIXED_SIZE);
        ob.set_text(REQ_METHOD_OFF, method_line);
        ob.set_text(REQ_PAYLOAD_OFF, payload);
        ob.finish_as_root();
    }
    b.finish()
}

/// Decode `cloud/zapface` inner `ZapRequest` (`{ method @0 :Text, payload @8 :Text }`).
pub fn decode_zapface_request(raw: &[u8]) -> io::Result<(&str, &str)> {
    let m = ::zap::Message::parse(raw).map_err(|e| bad_frame(&e.to_string()))?;
    let r = m.root();
    Ok((r.text(REQ_METHOD_OFF), r.text(REQ_PAYLOAD_OFF)))
}

/// Encode `cloud/zapface` inner `ZapReply` (`{ ok @0 :Bool, status @4 :UInt32, result @8 :Text, errorJson @16 :Text }`).
pub fn encode_zapface_reply(ok: bool, status: u32, result: &str, error_json: &str) -> Vec<u8> {
    let mut b = ::zap::Builder::new(REPLY_FIXED_SIZE + result.len() + error_json.len() + 32);
    {
        let mut ob = b.object(REPLY_FIXED_SIZE);
        ob.set_bool(REPLY_OK_OFF, ok);
        ob.set_u32(REPLY_STATUS_OFF, status);
        ob.set_text(REPLY_RESULT_OFF, result);
        ob.set_text(REPLY_ERROR_JSON_OFF, error_json);
        ob.finish_as_root();
    }
    b.finish()
}

/// Decode `cloud/zapface` inner `ZapReply` into [`Reply`].
pub fn decode_zapface_reply(outer_status: u32, raw: &[u8]) -> io::Result<Reply> {
    if raw.is_empty() {
        return Ok(Reply {
            status: (outer_status as u16).max(200),
            body: Value::Null,
        });
    }
    let m = ::zap::Message::parse(raw).map_err(|e| bad_frame(&e.to_string()))?;
    let r = m.root();
    let ok = r.bool(REPLY_OK_OFF);
    let inner_status = r.u32(REPLY_STATUS_OFF);
    let status = if inner_status != 0 {
        inner_status as u16
    } else if outer_status != 0 {
        outer_status as u16
    } else if ok {
        200
    } else {
        500
    };
    if ok {
        Ok(Reply {
            status,
            body: unwrap_superjson(r.text(REPLY_RESULT_OFF)),
        })
    } else {
        let err_str = r.text(REPLY_ERROR_JSON_OFF);
        let body = if err_str.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(err_str).unwrap_or_else(|_| Value::String(err_str.to_string()))
        };
        Ok(Reply { status, body })
    }
}

fn unwrap_superjson(s: &str) -> Value {
    if s.is_empty() {
        return Value::Null;
    }
    match serde_json::from_str::<Value>(s) {
        Ok(Value::Object(mut map)) if map.contains_key("json") => {
            map.remove("json").unwrap_or(Value::Null)
        }
        Ok(v) => v,
        Err(_) => Value::String(s.to_string()),
    }
}

fn wrap_superjson_for_verb(method: &Method, body: Option<&Value>) -> String {
    let Some(v) = body else {
        return String::new();
    };
    if matches!(*method, Method::POST | Method::PUT | Method::PATCH) && v.is_object() {
        return json!({ "json": { "body": v } }).to_string();
    }
    json!({ "json": v }).to_string()
}

fn dial_headers(bearer: Option<&str>, org: Option<&str>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(tok) = bearer.filter(|s| !s.is_empty()) {
        out.push(("Authorization".to_string(), format!("Bearer {tok}")));
    }
    if let Some(o) = org.filter(|s| !s.is_empty()) {
        out.push(("X-Org-Id".to_string(), o.to_string()));
    }
    out
}

async fn connect_zap_conn(
    ws_url: &str,
    bearer: Option<&str>,
    org: Option<&str>,
) -> Result<Arc<::zap::transport::Conn>, ::zap::Error> {
    let owned = dial_headers(bearer, org);
    let pairs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    ::zap::transport::Conn::connect_with_headers(ws_url, &pairs).await
}

// ---- Native Binary ZAP Default `Transport` (`Client::new(key)`) -------------

/// Native binary ZAP [`Transport`] backed directly by [`::zap::transport::Conn`].
pub struct Zap {
    ws_path: String,
    conns: tokio::sync::Mutex<HashMap<String, Arc<::zap::transport::Conn>>>,
}

impl Default for Zap {
    fn default() -> Self {
        Self::new()
    }
}

impl Zap {
    pub fn new() -> Self {
        Self {
            ws_path: CANONICAL_ZAPFACE_PATH.to_string(),
            conns: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn with_ws_path(mut self, ws_path: impl Into<String>) -> Self {
        let p = ws_path.into();
        self.ws_path = if p.starts_with('/') {
            p
        } else {
            format!("/{p}")
        };
        self
    }

    async fn get_or_connect(
        &self,
        ws_url: &str,
        bearer: &str,
        org: Option<&str>,
    ) -> Result<Arc<::zap::transport::Conn>, ::zap::Error> {
        let key = format!("{ws_url}|{bearer}|{}", org.unwrap_or(""));
        {
            let map = self.conns.lock().await;
            if let Some(c) = map.get(&key) {
                if !c.is_closed() {
                    return Ok(Arc::clone(c));
                }
            }
        }
        let conn = connect_zap_conn(ws_url, (!bearer.is_empty()).then_some(bearer), org).await?;
        self.conns.lock().await.insert(key, Arc::clone(&conn));
        Ok(conn)
    }

    /// Direct binary `.zap` ordinal invocation over the shared [`::zap::transport::Conn`].
    pub async fn invoke(
        &self,
        base_url: &str,
        method: u32,
        bearer: &str,
        org: Option<&str>,
        payload: &[u8],
    ) -> Result<::zap::rpc::Response, Error> {
        let ws_url = ws_url_for(base_url, &self.ws_path).map_err(|e| Error::Transport {
            url: base_url.to_string(),
            cause: e.to_string(),
        })?;
        let conn = self
            .get_or_connect(&ws_url, bearer, org)
            .await
            .map_err(|e| Error::Transport {
                url: base_url.to_string(),
                cause: e.to_string(),
            })?;
        conn.invoke(method, bearer.as_bytes(), payload)
            .await
            .map_err(|e| Error::Transport {
                url: base_url.to_string(),
                cause: e.to_string(),
            })
    }

    async fn exchange(&self, request: &Request) -> Result<Reply, Error> {
        let (ws_url, method_line) = split_target_url(&request.url, &request.method, &self.ws_path)
            .map_err(|cause| Error::Transport {
                url: request.url.clone(),
                cause,
            })?;
        let payload_str = wrap_superjson_for_verb(&request.method, request.body.as_ref());
        let inner = encode_zapface_request(&method_line, &payload_str);
        let bearer = request.token.as_deref().unwrap_or("");
        let org = request.org.as_deref();

        let conn = match self.get_or_connect(&ws_url, bearer, org).await {
            Ok(c) => c,
            Err(::zap::Error::Rejected { status, message }) => {
                return Ok(Reply {
                    status,
                    body: json!({ "status": "error", "msg": message }),
                });
            }
            Err(e) => {
                return Err(Error::Transport {
                    url: request.url.clone(),
                    cause: e.to_string(),
                });
            }
        };

        let resp = match conn.invoke(1, bearer.as_bytes(), &inner).await {
            Ok(r) => r,
            Err(_) if request.repeats() => {
                conn.close();
                let fresh = self
                    .get_or_connect(&ws_url, bearer, org)
                    .await
                    .map_err(|e| Error::Transport {
                        url: request.url.clone(),
                        cause: e.to_string(),
                    })?;
                fresh
                    .invoke(1, bearer.as_bytes(), &inner)
                    .await
                    .map_err(|e| Error::Transport {
                        url: request.url.clone(),
                        cause: e.to_string(),
                    })?
            }
            Err(e) => {
                conn.close();
                return Err(Error::Transport {
                    url: request.url.clone(),
                    cause: e.to_string(),
                });
            }
        };

        decode_zapface_reply(resp.status, &resp.body).map_err(|e| Error::Transport {
            url: request.url.clone(),
            cause: e.to_string(),
        })
    }
}

impl Transport for Zap {
    async fn send(&self, request: Request) -> Result<Reply, Error> {
        self.exchange(&request).await
    }
}

fn split_target_url(url: &str, method: &Method, ws_path: &str) -> Result<(String, String), String> {
    let raw = url.trim();
    if raw.to_ascii_lowercase().starts_with("zap://") {
        return Err(format!(
            "fail-closed: plain zap:// is forbidden ({raw}); use zap+pq:// or wss://"
        ));
    }
    let scheme_end = raw
        .find("://")
        .ok_or_else(|| format!("missing URL scheme in {raw}"))?;
    let after_scheme = &raw[scheme_end + 3..];
    let (authority, path_and_query) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, "/v1"),
    };
    if authority.is_empty() {
        return Err(format!("missing host in {raw}"));
    }
    let origin = format!("{}{authority}", &raw[..scheme_end + 3]);
    let ws_url = ws_url_for(&origin, ws_path).map_err(|e| e.to_string())?;
    let sub = path_and_query
        .strip_prefix("/v1/")
        .or_else(|| path_and_query.strip_prefix("/v1"))
        .unwrap_or(path_and_query)
        .trim_start_matches('/');
    if sub.is_empty() {
        return Err(format!("path {path_and_query:?} names no /v1 operation"));
    }
    Ok((ws_url, format!("{} {sub}", method.as_str())))
}

// ---- Session-Ticket Multiplexed `ZapClient` (`/v1/ws`, via `::zap::transport::Conn`) ----

#[derive(Debug, Clone)]
struct CachedZapTicket {
    raw: Arc<[u8]>,
    expires_at: Instant,
    bearer: String,
}

struct AuthedConn {
    conn: Arc<::zap::transport::Conn>,
    bearer: String,
    org: Option<String>,
}

/// Shared process-wide native binary ZAP client over [`::zap::transport::Conn`] (`/v1/ws`).
pub struct ZapClient {
    api_base: String,
    conn: tokio::sync::Mutex<Option<AuthedConn>>,
    ticket: Mutex<Option<CachedZapTicket>>,
    ticket_unsupported: AtomicBool,
    ticket_ttl: Duration,
    ticket_refresh_margin: Duration,
}

impl ZapClient {
    pub fn shared(api_base: &str) -> Arc<Self> {
        static POOL: OnceLock<Mutex<HashMap<String, Arc<ZapClient>>>> = OnceLock::new();
        let trimmed = api_base.trim().trim_end_matches('/');
        let mut map = POOL
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(trimmed) {
            return Arc::clone(existing);
        }
        let client = Arc::new(Self::new(trimmed));
        map.insert(trimmed.to_string(), Arc::clone(&client));
        client
    }

    pub fn new(api_base: impl Into<String>) -> Self {
        Self::with_ticket_config(api_base, ZAP_TICKET_DEFAULT_TTL, ZAP_TICKET_REFRESH_MARGIN)
    }

    pub fn with_ticket_config(
        api_base: impl Into<String>,
        ticket_ttl: Duration,
        ticket_refresh_margin: Duration,
    ) -> Self {
        Self {
            api_base: api_base.into(),
            conn: tokio::sync::Mutex::new(None),
            ticket: Mutex::new(None),
            ticket_unsupported: AtomicBool::new(false),
            ticket_ttl,
            ticket_refresh_margin,
        }
    }

    fn active_ticket_for(&self, bearer: &str) -> Option<Arc<[u8]>> {
        let now = Instant::now();
        let guard = self.ticket.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|t| t.bearer == bearer && t.expires_at > now)
            .map(|t| Arc::clone(&t.raw))
    }

    fn ticket_needs_refresh(&self, bearer: &str) -> bool {
        let now = Instant::now();
        let guard = self.ticket.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(t) if t.bearer == bearer => now + self.ticket_refresh_margin >= t.expires_at,
            _ => true,
        }
    }

    fn store_ticket(&self, bearer: &str, raw: &[u8]) {
        if !is_session_ticket(raw) {
            return;
        }
        let mut guard = self.ticket.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedZapTicket {
            raw: Arc::from(raw),
            expires_at: Instant::now() + self.ticket_ttl,
            bearer: bearer.to_string(),
        });
    }

    async fn connect_authenticated(
        &self,
        ws_url: &str,
        bearer: &str,
        org: Option<&str>,
    ) -> io::Result<AuthedConn> {
        let ticket = self.active_ticket_for(bearer);
        let used_ticket = ticket.is_some();
        let cap = ticket.as_deref().unwrap_or(bearer.as_bytes());

        let mut conn = connect_zap_conn(ws_url, None, org)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        if !bearer.is_empty() {
            let auth = conn
                .invoke(METHOD_ZAP_AUTH, cap, &[])
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            if auth.status != 200 {
                conn.close();
                if used_ticket && auth.status == 401 {
                    *self.ticket.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    let fresh = connect_zap_conn(ws_url, None, org)
                        .await
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    let auth2 = fresh
                        .invoke(METHOD_ZAP_AUTH, bearer.as_bytes(), &[])
                        .await
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    if auth2.status != 200 {
                        fresh.close();
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("zap auth rejected ({})", auth2.status),
                        ));
                    }
                    conn = fresh;
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("zap auth rejected ({})", auth.status),
                    ));
                }
            }
            if !self.ticket_unsupported.load(Ordering::Relaxed) && self.ticket_needs_refresh(bearer)
            {
                if let Ok(tresp) = conn.invoke(METHOD_ZAP_TICKET, &[], &[]).await {
                    if tresp.status == 200 && is_session_ticket(&tresp.body) {
                        self.store_ticket(bearer, &tresp.body);
                    } else if matches!(tresp.status, 404 | 405 | 501) {
                        self.ticket_unsupported.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(AuthedConn {
            conn,
            bearer: bearer.to_string(),
            org: org.map(str::to_string),
        })
    }

    pub async fn call_ws(
        &self,
        method: u32,
        bearer: &str,
        org: Option<&str>,
        payload: &[u8],
    ) -> io::Result<(u32, Vec<u8>)> {
        let ws_url = ws_url_for(&self.api_base, CANONICAL_WS_PATH)?;
        let active = {
            let mut guard = self.conn.lock().await;
            let needs_fresh = match guard.as_ref() {
                Some(c) => c.conn.is_closed() || c.bearer != bearer || c.org.as_deref() != org,
                None => true,
            };
            if needs_fresh {
                *guard = Some(self.connect_authenticated(&ws_url, bearer, org).await?);
            }
            Arc::clone(&guard.as_ref().expect("conn initialized").conn)
        };

        match active.invoke(method, &[], payload).await {
            Ok(resp) if resp.status == 401 && self.active_ticket_for(bearer).is_some() => {
                active.close();
                *self.ticket.lock().unwrap_or_else(|e| e.into_inner()) = None;
                let fresh = self.connect_authenticated(&ws_url, bearer, org).await?;
                let conn = Arc::clone(&fresh.conn);
                *self.conn.lock().await = Some(fresh);
                let retry = conn
                    .invoke(method, &[], payload)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Ok((retry.status, retry.body))
            }
            Ok(resp) => Ok((resp.status, resp.body)),
            Err(_) => {
                active.close();
                let fresh = self.connect_authenticated(&ws_url, bearer, org).await?;
                let conn = Arc::clone(&fresh.conn);
                *self.conn.lock().await = Some(fresh);
                let retry = conn
                    .invoke(method, &[], payload)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Ok((retry.status, retry.body))
            }
        }
    }

    pub async fn ping(&self, bearer: &str) -> io::Result<(u32, Vec<u8>)> {
        self.call_ws(METHOD_ZAP_PING, bearer, None, &[]).await
    }

    pub async fn call_mcp(
        &self,
        bearer: &str,
        org: Option<&str>,
        method: &str,
        params: &[u8],
    ) -> io::Result<(u32, Vec<u8>)> {
        let payload = encode_mcp_req_bin(method, params);
        self.call_ws(METHOD_ZAP_MCP, bearer, org, &payload).await
    }

    pub async fn call_graphql(
        &self,
        bearer: &str,
        org: Option<&str>,
        query: &str,
        operation_name: &str,
        variables: &[u8],
    ) -> io::Result<(u32, Vec<u8>)> {
        let payload = encode_graphql_req_bin(query, operation_name, variables);
        self.call_ws(METHOD_ZAP_GRAPHQL, bearer, org, &payload)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, Outcome};
    use tokio::io::BufReader;

    const REQ_FROM_GO: &str = "5a415000020000c810000000340000000100ffff090000000000000010000000060000000e00000002000000746f6b2e656e6869";
    const RESP_FROM_GO: &str =
        "5a415000020000c81000000029000000c800000009000000000000000800000005000000626f647921";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn router_envelopes_match_go_golden_vectors() {
        assert_eq!(
            router_request(0xFFFF0001, 9, b"tok.en", b"hi"),
            unhex(REQ_FROM_GO)
        );
        assert_eq!(router_response(200, 9, b"body!"), unhex(RESP_FROM_GO));
        assert_eq!(
            router_request_parts(&unhex(REQ_FROM_GO)).unwrap(),
            (0xFFFF0001, 9, &b"tok.en"[..], &b"hi"[..])
        );
        assert_eq!(
            router_response_parts(&unhex(RESP_FROM_GO)).unwrap(),
            (200, 9, &b"body!"[..])
        );
    }

    #[test]
    fn mcp_and_graphql_binary_codecs_roundtrip() {
        let mcp = encode_mcp_req_bin("tools/list", br#"{"cursor":null}"#);
        let (m, p) = decode_mcp_req_bin(&mcp).unwrap();
        assert_eq!(m, "tools/list");
        assert_eq!(p, br#"{"cursor":null}"#);

        let gql = encode_graphql_req_bin("{ zap { version } }", "Q", br#"{"x":1}"#);
        let (q, op, vars) = decode_graphql_req_bin(&gql).unwrap();
        assert_eq!(q, "{ zap { version } }");
        assert_eq!(op, "Q");
        assert_eq!(vars, br#"{"x":1}"#);
    }

    #[test]
    fn ws_url_for_rejects_plain_zap_fail_closed() {
        assert!(ws_url_for("zap://api.hanzo.ai", CANONICAL_WS_PATH).is_err());
        assert!(ws_url_for("ZAP://127.0.0.1:9650", CANONICAL_WS_PATH).is_err());
        assert!(ws_url_for("zap+pq://", CANONICAL_WS_PATH).is_err());
        assert_eq!(
            ws_url_for("zap+pq://api.hanzo.ai/", CANONICAL_WS_PATH).unwrap(),
            "zap+pq://api.hanzo.ai/v1/ws"
        );
        assert_eq!(
            ws_url_for("https://api.hanzo.ai/", CANONICAL_WS_PATH).unwrap(),
            "wss://api.hanzo.ai/v1/ws"
        );
    }

    #[tokio::test]
    async fn zap_client_ws_authenticates_mints_ticket_and_recovers_401() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_auth = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let seen_clone = Arc::clone(&seen_auth);

        let server = tokio::spawn(async move {
            let mut ticket = b"ZPT1".to_vec();
            ticket.extend_from_slice(&[0xCDu8; 32]);

            for conn_idx in 0..3usize {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (rh, mut wh) = sock.split();
                let mut reader = BufReader::new(rh);
                ::zap::ws::tokio_ws::accept(&mut reader, &mut wh)
                    .await
                    .unwrap();

                let mut frame = Vec::new();
                while ::zap::ws::tokio_ws::read_bin_into(&mut reader, &mut wh, false, &mut frame)
                    .await
                    .unwrap()
                {
                    let (method, promise, cap, payload) = router_request_parts(&frame).unwrap();
                    match (conn_idx, method) {
                        (0, METHOD_ZAP_AUTH) => {
                            seen_clone.lock().unwrap().push(cap.to_vec());
                            let r = router_response(200, promise, &[]);
                            ::zap::ws::tokio_ws::write_server_bin(&mut wh, &r)
                                .await
                                .unwrap();
                        }
                        (0, METHOD_ZAP_TICKET) => {
                            let r = router_response(200, promise, &ticket);
                            ::zap::ws::tokio_ws::write_server_bin(&mut wh, &r)
                                .await
                                .unwrap();
                        }
                        (0, METHOD_ZAP_MCP) => {
                            let (rpc_m, _) = decode_mcp_req_bin(payload).unwrap();
                            assert_eq!(rpc_m, "tools/list");
                            let r = router_response(200, promise, br#"{"result":{"tools":[]}}"#);
                            ::zap::ws::tokio_ws::write_server_bin(&mut wh, &r)
                                .await
                                .unwrap();
                            break;
                        }
                        (1, METHOD_ZAP_AUTH) => {
                            seen_clone.lock().unwrap().push(cap.to_vec());
                            let r = router_response(401, promise, b"ticket rotated");
                            ::zap::ws::tokio_ws::write_server_bin(&mut wh, &r)
                                .await
                                .unwrap();
                            break;
                        }
                        (2, METHOD_ZAP_AUTH) => {
                            seen_clone.lock().unwrap().push(cap.to_vec());
                            let r = router_response(200, promise, &[]);
                            ::zap::ws::tokio_ws::write_server_bin(&mut wh, &r)
                                .await
                                .unwrap();
                        }
                        (2, METHOD_ZAP_TICKET) => {
                            let r = router_response(200, promise, &ticket);
                            ::zap::ws::tokio_ws::write_server_bin(&mut wh, &r)
                                .await
                                .unwrap();
                        }
                        (2, METHOD_ZAP_PING) => {
                            let r = router_response(200, promise, &[1, 0, 0, 0, 0, 0, 0, 0, 0]);
                            ::zap::ws::tokio_ws::write_server_bin(&mut wh, &r)
                                .await
                                .unwrap();
                            break;
                        }
                        other => panic!("unexpected (conn_idx, method): {other:?}"),
                    }
                }
            }
        });

        let client = ZapClient::with_ticket_config(
            format!("http://{addr}"),
            Duration::from_secs(300),
            Duration::from_secs(60),
        );

        let (st1, b1) = client
            .call_mcp("sk-cli-bearer", Some("hanzo"), "tools/list", b"{}")
            .await
            .unwrap();
        assert_eq!(st1, 200);
        assert_eq!(b1, br#"{"result":{"tools":[]}}"#);

        let (st2, b2) = client.ping("sk-cli-bearer").await.unwrap();
        assert_eq!(st2, 200);
        assert_eq!(b2.len(), 9);

        server.await.unwrap();
        let auths = seen_auth.lock().unwrap();
        assert_eq!(auths.len(), 3);
        assert_eq!(auths[0], b"sk-cli-bearer");
        assert!(is_session_ticket(&auths[1]));
        assert_eq!(auths[2], b"sk-cli-bearer");
    }

    #[tokio::test]
    async fn client_new_defaults_to_native_zap_over_zap_transport_conn() {
        let srv = ::zap::transport::Server::listen("ws://127.0.0.1:0", |_| {
            |env: &[u8]| -> Result<Vec<u8>, ::zap::Error> {
                let call = ::zap::rpc::parse_request_ref(env)?;
                if call.method == 0x0002 {
                    return Ok(::zap::rpc::build_response(200, call.promise_id, b"pong-bin"));
                }
                let (method_line, arg_json) =
                    decode_zapface_request(call.payload).map_err(::zap::Error::Io)?;
                let inner = match method_line {
                    "POST iam/tokens/issue?id=usr_42" => {
                        assert_eq!(call.cap, b"hk-operator");
                        encode_zapface_reply(
                            true,
                            200,
                            r#"{"json":{"accessToken":"act_42","expiresIn":3600}}"#,
                            "",
                        )
                    }
                    "POST card" => {
                        assert_eq!(call.cap, b"act_42");
                        assert!(arg_json.contains(r#""limit":500"#));
                        encode_zapface_reply(
                            true,
                            200,
                            r#"{"json":{"id":"card_1","limit":500}}"#,
                            "",
                        )
                    }
                    "POST card/high" => encode_zapface_reply(
                        true,
                        202,
                        r#"{"json":{"status":"held","id":"apr_9","clause":"card.limit","reason":"needs cfo"}}"#,
                        "",
                    ),
                    "GET admin/secret" => encode_zapface_reply(
                        false,
                        403,
                        "",
                        r#"{"code":"FORBIDDEN","msg":"insufficient scope"}"#,
                    ),
                    other => panic!("unexpected zapface method: {other}"),
                };
                Ok(::zap::rpc::build_response(200, call.promise_id, &inner))
            }
        })
        .await
        .unwrap();

        let origin = srv.addr().to_string();
        let user = Client::new("hk-operator")
            .issuer(&origin)
            .base(&origin)
            .r#as("usr_42");

        // Direct binary `.zap` ordinal RPC on Client::new
        let raw = user.invoke(0x0002, b"").await.unwrap();
        assert_eq!(raw.status, 200);
        assert_eq!(raw.body, b"pong-bin");

        let created = user
            .call::<Value>(Method::POST, "/v1/card", Some(json!({"limit": 500})))
            .await
            .unwrap()
            .done()
            .unwrap();
        assert_eq!(created, json!({"id": "card_1", "limit": 500}));

        let held = user
            .call::<Value>(Method::POST, "/v1/card/high", Some(json!({"limit": 99999})))
            .await
            .unwrap();
        let Outcome::Held(apr) = held else {
            panic!("expected Held outcome");
        };
        assert_eq!(apr.id, "apr_9");

        let err = user
            .call::<Value>(Method::GET, "/v1/admin/secret", None)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Api { status: 403, .. }));
        assert_eq!(err.to_string(), "403: insufficient scope");

        srv.close();
    }
}
