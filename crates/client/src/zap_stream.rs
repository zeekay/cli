//! Shared canonical binary ZAP v2 realtime codec and transport over:
//! - `POST /v1/zap` (`application/x-zap`, length-prefixed cursor replay)
//! - `GET /v1/ws` (full-duplex binary WebSocket with `0x0010` Subscribe,
//!   `0x0013` EventPush, `0x0012` Ack, `0x0011` Unsubscribe, and durable `seq`
//!   cursor tracking)
//!
//! Wire-compatible byte-for-byte with `hanzoai/cloud/sdk/zapmux`.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{
    connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};

use crate::error::Error;
use crate::http::{local_ca_path, tls_builder};
use crate::zap::{
    http_base_for, router_request, router_response, router_response_parts, METHOD_ZAP_ACK,
    METHOD_ZAP_AUTH, METHOD_ZAP_EVENT_PUSH, METHOD_ZAP_PING, METHOD_ZAP_SUBSCRIBE,
    METHOD_ZAP_UNSUBSCRIBE,
};
pub use crate::zap::{CANONICAL_ZAP_PATH, ZAP_CODEC_V1, ZAP_CONTENT_TYPE};
use crate::zoo::is_loopback_url;

pub const ZAP_MAGIC: &[u8; 4] = b"ZAP\0";
pub const ZAP_VERSION: u16 = 2;
pub const ZAP_FRAME_ROUTER: u16 = 200;
pub const CANONICAL_WS_PATH: &str = "/v1/ws";

pub const TOPIC_WORKFLOW_EVENTS: &str = "workflow.events";
pub const TOPIC_WORKFLOW_GPU: &str = "workflow.gpu";
pub const TOPIC_DEPLOY_EVENTS: &str = "deploy.events";
pub const TOPIC_ZOO_PUBLIC: &str = "zoo.public";
pub const TOPIC_ZOO_PRIVATE: &str = "zoo.private";

pub const METHOD_AUTH: u32 = METHOD_ZAP_AUTH;
pub const METHOD_PING: u32 = METHOD_ZAP_PING;
pub const METHOD_SUBSCRIBE: u32 = METHOD_ZAP_SUBSCRIBE;
pub const METHOD_UNSUBSCRIBE: u32 = METHOD_ZAP_UNSUBSCRIBE;
pub const METHOD_ACK: u32 = METHOD_ZAP_ACK;
pub const METHOD_EVENT_PUSH: u32 = METHOD_ZAP_EVENT_PUSH;

/// Decoded ZAP v2 Router Response envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZapResponse<'a> {
    pub status: u32,
    pub promise_id: u32,
    pub body: &'a [u8],
}

/// Decoded `0x0010` Subscribe acknowledgement payload (`[1u8][sub_id: u32 LE][latest_seq: u64 LE]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZapSubscribeAck {
    pub sub_id: u32,
    pub latest_seq: u64,
}

/// Decoded zero-copy `0x0013` EventPush binary frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZapEventPush<'a> {
    pub seq: u64,
    pub sub_id: u32,
    pub topic: &'a str,
    pub payload: &'a [u8],
}

/// Owned event delivered by [`ZapStream`] or [`subscribe_replay`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZapEvent {
    pub seq: u64,
    pub sub_id: u32,
    pub topic: String,
    pub payload: Vec<u8>,
}

impl ZapEvent {
    pub fn from_push(push: ZapEventPush<'_>) -> Self {
        Self {
            seq: push.seq,
            sub_id: push.sub_id,
            topic: push.topic.to_string(),
            payload: push.payload.to_vec(),
        }
    }

    pub fn as_push(&self) -> ZapEventPush<'_> {
        ZapEventPush {
            seq: self.seq,
            sub_id: self.sub_id,
            topic: &self.topic,
            payload: &self.payload,
        }
    }

    pub fn payload_str(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.payload)
    }

    pub fn payload_json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.payload)
    }
}

/// Result of a one-shot binary `POST /v1/zap` `0x0010` Subscribe cursor replay.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZapReplay {
    pub sub_id: u32,
    pub latest_seq: u64,
    pub cursor_seq: u64,
    pub topic: String,
    pub events: Vec<ZapEvent>,
}

fn bad_wire(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// Scope a canonical ZAP pubsub topic to `t-<org>-<topic>` when `org` is non-empty,
/// or bare `<topic>` when `org` is absent (matching `hanzoai/cloud/sdk/zap/topics.go`).
/// Already-scoped `t-...` topics are returned unchanged.
pub fn scoped_topic(org: Option<&str>, topic: &str) -> String {
    let base = topic.trim();
    if base.starts_with("t-") {
        return base.to_string();
    }
    match org.map(str::trim).filter(|s| !s.is_empty()) {
        Some(o) => format!("t-{o}-{base}"),
        None => base.to_string(),
    }
}

/// Map a CLI workflow/deploy namespace (or explicit dotted ZAP topic) onto a
/// canonical scoped ZAP topic (`workflow.events`, `workflow.gpu`, `deploy.events`).
pub fn topic_for_namespace(org: Option<&str>, namespace: &str) -> String {
    let trimmed = namespace.trim();
    if trimmed.starts_with("t-") || trimmed.contains('.') {
        return scoped_topic(org, trimmed);
    }
    let base = match trimmed.to_ascii_lowercase().as_str() {
        "" | "runs" | "default" | "workflow" => TOPIC_WORKFLOW_EVENTS,
        "gpu" | "gpu-jobs" => TOPIC_WORKFLOW_GPU,
        "deploy" | "deploys" | "cd" => TOPIC_DEPLOY_EVENTS,
        _ => TOPIC_WORKFLOW_EVENTS,
    };
    scoped_topic(org, base)
}

/// Encode a ZAP v2 Router Request envelope (44-byte header + `cap` + `payload`).
pub fn encode_zap_request(method: u32, promise_id: u32, cap: &[u8], payload: &[u8]) -> Vec<u8> {
    router_request(method, promise_id, cap, payload)
}

/// Encode a ZAP v2 Router Response envelope (36-byte header + `body`).
pub fn encode_zap_response(status: u32, promise_id: u32, body: &[u8]) -> Vec<u8> {
    router_response(status, promise_id, body)
}

/// Zero-copy decode of a ZAP v2 Router Response envelope.
pub fn decode_zap_response(frame: &[u8]) -> io::Result<ZapResponse<'_>> {
    if frame.len() < 16 || &frame[0..4] != ZAP_MAGIC {
        return Err(bad_wire("not a ZAP v2 frame"));
    }
    if u16::from_le_bytes([frame[4], frame[5]]) != ZAP_VERSION {
        return Err(bad_wire("unsupported ZAP frame version"));
    }
    let (status, promise_id, body) = router_response_parts(frame)?;
    Ok(ZapResponse {
        status,
        promise_id,
        body,
    })
}

/// Encode `0x0010` Subscribe payload:
/// `[1u8][sub_id: u32 LE][cursor_seq: u64 LE][topic_len: u16 LE][topic bytes]`.
pub fn encode_subscribe_payload(sub_id: u32, cursor_seq: u64, topic: &str) -> Vec<u8> {
    let tb = topic.as_bytes();
    let tn = tb.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(1 + 4 + 8 + 2 + tn);
    out.push(ZAP_CODEC_V1);
    out.extend_from_slice(&sub_id.to_le_bytes());
    out.extend_from_slice(&cursor_seq.to_le_bytes());
    out.extend_from_slice(&(tn as u16).to_le_bytes());
    out.extend_from_slice(&tb[..tn]);
    out
}

/// Decode `0x0010` Subscribe acknowledgement body:
/// `[1u8][sub_id: u32 LE][latest_seq: u64 LE]`.
pub fn decode_subscribe_ack(body: &[u8]) -> io::Result<ZapSubscribeAck> {
    if body.len() != 13 || body[0] != ZAP_CODEC_V1 {
        return Err(bad_wire("invalid ZAP subscribe ack"));
    }
    let sub_id = u32::from_le_bytes(body[1..5].try_into().unwrap());
    let latest_seq = u64::from_le_bytes(body[5..13].try_into().unwrap());
    Ok(ZapSubscribeAck { sub_id, latest_seq })
}

/// Encode `0x0011` Unsubscribe payload: `[1u8][sub_id: u32 LE]`.
pub fn encode_unsubscribe_payload(sub_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(ZAP_CODEC_V1);
    out.extend_from_slice(&sub_id.to_le_bytes());
    out
}

/// Encode `0x0012` Ack payload: `[1u8][seq: u64 LE]`.
pub fn encode_ack_payload(seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(ZAP_CODEC_V1);
    out.extend_from_slice(&seq.to_le_bytes());
    out
}

/// Encode `0x0013` EventPush binary frame:
/// `[0x0013u32 LE][1u8][seq: u64 LE][sub_id: u32 LE][topic_len: u16 LE][topic][payload_len: u32 LE][payload]`.
pub fn encode_event_push(seq: u64, sub_id: u32, topic: &str, payload: &[u8]) -> Vec<u8> {
    let tb = topic.as_bytes();
    let tn = tb.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(4 + 1 + 8 + 4 + 2 + tn + 4 + payload.len());
    out.extend_from_slice(&METHOD_EVENT_PUSH.to_le_bytes());
    out.push(ZAP_CODEC_V1);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&sub_id.to_le_bytes());
    out.extend_from_slice(&(tn as u16).to_le_bytes());
    out.extend_from_slice(&tb[..tn]);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Zero-copy decode of a `0x0013` EventPush binary frame.
pub fn decode_event_push(frame: &[u8]) -> io::Result<ZapEventPush<'_>> {
    if frame.len() < 23 {
        return Err(bad_wire("truncated EventPush frame"));
    }
    let op = u32::from_le_bytes(frame[0..4].try_into().unwrap());
    if op != METHOD_EVENT_PUSH || frame[4] != ZAP_CODEC_V1 {
        return Err(bad_wire("not a v1 EventPush frame"));
    }
    let seq = u64::from_le_bytes(frame[5..13].try_into().unwrap());
    let sub_id = u32::from_le_bytes(frame[13..17].try_into().unwrap());
    let tn = u16::from_le_bytes([frame[17], frame[18]]) as usize;
    let topic_end = 19usize
        .checked_add(tn)
        .ok_or_else(|| bad_wire("EventPush topic overflow"))?;
    if topic_end + 4 > frame.len() {
        return Err(bad_wire("truncated EventPush topic"));
    }
    let topic = std::str::from_utf8(&frame[19..topic_end])
        .map_err(|_| bad_wire("invalid UTF-8 EventPush topic"))?;
    let plen = u32::from_le_bytes(frame[topic_end..topic_end + 4].try_into().unwrap()) as usize;
    let payload_start = topic_end + 4;
    let payload_end = payload_start
        .checked_add(plen)
        .ok_or_else(|| bad_wire("EventPush payload overflow"))?;
    if payload_end > frame.len() {
        return Err(bad_wire("truncated EventPush payload"));
    }
    Ok(ZapEventPush {
        seq,
        sub_id,
        topic,
        payload: &frame[payload_start..payload_end],
    })
}

/// Encode length-prefixed `[u32 LE len][envelope]...` frames for `POST /v1/zap`.
pub fn encode_length_prefixed_envelopes(envelopes: &[&[u8]]) -> Vec<u8> {
    let total: usize = envelopes.iter().map(|e| 4 + e.len()).sum();
    let mut out = Vec::with_capacity(total);
    for env in envelopes {
        out.extend_from_slice(&(env.len() as u32).to_le_bytes());
        out.extend_from_slice(env);
    }
    out
}

/// Zero-copy decode of length-prefixed `[u32 LE len][envelope]...` frames.
pub fn decode_length_prefixed_envelopes(raw: &[u8]) -> io::Result<Vec<&[u8]>> {
    let mut frames = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        if off + 4 > raw.len() {
            return Err(bad_wire("truncated length prefix"));
        }
        let len = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if len == 0 {
            return Err(bad_wire("zero-length envelope"));
        }
        let end = off
            .checked_add(len)
            .ok_or_else(|| bad_wire("envelope length overflow"))?;
        if end > raw.len() {
            return Err(bad_wire("truncated length-prefixed envelope"));
        }
        frames.push(&raw[off..end]);
        off = end;
    }
    Ok(frames)
}

/// Decode a `POST /v1/zap` response body, accepting either a single raw `ZAP\0`
/// envelope or length-prefixed `[u32 LE len][envelope]...` frames.
pub fn decode_zap_http_envelopes(raw: &[u8]) -> io::Result<Vec<&[u8]>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() >= 16 && &raw[0..4] == ZAP_MAGIC {
        return Ok(vec![raw]);
    }
    decode_length_prefixed_envelopes(raw)
}

/// Canonical unary/replay binary ZAP URL (`{http_base}/v1/zap`), rejecting plain `zap://`.
pub fn zap_url_for(api_base: &str) -> Result<String, Error> {
    let base = http_base_for(api_base).map_err(|e| Error::Transport {
        url: api_base.to_string(),
        cause: e.to_string(),
    })?;
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with(CANONICAL_ZAP_PATH) {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{trimmed}{CANONICAL_ZAP_PATH}"))
    }
}

/// Canonical full-duplex binary WebSocket ZAP URL (`ws(s)://{host}/v1/ws`), rejecting plain `zap://`.
pub fn ws_url_for(api_base: &str) -> Result<String, Error> {
    let raw = api_base.trim().trim_end_matches('/');
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("zap://") {
        return Err(Error::Transport {
            url: raw.to_string(),
            cause: format!("fail-closed: plain zap:// is forbidden ({raw}); use zap+pq://"),
        });
    }
    let ws_base = if let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("HTTPS://"))
    {
        format!("wss://{rest}")
    } else if let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))
    {
        format!("ws://{rest}")
    } else if let Some(rest) = raw
        .strip_prefix("zap+pq://")
        .or_else(|| raw.strip_prefix("ZAP+PQ://"))
    {
        if rest.is_empty() {
            return Err(Error::Transport {
                url: raw.to_string(),
                cause: "zap+pq:// endpoint is missing host".to_string(),
            });
        }
        format!("wss://{rest}")
    } else if lower.starts_with("ws://") || lower.starts_with("wss://") {
        raw.to_string()
    } else if raw.is_empty() {
        return Err(Error::Transport {
            url: String::new(),
            cause: "empty API base URL".to_string(),
        });
    } else {
        format!("wss://{raw}")
    };
    let trimmed = ws_base.trim_end_matches('/');
    if trimmed.ends_with(CANONICAL_WS_PATH) {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{trimmed}{CANONICAL_WS_PATH}"))
    }
}

fn ws_tls_connector() -> Connector {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let cfg = CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        let _ = roots.add_parsable_certificates(native.certs);
        for path in [
            local_ca_path(),
            std::env::var_os("HANZO_CA_BUNDLE").map(std::path::PathBuf::from),
        ]
        .into_iter()
        .flatten()
        {
            if let Ok(pem) = std::fs::read(&path) {
                let certs: Vec<CertificateDer<'static>> =
                    CertificateDer::pem_slice_iter(&pem).flatten().collect();
                let _ = roots.add_parsable_certificates(certs);
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(client_cfg)
    });
    Connector::Rustls(Arc::clone(cfg))
}

fn status_error(status: u32, body: &[u8]) -> Error {
    let text = String::from_utf8_lossy(body).trim().to_string();
    let value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    Error::Api {
        status: status.min(u16::MAX as u32) as u16,
        body: value,
    }
}

fn ws_connect_error(url: &str, err: WsError) -> Error {
    match err {
        WsError::Http(resp) => {
            let status = resp.status().as_u16();
            let raw = resp.body().as_deref().unwrap_or(&[]);
            status_error(u32::from(status), raw)
        }
        other => Error::Transport {
            url: url.to_string(),
            cause: other.to_string(),
        },
    }
}

fn is_event_push_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && u32::from_le_bytes(bytes[0..4].try_into().unwrap()) == METHOD_EVENT_PUSH
}

/// One-shot binary `POST /v1/zap` `0x0010` Subscribe replay for cursor catch-up.
pub async fn subscribe_replay(
    base: &str,
    token: Option<&str>,
    org: Option<&str>,
    topic: &str,
    cursor: u64,
    timeout: Duration,
) -> Result<ZapReplay, Error> {
    let url = zap_url_for(base)?;
    let topic = topic.trim().to_string();
    let sub_id = 1u32;
    let promise_id = 1u32;
    let cap = token.map(str::as_bytes).unwrap_or(&[]);
    let payload = encode_subscribe_payload(sub_id, cursor, &topic);
    let env = encode_zap_request(METHOD_SUBSCRIBE, promise_id, cap, &payload);

    let mut builder = if is_loopback_url(base) {
        reqwest::Client::builder().no_proxy()
    } else {
        tls_builder()
    };
    builder = builder.connect_timeout(timeout).timeout(timeout);
    let http = builder.build().map_err(|e| Error::Transport {
        url: url.clone(),
        cause: e.to_string(),
    })?;

    let mut req = http
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, ZAP_CONTENT_TYPE)
        .body(env);
    if let Some(tok) = token.filter(|s| !s.is_empty()) {
        req = req.bearer_auth(tok);
    }
    if let Some(o) = org.filter(|s| !s.is_empty()) {
        req = req.header("X-Org-Id", o);
    }

    let resp = req.send().await.map_err(|e| Error::Transport {
        url: url.clone(),
        cause: e.to_string(),
    })?;
    let http_status = resp.status().as_u16();
    let raw = resp.bytes().await.map_err(|e| Error::Transport {
        url: url.clone(),
        cause: e.to_string(),
    })?;
    if !(200..300).contains(&http_status) {
        return Err(status_error(u32::from(http_status), &raw));
    }

    let envelopes = decode_zap_http_envelopes(&raw).map_err(|e| Error::Transport {
        url: url.clone(),
        cause: format!("decoding /v1/zap replay envelopes: {e}"),
    })?;

    let mut latest_seq = cursor;
    let mut ack_sub_id = sub_id;
    let mut events = Vec::new();
    for frame in envelopes {
        if frame.len() >= 4 && &frame[0..4] == ZAP_MAGIC {
            let decoded = decode_zap_response(frame).map_err(|e| Error::Transport {
                url: url.clone(),
                cause: format!("decoding ZAP response envelope: {e}"),
            })?;
            if !(200..300).contains(&decoded.status) {
                return Err(status_error(decoded.status, decoded.body));
            }
            if is_event_push_bytes(decoded.body) {
                let push = decode_event_push(decoded.body).map_err(|e| Error::Transport {
                    url: url.clone(),
                    cause: format!("decoding ZAP EventPush: {e}"),
                })?;
                let ev = ZapEvent::from_push(push);
                latest_seq = latest_seq.max(ev.seq);
                events.push(ev);
            } else if decoded.body.len() == 13 && decoded.body[0] == ZAP_CODEC_V1 {
                if let Ok(ack) = decode_subscribe_ack(decoded.body) {
                    ack_sub_id = ack.sub_id;
                    latest_seq = latest_seq.max(ack.latest_seq);
                }
            }
        } else if is_event_push_bytes(frame) {
            let push = decode_event_push(frame).map_err(|e| Error::Transport {
                url: url.clone(),
                cause: format!("decoding raw ZAP EventPush: {e}"),
            })?;
            let ev = ZapEvent::from_push(push);
            latest_seq = latest_seq.max(ev.seq);
            events.push(ev);
        }
    }

    Ok(ZapReplay {
        sub_id: ack_sub_id,
        latest_seq,
        cursor_seq: cursor,
        topic,
        events,
    })
}

/// Shared full-duplex binary WebSocket ZAP v2 event stream over `GET /v1/ws`.
pub struct ZapStream {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    url: String,
    topic: String,
    sub_id: u32,
    next_promise: u32,
    latest_seq: u64,
    last_seq: u64,
    pending: VecDeque<ZapEvent>,
}

impl ZapStream {
    /// Open a binary WebSocket to `/v1/ws`, send `0x0010` Subscribe for `topic`
    /// starting at `cursor`, and await the server's Subscribe acknowledgement.
    pub async fn connect(
        base: &str,
        token: Option<&str>,
        org: Option<&str>,
        topic: &str,
        cursor: u64,
        connect_timeout: Duration,
    ) -> Result<Self, Error> {
        let url = ws_url_for(base)?;
        let topic = topic.trim().to_string();

        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|e| Error::Transport {
                url: url.clone(),
                cause: e.to_string(),
            })?;
        if let Some(tok) = token.filter(|s| !s.is_empty()) {
            let val =
                HeaderValue::from_str(&format!("Bearer {tok}")).map_err(|e| Error::Transport {
                    url: url.clone(),
                    cause: e.to_string(),
                })?;
            request.headers_mut().insert("Authorization", val);
        }
        if let Some(o) = org.filter(|s| !s.is_empty()) {
            let val = HeaderValue::from_str(o).map_err(|e| Error::Transport {
                url: url.clone(),
                cause: e.to_string(),
            })?;
            request.headers_mut().insert("X-Org-Id", val);
        }

        let connector = if url.starts_with("wss://") {
            Some(ws_tls_connector())
        } else {
            Some(Connector::Plain)
        };

        let (mut ws, _resp) = tokio::time::timeout(
            connect_timeout,
            connect_async_tls_with_config(request, None, false, connector),
        )
        .await
        .map_err(|_| Error::Transport {
            url: url.clone(),
            cause: format!(
                "WebSocket connect timed out after {}s",
                connect_timeout.as_secs()
            ),
        })?
        .map_err(|e| ws_connect_error(&url, e))?;

        let sub_id = 1u32;
        let promise_id = 1u32;
        let cap = token.map(str::as_bytes).unwrap_or(&[]);
        let sub_payload = encode_subscribe_payload(sub_id, cursor, &topic);
        let sub_frame = encode_zap_request(METHOD_SUBSCRIBE, promise_id, cap, &sub_payload);

        ws.send(Message::Binary(sub_frame.into()))
            .await
            .map_err(|e| Error::Transport {
                url: url.clone(),
                cause: format!("sending ZAP Subscribe frame: {e}"),
            })?;

        let mut latest_seq = cursor;
        let mut pending = VecDeque::new();
        let ack_sub_id = loop {
            let msg = tokio::time::timeout(connect_timeout, ws.next())
                .await
                .map_err(|_| Error::Transport {
                    url: url.clone(),
                    cause: "timed out waiting for ZAP Subscribe ack".to_string(),
                })?;
            match msg {
                Some(Ok(Message::Binary(bytes))) => {
                    if bytes.len() >= 4 && &bytes[0..4] == ZAP_MAGIC {
                        let resp = decode_zap_response(&bytes).map_err(|e| Error::Transport {
                            url: url.clone(),
                            cause: format!("decoding ZAP Subscribe response: {e}"),
                        })?;
                        if !(200..300).contains(&resp.status) {
                            return Err(status_error(resp.status, resp.body));
                        }
                        if is_event_push_bytes(resp.body) {
                            let push =
                                decode_event_push(resp.body).map_err(|e| Error::Transport {
                                    url: url.clone(),
                                    cause: format!("decoding pre-ack EventPush: {e}"),
                                })?;
                            pending.push_back(ZapEvent::from_push(push));
                            continue;
                        }
                        let ack =
                            decode_subscribe_ack(resp.body).map_err(|e| Error::Transport {
                                url: url.clone(),
                                cause: format!("decoding ZAP Subscribe ack body: {e}"),
                            })?;
                        latest_seq = latest_seq.max(ack.latest_seq);
                        break ack.sub_id;
                    } else if is_event_push_bytes(&bytes) {
                        let push = decode_event_push(&bytes).map_err(|e| Error::Transport {
                            url: url.clone(),
                            cause: format!("decoding pre-ack raw EventPush: {e}"),
                        })?;
                        pending.push_back(ZapEvent::from_push(push));
                    }
                }
                Some(Ok(Message::Ping(p))) => {
                    let _ = ws.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_)))
                | Some(Ok(Message::Text(_)))
                | Some(Ok(Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    return Err(Error::Transport {
                        url: url.clone(),
                        cause: "WebSocket closed before ZAP Subscribe ack".to_string(),
                    });
                }
                Some(Err(e)) => {
                    return Err(Error::Transport {
                        url: url.clone(),
                        cause: e.to_string(),
                    });
                }
            }
        };

        Ok(Self {
            ws,
            url,
            topic,
            sub_id: ack_sub_id,
            next_promise: 2,
            latest_seq,
            last_seq: latest_seq,
            pending,
        })
    }

    pub fn topic(&self) -> &str {
        &self.topic
    }

    pub fn sub_id(&self) -> u32 {
        self.sub_id
    }

    pub fn latest_seq(&self) -> u64 {
        self.latest_seq
    }

    /// Highest durable bus sequence number seen on this stream.
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    fn alloc_promise(&mut self) -> u32 {
        let p = self.next_promise;
        self.next_promise = self.next_promise.wrapping_add(1).max(1);
        p
    }

    /// Send a binary `0x0012` Ack frame for `seq`.
    pub async fn send_ack(&mut self, seq: u64) -> Result<(), Error> {
        let promise_id = self.alloc_promise();
        let frame = encode_zap_request(METHOD_ACK, promise_id, &[], &encode_ack_payload(seq));
        self.ws
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|e| Error::Transport {
                url: self.url.clone(),
                cause: format!("sending ZAP Ack for seq {seq}: {e}"),
            })
    }

    /// Send a binary `0x0002` Ping keepalive frame.
    pub async fn ping(&mut self) -> Result<(), Error> {
        let promise_id = self.alloc_promise();
        let frame = encode_zap_request(METHOD_PING, promise_id, &[], &[]);
        self.ws
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|e| Error::Transport {
                url: self.url.clone(),
                cause: format!("sending ZAP Ping: {e}"),
            })
    }

    /// Receive the next `0x0013` EventPush from `/v1/ws`, updating the durable
    /// `seq` cursor and sending a binary `0x0012` Ack frame for each event.
    pub async fn next_event(&mut self) -> Result<Option<ZapEvent>, Error> {
        if let Some(ev) = self.pending.pop_front() {
            self.last_seq = self.last_seq.max(ev.seq);
            self.send_ack(ev.seq).await?;
            return Ok(Some(ev));
        }

        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    let event_slice: Option<&[u8]> = if bytes.len() >= 4
                        && &bytes[0..4] == ZAP_MAGIC
                    {
                        let resp = decode_zap_response(&bytes).map_err(|e| Error::Transport {
                            url: self.url.clone(),
                            cause: format!("decoding ZAP frame: {e}"),
                        })?;
                        if !(200..300).contains(&resp.status) {
                            return Err(status_error(resp.status, resp.body));
                        }
                        if is_event_push_bytes(resp.body) {
                            Some(resp.body)
                        } else {
                            // Subscribe/Ack/Ping response envelope — ignore.
                            None
                        }
                    } else if is_event_push_bytes(&bytes) {
                        Some(&bytes)
                    } else {
                        None
                    };

                    if let Some(raw_push) = event_slice {
                        let push = decode_event_push(raw_push).map_err(|e| Error::Transport {
                            url: self.url.clone(),
                            cause: format!("decoding EventPush: {e}"),
                        })?;
                        let ev = ZapEvent::from_push(push);
                        self.last_seq = self.last_seq.max(ev.seq);
                        self.send_ack(ev.seq).await?;
                        return Ok(Some(ev));
                    }
                }
                Some(Ok(Message::Ping(p))) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_)))
                | Some(Ok(Message::Text(_)))
                | Some(Ok(Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(e)) => {
                    return Err(Error::Transport {
                        url: self.url.clone(),
                        cause: e.to_string(),
                    });
                }
            }
        }
    }

    /// Best-effort `0x0011` Unsubscribe and WebSocket close handshake.
    pub async fn close(&mut self) -> Result<(), Error> {
        let promise_id = self.alloc_promise();
        let unsub = encode_zap_request(
            METHOD_UNSUBSCRIBE,
            promise_id,
            &[],
            &encode_unsubscribe_payload(self.sub_id),
        );
        let _ = self.ws.send(Message::Binary(unsub.into())).await;
        let _ = self.ws.close(None).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn scoped_and_namespace_topics_match_canonical_contract() {
        assert_eq!(
            scoped_topic(Some("hanzo"), TOPIC_WORKFLOW_EVENTS),
            "t-hanzo-workflow.events"
        );
        assert_eq!(
            scoped_topic(Some("hanzo"), "t-hanzo-workflow.events"),
            "t-hanzo-workflow.events"
        );
        assert_eq!(scoped_topic(None, TOPIC_WORKFLOW_EVENTS), "workflow.events");
        assert_eq!(
            topic_for_namespace(Some("hanzo"), "runs"),
            "t-hanzo-workflow.events"
        );
        assert_eq!(
            topic_for_namespace(Some("hanzo"), "gpu"),
            "t-hanzo-workflow.gpu"
        );
        assert_eq!(
            topic_for_namespace(Some("hanzo"), "deploy"),
            "t-hanzo-deploy.events"
        );
        assert_eq!(topic_for_namespace(None, "deploy.events"), "deploy.events");
    }

    #[tokio::test]
    async fn ws_connect_maps_http_401_and_404_to_typed_api_error() {
        for status in [401u16, 404u16] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = format!(r#"{{"error":"status {status}"}}"#);
                let resp = format!(
                    "HTTP/1.1 {status} Err\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });

            let err = ZapStream::connect(
                &format!("http://{addr}"),
                None,
                Some("hanzo"),
                "t-hanzo-workflow.events",
                0,
                Duration::from_secs(5),
            )
            .await
            .err()
            .expect("must return typed Api error");
            srv.await.unwrap();

            match err {
                Error::Api { status: got, .. } => assert_eq!(got, status),
                other => panic!("expected Error::Api({status}), got {other:?}"),
            }
        }
    }
}
