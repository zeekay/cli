//! Canonical native binary ZAP v2 flow event streaming (`/v1/ws` + `POST /v1/zap`)
//! with durable numeric `seq` cursor persistence in `~/.hanzo/state/zap-cursor`.
//!
//! Gracefully falls back to legacy `GET /v1/flow/events` SSE ONLY when talking to
//! a local loopback dev daemon (`127.0.0.1` / `localhost` / `[::1]`) that does not
//! expose `/v1/ws`. Never falls back on 401/403 unauthorized responses or remote Cloud.

use anyhow::{Context, Result};
use hanzo_client::zap_stream::{self, ZapEvent, ZapStream};
use hanzo_client::zoo::is_loopback_url;
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::commands::product::{enc, Seam};
use crate::runtime::jobs::{state_dir, workflow_namespace};

pub const FLOW_EVENTS_PATH: &str = "/v1/flow/events";

pub const TERMINAL_FLOW_EVENTS: &[&str] = &[
    "activity.completed",
    "activity.failed",
    "activity.canceled",
    "activity.timedout",
    "flow.completed",
    "flow.failed",
    "flow.canceled",
];

/// Options controlling a binary ZAP v2 flow event subscription or replay.
#[derive(Debug, Clone, Default)]
pub struct FlowStreamOptions {
    /// Explicit ZAP topic override (e.g. `workflow.events`, `workflow.gpu`, `deploy.events`).
    pub topic: Option<String>,
    /// Explicit durable bus sequence cursor (`None` uses persisted cursor if `persist_cursor`).
    pub cursor: Option<u64>,
    /// Perform one-shot binary `POST /v1/zap` cursor replay catch-up and exit.
    pub replay_once: bool,
    /// Persist highest observed durable `seq` cursor to `~/.hanzo/state/zap-cursor`.
    pub persist_cursor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEvent {
    pub seq: u64,
    pub topic: String,
    pub event: String,
    pub id: Option<String>,
    pub data: String,
    pub kind: String,
    pub namespace: String,
    pub workflow_id: String,
    pub run_id: String,
    pub message: Option<String>,
}

fn jstr<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .unwrap_or("")
}

fn jstr_nested<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    let top = jstr(v, keys);
    if !top.is_empty() {
        return top;
    }
    v.get("data").map(|d| jstr(d, keys)).unwrap_or("")
}

impl FlowEvent {
    /// Parse a binary ZAP v2 [`ZapEvent`] into a structured [`FlowEvent`].
    pub fn from_zap(ev: &ZapEvent) -> Self {
        let data = ev.payload_str().into_owned();
        let v: Value = serde_json::from_slice(&ev.payload).unwrap_or(Value::Null);
        let event_name = jstr(&v, &["event", "kind", "type"]);
        let kind_name = jstr(&v, &["kind", "type", "event"]);
        let kind = if kind_name.is_empty() {
            "message".to_string()
        } else {
            kind_name.to_string()
        };
        let event = if event_name.is_empty() {
            kind.clone()
        } else {
            event_name.to_string()
        };
        let wf = jstr_nested(
            &v,
            &["workflow_id", "flow_id", "activityId", "id", "job_id"],
        )
        .to_string();
        let rid = {
            let r = jstr_nested(&v, &["run_id", "runId"]);
            if r.is_empty() {
                wf.clone()
            } else {
                r.to_string()
            }
        };
        let msg = jstr_nested(&v, &["line", "message", "log", "text", "output"]);
        let ns = jstr_nested(&v, &["namespace"]).to_string();

        Self {
            seq: ev.seq,
            topic: ev.topic.clone(),
            event,
            id: Some(ev.seq.to_string()),
            data,
            kind,
            namespace: ns,
            workflow_id: wf,
            run_id: rid,
            message: (!msg.is_empty()).then(|| msg.to_string()),
        }
    }

    pub fn is_terminal(&self) -> bool {
        TERMINAL_FLOW_EVENTS.contains(&self.kind.as_str())
    }

    pub fn matches_target(&self, tracked: &HashSet<String>) -> bool {
        if tracked.is_empty() {
            return true;
        }
        tracked.contains(&self.workflow_id) || tracked.contains(&self.run_id)
    }
}

/// Legacy SSE frame parser (retained strictly for local loopback dev-daemon fallback).
#[derive(Default)]
pub struct SseEventParser {
    event: String,
    id: Option<String>,
    data_lines: Vec<String>,
}

impl SseEventParser {
    pub fn feed_line(&mut self, line: &str) -> Option<FlowEvent> {
        let line = line.trim_end_matches('\r');
        if line.starts_with(':') {
            return None;
        }
        if line.is_empty() {
            return self.flush();
        }
        if let Some(v) = line.strip_prefix("event:") {
            self.event = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("id:") {
            self.id = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("data:") {
            self.data_lines
                .push(v.strip_prefix(' ').unwrap_or(v).to_string());
        }
        None
    }

    pub fn flush(&mut self) -> Option<FlowEvent> {
        if self.data_lines.is_empty() {
            self.event.clear();
            self.id = None;
            return None;
        }
        let data = std::mem::take(&mut self.data_lines).join("\n");
        let event = std::mem::take(&mut self.event);
        let id = self.id.take();
        let seq = id
            .as_deref()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let v: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
        let k = jstr(&v, &["kind", "type"]);
        let msg = jstr(&v, &["line", "message", "log", "text", "output"]);
        let wf = jstr(&v, &["workflow_id", "flow_id", "activityId", "id"]).to_string();
        let rid = {
            let r = jstr(&v, &["run_id", "runId"]);
            if r.is_empty() {
                wf.clone()
            } else {
                r.to_string()
            }
        };
        Some(FlowEvent {
            seq,
            topic: String::new(),
            kind: if k.is_empty() {
                event.clone()
            } else {
                k.to_string()
            },
            event,
            id,
            data,
            namespace: jstr(&v, &["namespace"]).to_string(),
            workflow_id: wf,
            run_id: rid,
            message: (!msg.is_empty()).then(|| msg.to_string()),
        })
    }
}

// ── Durable ZAP v2 Cursor Persistence ────────────────────────────────────────

pub fn zap_cursor_path() -> PathBuf {
    state_dir().join("zap-cursor")
}

pub fn sse_cursor_path() -> PathBuf {
    state_dir().join("sse-cursor")
}

fn write_atomic_text(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating state dir {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, content)
        .with_context(|| format!("writing state file {}", path.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("committing state file {}", path.display()))?;
    Ok(())
}

pub fn load_zap_cursor() -> Option<u64> {
    std::fs::read_to_string(zap_cursor_path())
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or_else(|| {
            std::fs::read_to_string(sse_cursor_path())
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
        })
}

pub fn save_zap_cursor(seq: u64) -> Result<()> {
    write_atomic_text(&zap_cursor_path(), &seq.to_string())
}

pub fn load_sse_cursor() -> Option<String> {
    let path = sse_cursor_path();
    std::fs::read_to_string(&path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn save_sse_cursor(event_id: &str) -> Result<()> {
    let trimmed = event_id.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    write_atomic_text(&sse_cursor_path(), trimmed)
}

/// True ONLY when talking to a local loopback dev daemon whose `/v1/ws`
/// endpoint is absent/unsupported (never for 401/403 or remote Cloud).
pub(crate) fn is_local_ws_unsupported(base: &str, err: &hanzo_client::Error) -> bool {
    if !is_loopback_url(base) {
        return false;
    }
    matches!(
        err,
        hanzo_client::Error::Api {
            status: 400 | 404 | 405 | 501,
            ..
        }
    )
}

fn format_zap_error(topic: &str, err: hanzo_client::Error) -> anyhow::Error {
    match err {
        hanzo_client::Error::Api { status: 401, .. } => anyhow::anyhow!(
            "unauthorized subscribing to ZAP topic `{topic}` (HTTP 401) — run `hanzo login` or set HANZO_API_KEY"
        ),
        hanzo_client::Error::Api { status: 403, body } => anyhow::anyhow!(
            "forbidden subscribing to ZAP topic `{topic}` (HTTP 403): {body}"
        ),
        other => anyhow::anyhow!("ZAP stream `{topic}` failed: {other}"),
    }
}

/// Resolve the canonical ZAP topic for a flow namespace or explicit override.
pub fn resolve_flow_topic(
    org: Option<&str>,
    namespace: &str,
    topic_override: Option<&str>,
) -> String {
    match topic_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => zap_stream::scoped_topic(org, t),
        None => zap_stream::topic_for_namespace(org, namespace),
    }
}

/// Stream or replay flow events natively over binary ZAP v2 (`/v1/ws` full-duplex
/// or `POST /v1/zap` one-shot cursor replay). Strictly zero polling and zero sleep.
pub async fn stream_flow_events_zap(
    seam: &Seam,
    namespace: &str,
    tracked: &HashSet<String>,
    timeout: Duration,
    opts: FlowStreamOptions,
    mut on_event: impl FnMut(&FlowEvent),
) -> Result<Vec<FlowEvent>> {
    let base = seam.http_base_url();
    let token_str = seam.current_token()?;
    let token = (!token_str.trim().is_empty()).then_some(token_str.as_str());
    let org = seam.org.as_deref();
    let topic = resolve_flow_topic(org, namespace, opts.topic.as_deref());
    let cursor = opts
        .cursor
        .or_else(|| opts.persist_cursor.then(load_zap_cursor).flatten())
        .unwrap_or(0);

    if opts.replay_once {
        let replay = zap_stream::subscribe_replay(
            &base,
            token,
            org,
            &topic,
            cursor,
            timeout.min(Duration::from_secs(60)),
        )
        .await
        .map_err(|e| format_zap_error(&topic, e))?;

        if opts.persist_cursor && replay.latest_seq > 0 {
            let _ = save_zap_cursor(replay.latest_seq);
        }
        let mut seen = Vec::new();
        for raw in &replay.events {
            let ev = FlowEvent::from_zap(raw);
            if ev.matches_target(tracked) {
                on_event(&ev);
                seen.push(ev);
            }
        }
        return Ok(seen);
    }

    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let connect_timeout = timeout.min(Duration::from_secs(30));

    let mut stream =
        match ZapStream::connect(&base, token, org, &topic, cursor, connect_timeout).await {
            Ok(s) => s,
            Err(err) if is_local_ws_unsupported(&base, &err) => {
                return stream_flow_events_sse_fallback(
                    seam,
                    namespace,
                    tracked,
                    timeout,
                    opts.persist_cursor,
                    on_event,
                )
                .await;
            }
            Err(err) => return Err(format_zap_error(&topic, err)),
        };

    let mut seen = Vec::new();
    let mut rem_jobs = tracked.clone();

    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, stream.next_event()).await {
            Ok(Ok(Some(raw))) => {
                let ev = FlowEvent::from_zap(&raw);
                if opts.persist_cursor && ev.seq > 0 {
                    let _ = save_zap_cursor(ev.seq);
                }
                if !ev.matches_target(tracked) {
                    continue;
                }
                on_event(&ev);
                if ev.is_terminal() {
                    rem_jobs.remove(&ev.workflow_id);
                    rem_jobs.remove(&ev.run_id);
                }
                seen.push(ev);
                if !tracked.is_empty() && rem_jobs.is_empty() {
                    let _ = stream.close().await;
                    break;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(format_zap_error(&topic, e)),
            Err(_) => {
                let _ = stream.close().await;
                break;
            }
        }
    }

    if opts.persist_cursor && stream.last_seq() > 0 {
        let _ = save_zap_cursor(stream.last_seq());
    }
    Ok(seen)
}

/// Resumable binary ZAP v2 flow stream (with automatic cursor persistence).
pub async fn stream_flow_events_resumable(
    seam: &Seam,
    namespace: &str,
    tracked: &HashSet<String>,
    timeout: Duration,
    persist_cursor: bool,
    on_event: impl FnMut(&FlowEvent),
) -> Result<Vec<FlowEvent>> {
    stream_flow_events_zap(
        seam,
        namespace,
        tracked,
        timeout,
        FlowStreamOptions {
            topic: None,
            cursor: None,
            replay_once: false,
            persist_cursor,
        },
        on_event,
    )
    .await
}

/// Graceful legacy SSE fallback ONLY for local loopback dev daemons lacking `/v1/ws`.
async fn stream_flow_events_sse_fallback(
    seam: &Seam,
    namespace: &str,
    tracked: &HashSet<String>,
    timeout: Duration,
    persist_cursor: bool,
    mut on_event: impl FnMut(&FlowEvent),
) -> Result<Vec<FlowEvent>> {
    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let mut query = vec![format!("namespace={}", enc(workflow_namespace(namespace)))];
    if tracked.len() == 1 {
        if let Some(only) = tracked.iter().next() {
            query.push(format!("run_id={}", enc(only)));
        }
    }
    let resume_id = if persist_cursor {
        load_sse_cursor()
    } else {
        None
    };
    let mut resp = seam
        .open_sse_resumable(
            FLOW_EVENTS_PATH,
            &query,
            timeout.min(Duration::from_secs(30)),
            resume_id.as_deref(),
        )
        .await?;

    let (mut parser, mut buf, mut seen, mut rem_jobs) = (
        SseEventParser::default(),
        String::new(),
        Vec::new(),
        tracked.clone(),
    );

    let mut handle = |ev: FlowEvent| -> bool {
        if persist_cursor {
            if let Some(ref eid) = ev.id {
                let _ = save_sse_cursor(eid);
            }
        }
        if !ev.matches_target(tracked) {
            return false;
        }
        on_event(&ev);
        if ev.is_terminal() {
            rem_jobs.remove(&ev.workflow_id);
            rem_jobs.remove(&ev.run_id);
        }
        seen.push(ev);
        !tracked.is_empty() && rem_jobs.is_empty()
    };

    'sse: loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, resp.chunk()).await {
            Ok(Ok(Some(bytes))) => {
                buf.push_str(&String::from_utf8_lossy(&bytes));
                while let Some(nl) = buf.find('\n') {
                    let line = buf[..nl].to_string();
                    buf.drain(..=nl);
                    if parser.feed_line(&line).is_some_and(&mut handle) {
                        break 'sse;
                    }
                }
            }
            Ok(Ok(None)) => {
                if let Some(ev) = (!buf.is_empty()).then(|| parser.feed_line(&buf)).flatten() {
                    handle(ev);
                }
                if let Some(ev) = parser.flush() {
                    handle(ev);
                }
                break;
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        }
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use hanzo_client::zap::router_request_parts;
    use hanzo_client::zap_stream::{
        encode_event_push, encode_length_prefixed_envelopes, encode_zap_response, METHOD_ACK,
        METHOD_SUBSCRIBE, ZAP_CODEC_V1, ZAP_CONTENT_TYPE,
    };
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    use crate::runtime::STATE_ENV as ENV_LOCK;

    #[tokio::test]
    async fn zap_ws_stream_persists_cursor_and_sends_acks() {
        let _g = ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("HANZO_STATE_DIR", dir.path());
        save_zap_cursor(40).unwrap();

        let acked = Arc::new(Mutex::new(Vec::<u64>::new()));
        let acked_bg = Arc::clone(&acked);
        let seen_topic = Arc::new(Mutex::new(String::new()));
        let seen_topic_bg = Arc::clone(&seen_topic);
        let seen_cursor = Arc::new(Mutex::new(0u64));
        let seen_cursor_bg = Arc::clone(&seen_cursor);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();

            let Message::Binary(req) = ws.next().await.unwrap().unwrap() else {
                panic!("expected binary Subscribe frame");
            };
            let (method, promise, cap, payload) = router_request_parts(&req).unwrap();
            assert_eq!(method, METHOD_SUBSCRIBE);
            assert_eq!(cap, b"tok-zap");
            let sub_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
            let cursor = u64::from_le_bytes(payload[5..13].try_into().unwrap());
            let tlen = u16::from_le_bytes([payload[13], payload[14]]) as usize;
            let topic = String::from_utf8_lossy(&payload[15..15 + tlen]).to_string();
            *seen_cursor_bg.lock().unwrap() = cursor;
            *seen_topic_bg.lock().unwrap() = topic.clone();

            let mut ack_body = [0u8; 13];
            ack_body[0] = ZAP_CODEC_V1;
            ack_body[1..5].copy_from_slice(&sub_id.to_le_bytes());
            ack_body[5..13].copy_from_slice(&40u64.to_le_bytes());
            ws.send(Message::Binary(
                encode_zap_response(200, promise, &ack_body).into(),
            ))
            .await
            .unwrap();

            let push1 = encode_event_push(
                41,
                sub_id,
                &topic,
                br#"{"kind":"activity.log","namespace":"runs","workflow_id":"run-9","run_id":"run-9","line":"compiling"}"#,
            );
            ws.send(Message::Binary(
                encode_zap_response(200, promise, &push1).into(),
            ))
            .await
            .unwrap();

            let push2 = encode_event_push(
                42,
                sub_id,
                &topic,
                br#"{"kind":"activity.completed","namespace":"runs","workflow_id":"run-9","run_id":"run-9"}"#,
            );
            ws.send(Message::Binary(push2.into())).await.unwrap();

            for _ in 0..2 {
                let Message::Binary(b) = ws.next().await.unwrap().unwrap() else {
                    panic!("expected binary Ack");
                };
                let (m, p, _, pay) = router_request_parts(&b).unwrap();
                assert_eq!(m, METHOD_ACK);
                let seq = u64::from_le_bytes(pay[1..9].try_into().unwrap());
                acked_bg.lock().unwrap().push(seq);
                // The client may hang up as soon as it has sent the last ack.
                let _ = ws
                    .send(Message::Binary(encode_zap_response(200, p, &[1, 1]).into()))
                    .await;
            }
            let _ = ws.next().await;
        });

        let seam = Seam::for_http_test(
            format!("http://127.0.0.1:{}", addr.port()),
            "tok-zap",
            Some("hanzo".into()),
        );
        let mut tracked = HashSet::new();
        tracked.insert("run-9".to_string());
        let events = stream_flow_events_resumable(
            &seam,
            "runs",
            &tracked,
            Duration::from_secs(5),
            true,
            |_| {},
        )
        .await
        .unwrap();
        srv.await.unwrap();

        assert_eq!(*seen_topic.lock().unwrap(), "t-hanzo-workflow.events");
        assert_eq!(*seen_cursor.lock().unwrap(), 40);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].seq, 41);
        assert_eq!(events[0].message.as_deref(), Some("compiling"));
        assert!(events[1].is_terminal());
        assert_eq!(*acked.lock().unwrap(), vec![41, 42]);
        assert_eq!(load_zap_cursor(), Some(42));

        std::env::remove_var("HANZO_STATE_DIR");
    }

    #[tokio::test]
    async fn zap_replay_once_posts_binary_subscribe_to_v1_zap() {
        let _g = ENV_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("HANZO_STATE_DIR", dir.path());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let body_start = loop {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..body_start]).to_string();
            assert!(head.starts_with("POST /v1/zap "));
            let clen: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            while raw.len() < body_start + clen {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let (method, promise, _, payload) =
                router_request_parts(&raw[body_start..body_start + clen]).unwrap();
            assert_eq!(method, METHOD_SUBSCRIBE);
            let sub_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
            let cursor = u64::from_le_bytes(payload[5..13].try_into().unwrap());
            assert_eq!(cursor, 100);
            let tlen = u16::from_le_bytes([payload[13], payload[14]]) as usize;
            assert_eq!(&payload[15..15 + tlen], b"t-hanzo-workflow.gpu");

            let mut ack_body = [0u8; 13];
            ack_body[0] = ZAP_CODEC_V1;
            ack_body[1..5].copy_from_slice(&sub_id.to_le_bytes());
            ack_body[5..13].copy_from_slice(&102u64.to_le_bytes());
            let ack_env = encode_zap_response(200, promise, &ack_body);
            let push = encode_event_push(
                101,
                sub_id,
                "t-hanzo-workflow.gpu",
                br#"{"kind":"activity.log","workflow_id":"gpu-1","run_id":"gpu-1","line":"epoch 1"}"#,
            );
            let push_env = encode_zap_response(200, promise, &push);
            let framed = encode_length_prefixed_envelopes(&[&ack_env, &push_env]);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ZAP_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                framed.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(&framed).await.unwrap();
        });

        let seam = Seam::for_http_test(
            format!("http://127.0.0.1:{}", addr.port()),
            "tok",
            Some("hanzo".into()),
        );
        let events = stream_flow_events_zap(
            &seam,
            "gpu",
            &HashSet::new(),
            Duration::from_secs(5),
            FlowStreamOptions {
                topic: None,
                cursor: Some(100),
                replay_once: true,
                persist_cursor: true,
            },
            |_| {},
        )
        .await
        .unwrap();
        srv.await.unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].seq, 101);
        assert_eq!(events[0].message.as_deref(), Some("epoch 1"));
        assert_eq!(load_zap_cursor(), Some(102));

        std::env::remove_var("HANZO_STATE_DIR");
    }

    #[tokio::test]
    async fn unauthorized_ws_fails_cleanly_without_sse_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"error":"unauthorized"}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let seam = Seam::for_http_test(format!("http://127.0.0.1:{}", addr.port()), "", None);
        let err = stream_flow_events_resumable(
            &seam,
            "runs",
            &HashSet::new(),
            Duration::from_secs(5),
            false,
            |_| {},
        )
        .await
        .unwrap_err();
        srv.await.unwrap();
        assert!(err.to_string().contains("401"), "{err}");
    }
}
