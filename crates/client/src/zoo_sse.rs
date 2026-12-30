//! Streaming Server-Sent Events (SSE) client for `GET /v1/zoo/stream`.
//!
//! Parses standard WHATWG SSE frames incrementally as HTTP chunks arrive
//! (`id:`, `event:`, multi-line `data:`, `retry:`, comment lines `: keepalive`,
//! `\r\n` and `\n` endings) and surfaces non-2xx HTTP statuses as typed
//! [`Error::Api`].

use std::collections::VecDeque;
use std::time::Duration;

use serde_json::Value;

use crate::error::Error;
use crate::http::tls_builder;
use crate::zoo::is_loopback_url;
use crate::zoo_open_types::{ZooSseEvent, ZooSseQuery};

/// Canonical SSE event stream path under `/v1/zoo`.
pub const ZOO_SSE_PATH: &str = "/v1/zoo/stream";

/// Incremental WHATWG Server-Sent Events frame parser.
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
    event_type: Option<String>,
    last_id: Option<String>,
    retry_ms: Option<u64>,
    data_lines: Vec<String>,
    ready: VecDeque<ZooSseEvent>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a raw byte chunk from the HTTP body and parse any complete SSE events.
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
        while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes = self.buf.drain(..=nl).collect::<Vec<u8>>();
            if line_bytes.ends_with(b"\n") {
                line_bytes.pop();
            }
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes).into_owned();
            self.process_line(&line);
        }
    }

    /// Flush any remaining buffered line and dispatch a pending event at EOF.
    pub fn finish(&mut self) {
        if !self.buf.is_empty() {
            let mut line_bytes = std::mem::take(&mut self.buf);
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes).into_owned();
            self.process_line(&line);
        }
        self.dispatch();
    }

    /// Pop the next parsed SSE event if one is ready.
    pub fn next_ready(&mut self) -> Option<ZooSseEvent> {
        self.ready.pop_front()
    }

    fn process_line(&mut self, line: &str) {
        if line.is_empty() {
            self.dispatch();
            return;
        }
        if line.starts_with(':') {
            // Comment / keepalive line.
            return;
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.event_type = Some(raw_val.to_string());
            }
            "data" => {
                self.data_lines.push(raw_val.to_string());
            }
            "id" => {
                if !raw_val.contains('\0') {
                    self.last_id = Some(raw_val.to_string());
                }
            }
            "retry" => {
                if let Ok(ms) = raw_val.trim().parse::<u64>() {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {}
        }
    }

    fn dispatch(&mut self) {
        if self.data_lines.is_empty() {
            self.event_type = None;
            return;
        }
        let raw_data = self.data_lines.join("\n");
        self.data_lines.clear();

        let data: Value =
            serde_json::from_str(&raw_data).unwrap_or_else(|_| Value::String(raw_data.clone()));

        let event = self
            .event_type
            .take()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                data.get("event")
                    .or_else(|| data.get("type"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "message".to_string());

        let id = self.last_id.clone().unwrap_or_default();
        let retry_ms = self.retry_ms.take();

        self.ready.push_back(ZooSseEvent {
            id,
            event,
            retry_ms,
            data,
            raw_data,
        });
    }
}

/// Live HTTP SSE stream reader for `GET /v1/zoo/stream`.
pub struct ZooSseStream {
    response: reqwest::Response,
    parser: SseParser,
    query: ZooSseQuery,
    eof: bool,
    url: String,
}

impl ZooSseStream {
    /// Open an SSE connection to `{base}/v1/zoo/stream` with optional Bearer token,
    /// `X-Org-Id`, `Last-Event-ID`, and query filters.
    pub async fn connect(
        base: &str,
        token: Option<&str>,
        org: Option<&str>,
        query: ZooSseQuery,
        connect_timeout: Duration,
    ) -> Result<Self, Error> {
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if let Some(s) = query
            .species
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pairs.push(("species", s.to_string()));
        }
        if let Some(f) = query
            .family
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pairs.push(("family", f.to_string()));
        }
        if let Some(e) = query
            .event
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pairs.push(("event", e.to_string()));
        }
        if let Some(o) = org.map(str::trim).filter(|s| !s.is_empty()) {
            pairs.push(("org", o.to_string()));
        }
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }

        let mut url = format!("{}{}", base.trim_end_matches('/'), ZOO_SSE_PATH);
        if !pairs.is_empty() {
            url.push('?');
            for (idx, (k, v)) in pairs.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                url.push_str(&encode_q(k));
                url.push('=');
                url.push_str(&encode_q(v));
            }
        }

        let mut builder = if is_loopback_url(base) {
            reqwest::Client::builder().no_proxy()
        } else {
            tls_builder()
        };
        builder = builder.connect_timeout(connect_timeout);
        let client = builder.build().map_err(|e| Error::Transport {
            url: url.clone(),
            cause: e.to_string(),
        })?;

        let mut req = client
            .get(&url)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .header(reqwest::header::CACHE_CONTROL, "no-cache");
        if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.bearer_auth(tok);
        }
        if let Some(o) = org.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("X-Org-Id", o);
        }
        if let Some(id) = query
            .last_event_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req = req.header("Last-Event-ID", id);
        }

        let response = req.send().await.map_err(|e| Error::Transport {
            url: url.clone(),
            cause: e.to_string(),
        })?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            let text = response.text().await.unwrap_or_default();
            let body = if text.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&text).unwrap_or(Value::String(text))
            };
            return Err(Error::Api { status, body });
        }

        Ok(Self {
            response,
            parser: SseParser::new(),
            query,
            eof: false,
            url,
        })
    }

    /// Read the next matching SSE event, or `None` when the server closes the stream.
    pub async fn next_event(&mut self) -> Result<Option<ZooSseEvent>, Error> {
        loop {
            while let Some(ev) = self.parser.next_ready() {
                if ev.matches_query(&self.query) {
                    return Ok(Some(ev));
                }
            }
            if self.eof {
                return Ok(None);
            }
            match self.response.chunk().await {
                Ok(Some(bytes)) => {
                    self.parser.push_bytes(&bytes);
                }
                Ok(None) => {
                    self.eof = true;
                    self.parser.finish();
                }
                Err(e) => {
                    return Err(Error::Transport {
                        url: self.url.clone(),
                        cause: e.to_string(),
                    });
                }
            }
        }
    }
}

fn encode_q(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.trim().bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parser_handles_multiline_crlf_comments_ids_and_eof_flush() {
        let mut parser = SseParser::new();
        parser.push_bytes(
            b": keepalive\r\nid: 41\r\nevent: gate_update\r\nretry: 2500\r\ndata: {\"species\":\"zen\",\r\ndata: \"gate\":\"G1\",\"status\":\"pass\"}\r\n\r\n",
        );
        let ev1 = parser.next_ready().expect("first SSE event");
        assert_eq!(ev1.id, "41");
        assert_eq!(ev1.event, "gate_update");
        assert_eq!(ev1.retry_ms, Some(2500));
        assert_eq!(ev1.data["species"], "zen");
        assert_eq!(ev1.data["gate"], "G1");

        // Partial chunk without trailing newline flushed cleanly at EOF.
        parser.push_bytes(b"id: 42\ndata: plain text message");
        assert!(parser.next_ready().is_none());
        parser.finish();
        let ev2 = parser.next_ready().expect("EOF flushed event");
        assert_eq!(ev2.id, "42");
        assert_eq!(ev2.event, "message");
        assert_eq!(ev2.data, Value::String("plain text message".to_string()));
        assert!(parser.next_ready().is_none());
    }

    #[tokio::test]
    async fn sse_stream_connects_reads_events_and_surfaces_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. 200 text/event-stream
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("GET /v1/zoo/stream?species=zen&org=hanzo "));
            let low = req.to_ascii_lowercase();
            assert!(low.contains("accept: text/event-stream"));
            assert!(low.contains("authorization: bearer sse-tok"));
            assert!(low.contains("last-event-id: 9"));
            let body = concat!(
                ": ping\n\n",
                "id: 10\nevent: update\ndata: {\"species\":\"zen\",\"title\":\"G1 pass\"}\n\n",
                "id: 11\nevent: update\ndata: {\"species\":\"kai\",\"title\":\"filtered out\"}\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;

            // 2. 401 Unauthorized
            let (mut sock2, _) = listener.accept().await.unwrap();
            let _ = sock2.read(&mut buf).await;
            let err_body = r#"{"detail":"authentication required"}"#;
            let resp2 = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                err_body.len()
            );
            sock2.write_all(resp2.as_bytes()).await.unwrap();
            let _ = sock2.shutdown().await;
        });

        let query = ZooSseQuery {
            species: Some("zen".to_string()),
            last_event_id: Some("9".to_string()),
            ..Default::default()
        };
        let mut stream = ZooSseStream::connect(
            &format!("http://{addr}"),
            Some("sse-tok"),
            Some("hanzo"),
            query,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        let ev = stream
            .next_event()
            .await
            .unwrap()
            .expect("matching zen event");
        assert_eq!(ev.id, "10");
        assert_eq!(ev.event, "update");
        assert_eq!(ev.data["title"], "G1 pass");
        assert!(stream.next_event().await.unwrap().is_none());

        let err = ZooSseStream::connect(
            &format!("http://{addr}"),
            None,
            None,
            ZooSseQuery::default(),
            Duration::from_secs(5),
        )
        .await
        .err()
        .expect("401 error");
        match err {
            Error::Api { status, .. } => assert_eq!(status, 401),
            other => panic!("expected Error::Api(401), got {other:?}"),
        }
        server.await.unwrap();
    }
}
