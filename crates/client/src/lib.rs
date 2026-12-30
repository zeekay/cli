//! The Rust client for `api.hanzo.ai` — native ZAP by default.
//!
//! Four rules, and the types enforce all four.
//!
//! **One credential scopes the client.** [`Client::as`] mints a short-lived
//! token bound to ONE end user and hands back a client that can reach nothing
//! else. No method takes a user id, so a caller cannot pass the wrong one and
//! there is nothing to forget.
//!
//! **A held call cannot be read as done.** An approval-gated call answers 202,
//! which is a success status; [`Outcome`] makes that a separate arm carrying the
//! approval, and the two arms share no value.
//!
//! **A refusal is typed.** Non-2xx is [`Error::Api`] with the server's status
//! and body.
//!
//! **Addresses are `/v1`.** Never an `/api/` prefix, never a `v2`.
//!
//! ```no_run
//! # async fn demo() -> Result<(), hanzo_client::Error> {
//! use hanzo_client::{Client, Method, Outcome};
//! use serde_json::{json, Value};
//!
//! let cloud = Client::new(std::env::var("HANZO_KEY").unwrap());
//! let user = cloud.r#as("usr_42"); // every call below is that user's
//!
//! match user.call::<Value>(Method::POST, "/v1/card", Some(json!({"limit": 500}))).await? {
//!     Outcome::Done(card) => println!("issued {card}"),
//!     Outcome::Held(a) => println!("{} held it: {}", a.clause, a.reason),
//! }
//! # Ok(()) }
//! ```

mod error;
mod grant;
mod http;
mod result;
mod retry;
pub mod zap;
pub mod zap_stream;
pub mod zoo;
pub mod zoo_catalog_types;
pub mod zoo_lease_types;
pub mod zoo_open_types;
pub mod zoo_sse;
pub mod zoo_types;
pub mod zoo_zap;

use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde_json::{json, Value};

pub use crate::error::Error;
pub use crate::grant::{Grant, ISSUE, ISSUER};
pub use crate::http::{
    local_ca_path, shared_http_client, tls_builder, tls_client, Http, Method, Reply, Request,
    Transport,
};
pub use crate::result::{Approval, Outcome};
pub use crate::zap::{Zap, ZapClient};
pub use crate::zap_stream::{ZapEvent, ZapReplay, ZapStream};
pub use crate::zoo::ZooClient;
pub use crate::zoo_sse::ZooSseStream;
pub use crate::zoo_zap::{ZooZapReplay, ZooZapStream};

/// Where the platform answers over native ZAP (`zap+pq://` -> TLS 1.3 Binary WebSocket).
pub const API: &str = "https://api.hanzo.ai";

/// Canonical admin Zero-Trust network registry reconcile endpoint.
pub const NETWORK_REGISTRY_RECONCILE_PATH: &str = "/v1/admin/network/registry/reconcile";

/// A credential, an address, and — once scoped — a subject to act as.
/// Defaults to pure native binary [`Zap`] over [`::zap::transport::Conn`].
pub struct Client<T: Transport = Zap> {
    transport: Arc<T>,
    base: String,
    issuer: String,
    /// The operator credential. On a scoped client this is what MINTS; it is
    /// never what a call rides on.
    key: String,
    grant: Option<Arc<Grant>>,
}

impl Client<Zap> {
    /// A native binary ZAP client holding an operator credential.
    pub fn new(key: impl Into<String>) -> Self {
        Client::over(Zap::default(), key)
    }

    /// Invoke a native binary `.zap` RPC method ordinal (`u32`) directly over
    /// the multiplexed [`::zap::transport::Conn`] with zero JSON serialization.
    pub async fn invoke(&self, method: u32, payload: &[u8]) -> Result<::zap::rpc::Response, Error> {
        let token = match &self.grant {
            Some(grant) => grant.token(&*self.transport, &self.key).await?,
            None => self.key.clone(),
        };
        self.transport
            .invoke(&self.base, method, &token, None, payload)
            .await
    }
}

impl<T: Transport> Client<T> {
    /// A client over an explicit transport (such as an in-memory test stub).
    pub fn over(transport: T, key: impl Into<String>) -> Self {
        Client {
            transport: Arc::new(transport),
            base: API.to_string(),
            issuer: ISSUER.to_string(),
            key: key.into(),
            grant: None,
        }
    }

    /// Where the platform answers, when it is not the public one.
    pub fn base(mut self, url: impl Into<String>) -> Self {
        self.base = url.into();
        self
    }

    /// Where IAM answers, when it is not the public issuer.
    pub fn issuer(mut self, url: impl Into<String>) -> Self {
        self.issuer = url.into();
        self
    }

    /// Act as one subject — a subject id, or the external id the operator filed
    /// the member under. The returned client shares this one's transport and
    /// credential, and reaches nothing but that subject.
    pub fn r#as(&self, subject: impl Into<String>) -> Self {
        Client {
            transport: self.transport.clone(),
            base: self.base.clone(),
            issuer: self.issuer.clone(),
            key: self.key.clone(),
            grant: Some(Arc::new(Grant::new(subject, self.issuer.clone()))),
        }
    }

    /// Who this client acts as, or `None` when it is the operator itself.
    pub fn subject(&self) -> Option<&str> {
        self.grant.as_deref().map(Grant::subject)
    }

    /// Send one `/v1` call.
    pub async fn call<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Outcome<R>, Error> {
        let url = join(&self.base, path);
        let mut reply = self.once(&url, &method, &body).await?;
        if reply.status == 401 {
            if let Some(grant) = &self.grant {
                grant.invalidate();
                let mut request = Request::new(method.clone(), url.as_str());
                if let Some(body) = &body {
                    request = request.body(body.clone());
                }
                if request.repeats() {
                    reply = self.once(&url, &method, &body).await?;
                }
            }
        }
        if reply.status == 202 {
            let held: Approval = serde_json::from_value(reply.body.clone()).unwrap_or_default();
            if held.status == "held" {
                return Ok(Outcome::Held(held));
            }
        }
        let status = reply.status;
        let value = reply.ok()?;
        serde_json::from_value(value)
            .map(Outcome::Done)
            .map_err(|source| Error::Decode { status, source })
    }

    /// The underlying transport of this client.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// A typed `/v1/zoo/*` Global AI Zoo client sharing this client's transport,
    /// API base, and operator credential.
    pub fn zoo(&self) -> ZooClient<T> {
        ZooClient::from_shared(
            self.transport.clone(),
            self.base.clone(),
            (!self.key.is_empty()).then(|| self.key.clone()),
            None,
        )
    }

    /// Trigger Zero-Trust network registry reconciliation
    /// (`POST /v1/admin/network/registry/reconcile`).
    pub async fn reconcile_zt_registry(
        &self,
        manifest: Option<Value>,
    ) -> Result<Outcome<Value>, Error> {
        self.call(
            Method::POST,
            NETWORK_REGISTRY_RECONCILE_PATH,
            Some(manifest.unwrap_or_else(|| json!({}))),
        )
        .await
    }

    async fn once(&self, url: &str, method: &Method, body: &Option<Value>) -> Result<Reply, Error> {
        let token = match &self.grant {
            Some(grant) => grant.token(&*self.transport, &self.key).await?,
            None => self.key.clone(),
        };
        let mut request = Request::new(method.clone(), url).token(&token);
        if let Some(body) = body {
            request = request.body(body.clone());
        }
        self.transport.send(request).await
    }
}

impl<T: Transport> Clone for Client<T> {
    fn clone(&self) -> Self {
        Client {
            transport: self.transport.clone(),
            base: self.base.clone(),
            issuer: self.issuer.clone(),
            key: self.key.clone(),
            grant: self.grant.clone(),
        }
    }
}

/// Join an origin with a `/v1/...` path. Never adds an `/api/` prefix.
fn join(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    }
}

/// Trigger Zero-Trust network registry reconciliation (`POST /v1/admin/network/registry/reconcile`)
/// against `base`, forwarding optional Bearer token and `X-Org-Id` header.
/// Automatically disables ambient HTTP proxies for loopback origins.
pub async fn reconcile_zt_registry(
    base: &str,
    token: Option<&str>,
    org: Option<&str>,
    manifest: Option<Value>,
) -> Result<Value, Error> {
    let url = join(base, NETWORK_REGISTRY_RECONCILE_PATH);
    let transport = if crate::zoo::is_loopback_url(base) {
        let client =
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .map_err(|e| Error::Transport {
                    url: url.clone(),
                    cause: e.to_string(),
                })?;
        Http::new(client)
    } else {
        Http::default()
    };
    let mut req = Request::new(Method::POST, url).body(manifest.unwrap_or_else(|| json!({})));
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.token(tok);
    }
    if let Some(o) = org.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.org(o);
    }
    transport.send(req).await?.ok()
}

#[cfg(test)]
mod reconcile_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn reconcile_zt_registry_posts_manifest_with_auth_and_org() {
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
            let content_len: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            while raw.len() < body_start + content_len {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let body =
                String::from_utf8_lossy(&raw[body_start..body_start + content_len]).to_string();
            let reply_body = r#"{"ok":true,"reconciled":4,"drift":0}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                reply_body.len()
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
            (head, body)
        });

        let out = reconcile_zt_registry(
            &format!("http://{addr}"),
            Some("tok-admin"),
            Some("hanzo"),
            Some(json!({"nodes": ["dgx", "spark"]})),
        )
        .await
        .unwrap();
        let (head, body) = srv.await.unwrap();

        assert!(head.starts_with("POST /v1/admin/network/registry/reconcile "));
        assert!(head
            .to_ascii_lowercase()
            .contains("authorization: bearer tok-admin"));
        assert!(head.to_ascii_lowercase().contains("x-org-id: hanzo"));
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({"nodes": ["dgx", "spark"]})
        );
        assert_eq!(out["reconciled"], json!(4));
    }

    #[tokio::test]
    async fn client_reconcile_zt_registry_surfaces_403() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = r#"{"error":"superadmin required"}"#;
            let reply = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        });

        let http = Http::new(reqwest::Client::builder().no_proxy().build().unwrap());
        let client = Client::over(http, "tok-user").base(format!("http://{addr}"));
        let err = client.reconcile_zt_registry(None).await.unwrap_err();
        srv.await.unwrap();
        match err {
            Error::Api { status, .. } => assert_eq!(status, 403),
            other => panic!("expected Error::Api(403), got {other:?}"),
        }
    }
}
