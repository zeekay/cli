//! Typed pure-Rust SDK client (`ZooClient`) for the full `/v1/zoo/*` Global
//! AI Zoo API (all 10 canonical species: `zen` 1–8, `kai`, `enso`, `sekai`,
//! `jin`, `satori`, `zoo`, `search`, `guard`, `agents`).
//!
//! Supports both anonymous public reads and authenticated Bearer + `X-Org-Id`
//! reads/writes, loopback `.no_proxy()`, and true zero-polling streaming SSE
//! over `GET /v1/zoo/stream`.

use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::Error;
use crate::http::{tls_builder, Http, Method, Request, Transport};
use crate::zoo_types::{
    AuditOut, ChainOut, ClaimLeaseRequest, CommonsArtifact, CommonsOut, CommonsQuery,
    ConfirmAuditRequest, DatasetsOut, DatasetsQuery, FamiliesOut, FamiliesQuery, FamilyDetailOut,
    FederatedOut, GenerationDetailOut, HealthOut, LeaseOut, MemoryBank, MemoryBanksOut,
    MemoryBanksQuery, ModelDetailOut, ModelsOut, ModelsQuery, OverviewOut, PostUpdateOut,
    PostUpdateRequest, RecordAuditRequest, ReleaseIndexOut, ReleaseIndexQuery, ReleaseLeaseRequest,
    RenewLeaseRequest, RunsOut, RunsQuery, ScopeQuery, UpdateGenerationRequest, UpdatesOut,
    UpdatesQuery, ZooSseEvent, ZooSseParser, ZooStreamQuery,
};
use crate::API;

/// Typed client for all `/v1/zoo/*` endpoints.
pub struct ZooClient<T: Transport = Http> {
    wire: Arc<T>,
    base: String,
    token: Option<String>,
    org: Option<String>,
}

impl ZooClient<Http> {
    /// Create a public (anonymous) client pointing at `https://api.hanzo.ai`.
    pub fn new() -> Self {
        Self::over(Http::default(), API)
    }

    /// Create an authenticated client pointing at `https://api.hanzo.ai`.
    pub fn with_token(token: impl Into<String>) -> Self {
        Self::new().token(token)
    }

    /// Override the API origin. Automatically disables ambient HTTP proxies for
    /// loopback origins (`127.0.0.1`, `localhost`, `[::1]`).
    pub fn base(mut self, url: impl Into<String>) -> Self {
        let base = url.into().trim_end_matches('/').to_string();
        if is_loopback_url(&base) {
            if let Ok(client) = reqwest::Client::builder().no_proxy().build() {
                self.wire = Arc::new(Http::new(client));
            }
        }
        self.base = base;
        self
    }

    /// Open a live event-driven SSE stream (`GET /v1/zoo/stream`) with zero
    /// polling. Returns the underlying streaming [`reqwest::Response`] once the
    /// server answers `2xx`.
    pub async fn open_stream(
        &self,
        query: &ZooStreamQuery,
        connect_timeout: Duration,
    ) -> Result<reqwest::Response, Error> {
        let url = self.stream_url(query);
        let mut builder = if is_loopback_url(&self.base) {
            reqwest::Client::builder().no_proxy()
        } else {
            tls_builder()
        };
        builder = builder.connect_timeout(connect_timeout);
        let client = builder.build().map_err(|e| Error::Wire {
            url: url.clone(),
            cause: e.to_string(),
        })?;
        let mut req = client
            .get(&url)
            .header("Accept", "text/event-stream")
            .header("Cache-Control", "no-cache");
        if let Some(tok) = self.token.as_deref().filter(|s| !s.is_empty()) {
            req = req.bearer_auth(tok);
        }
        if let Some(org) = self.org.as_deref().filter(|s| !s.is_empty()) {
            req = req.header("X-Org-Id", org);
        }
        let resp = req.send().await.map_err(|e| Error::Wire {
            url: url.clone(),
            cause: e.to_string(),
        })?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let text = resp.text().await.unwrap_or_default();
            let body = if text.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&text).unwrap_or(Value::String(text))
            };
            return Err(Error::Api { status, body });
        }
        Ok(resp)
    }

    /// Stream live SSE events from `GET /v1/zoo/stream` until EOF or until
    /// `on_event` returns `false`. Zero polling, zero sleep.
    pub async fn stream_events(
        &self,
        query: &ZooStreamQuery,
        connect_timeout: Duration,
        mut on_event: impl FnMut(ZooSseEvent) -> bool,
    ) -> Result<(), Error> {
        let mut resp = self.open_stream(query, connect_timeout).await?;
        let mut parser = ZooSseParser::default();
        let mut buf = String::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| Error::Wire {
            url: self.stream_url(query),
            cause: e.to_string(),
        })? {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(nl) = buf.find('\n') {
                let line = buf[..nl].to_string();
                buf.drain(..=nl);
                if let Some(ev) = parser.feed_line(&line) {
                    if !on_event(ev) {
                        return Ok(());
                    }
                }
            }
        }
        if !buf.is_empty() {
            if let Some(ev) = parser.feed_line(&buf) {
                if !on_event(ev) {
                    return Ok(());
                }
            }
        }
        if let Some(ev) = parser.flush() {
            let _ = on_event(ev);
        }
        Ok(())
    }
}

impl Default for ZooClient<Http> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Transport> ZooClient<T> {
    /// Construct a `ZooClient` over a custom transport (e.g. a mock stub).
    pub fn over(wire: T, base: impl Into<String>) -> Self {
        Self {
            wire: Arc::new(wire),
            base: base.into().trim_end_matches('/').to_string(),
            token: None,
            org: None,
        }
    }

    pub(crate) fn from_shared(
        wire: Arc<T>,
        base: String,
        token: Option<String>,
        org: Option<String>,
    ) -> Self {
        Self {
            wire,
            base: base.trim_end_matches('/').to_string(),
            token: token.filter(|t| !t.trim().is_empty()),
            org: org.filter(|o| !o.trim().is_empty()),
        }
    }

    /// Set the bearer token forwarded as `Authorization: Bearer <token>`.
    pub fn token(mut self, token: impl Into<String>) -> Self {
        let s = token.into();
        self.token = (!s.trim().is_empty()).then_some(s);
        self
    }

    /// Set the acting organization forwarded as `X-Org-Id` (and default `org` query fallback).
    pub fn org(mut self, org: impl Into<String>) -> Self {
        let s = org.into();
        self.org = (!s.trim().is_empty()).then_some(s);
        self
    }

    /// Current API base URL (without trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Canonical interactive Zoo dashboard URL (`{base}/v1/zoo/dashboard`).
    pub fn dashboard_url(&self) -> String {
        format!("{}/v1/zoo/dashboard", self.base)
    }

    /// Canonical SSE stream URL (`{base}/v1/zoo/stream[?...]`).
    pub fn stream_url(&self, query: &ZooStreamQuery) -> String {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "species", query.species.as_deref());
        push_opt(&mut pairs, "family", query.family.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.build_url("/v1/zoo/stream", &pairs)
    }

    // ── Read Endpoints ───────────────────────────────────────────────────────

    /// `GET /v1/zoo/health`
    pub async fn health(&self) -> Result<HealthOut, Error> {
        self.get_json("/v1/zoo/health", &[], None).await
    }

    /// `GET /v1/zoo/overview`
    pub async fn overview(&self, scope: &ScopeQuery) -> Result<OverviewOut, Error> {
        let pairs = self.scope_pairs(scope);
        self.get_json("/v1/zoo/overview", &pairs, scope.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/families`
    pub async fn families(&self, query: &FamiliesQuery) -> Result<FamiliesOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "species", query.species.as_deref());
        push_opt(&mut pairs, "family", query.family.as_deref());
        push_opt(&mut pairs, "q", query.q.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/families", &pairs, query.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/families/{family}`
    pub async fn family(&self, family: &str, scope: &ScopeQuery) -> Result<FamilyDetailOut, Error> {
        let path = format!("/v1/zoo/families/{}", encode_segment(family));
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/families/{family}/generations/{gen}`
    pub async fn generation(
        &self,
        family: &str,
        gen: &str,
        scope: &ScopeQuery,
    ) -> Result<GenerationDetailOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}",
            encode_segment(family),
            encode_segment(gen)
        );
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/updates`
    pub async fn updates(&self, query: &UpdatesQuery) -> Result<UpdatesOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "species", query.species.as_deref());
        push_opt(&mut pairs, "family", query.family.as_deref());
        push_opt(&mut pairs, "generation", query.generation.as_deref());
        push_opt(&mut pairs, "kind", query.kind.as_deref());
        if let Some(limit) = query.limit {
            pairs.push(("limit", limit.to_string()));
        }
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/updates", &pairs, query.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/models`
    pub async fn models(&self, query: &ModelsQuery) -> Result<ModelsOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "family", query.family.as_deref());
        push_opt(&mut pairs, "status", query.status.as_deref());
        push_opt(&mut pairs, "q", query.q.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/models", &pairs, query.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/models/{id}`
    pub async fn model(&self, id: &str, scope: &ScopeQuery) -> Result<ModelDetailOut, Error> {
        let path = format!("/v1/zoo/models/{}", encode_segment(id));
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/runs`
    pub async fn runs(&self, query: &RunsQuery) -> Result<RunsOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "domain", query.domain.as_deref());
        push_opt(&mut pairs, "model", query.model.as_deref());
        push_opt(&mut pairs, "system", query.system.as_deref());
        push_opt(&mut pairs, "study", query.study.as_deref());
        push_opt(&mut pairs, "benchmark", query.benchmark.as_deref());
        push_opt(&mut pairs, "scientist", query.scientist.as_deref());
        push_opt(&mut pairs, "outcome", query.outcome.as_deref());
        push_opt(&mut pairs, "q", query.q.as_deref());
        if let Some(limit) = query.limit {
            pairs.push(("limit", limit.to_string()));
        }
        push_opt(&mut pairs, "cursor", query.cursor.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/runs", &pairs, query.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/datasets`
    pub async fn datasets(&self, query: &DatasetsQuery) -> Result<DatasetsOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "domain", query.domain.as_deref());
        push_opt(&mut pairs, "q", query.q.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/datasets", &pairs, query.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/commons`
    pub async fn commons(&self, query: &CommonsQuery) -> Result<CommonsOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "kind", query.kind.as_deref());
        push_opt(
            &mut pairs,
            "compatible_model",
            query.compatible_model.as_deref(),
        );
        push_opt(&mut pairs, "q", query.q.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/commons", &pairs, query.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/commons/{id}`
    pub async fn commons_by_id(
        &self,
        id: &str,
        scope: &ScopeQuery,
    ) -> Result<CommonsArtifact, Error> {
        let path = format!("/v1/zoo/commons/{}", encode_segment(id));
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/memory-banks`
    pub async fn memory_banks(&self, query: &MemoryBanksQuery) -> Result<MemoryBanksOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "kind", query.kind.as_deref());
        push_opt(
            &mut pairs,
            "compatible_model",
            query.compatible_model.as_deref(),
        );
        push_opt(&mut pairs, "q", query.q.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/memory-banks", &pairs, query.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/memory-banks/{id}`
    pub async fn memory_bank(&self, id: &str, scope: &ScopeQuery) -> Result<MemoryBank, Error> {
        let path = format!("/v1/zoo/memory-banks/{}", encode_segment(id));
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/federated`
    pub async fn federated(&self, scope: &ScopeQuery) -> Result<FederatedOut, Error> {
        let pairs = self.scope_pairs(scope);
        self.get_json("/v1/zoo/federated", &pairs, scope.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/chain`
    pub async fn chain(&self) -> Result<ChainOut, Error> {
        self.get_json("/v1/zoo/chain", &[], None).await
    }

    /// `GET /v1/zoo/release-index`
    pub async fn release_index(&self, query: &ReleaseIndexQuery) -> Result<ReleaseIndexOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "species", query.species.as_deref());
        push_opt(&mut pairs, "family", query.family.as_deref());
        if let Some(confirmed) = query.confirmed {
            pairs.push(("confirmed", confirmed.to_string()));
        }
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json("/v1/zoo/release-index", &pairs, query.org.as_deref())
            .await
    }

    // ── Write / Management Endpoints (Bearer Auth) ───────────────────────────

    /// `PUT /v1/zoo/families/{family}/generations/{gen}`
    pub async fn update_generation(
        &self,
        family: &str,
        gen: &str,
        req: &UpdateGenerationRequest,
    ) -> Result<GenerationDetailOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}",
            encode_segment(family),
            encode_segment(gen)
        );
        let mut payload = req.clone();
        if payload.org.is_none() {
            payload.org = self.org.clone();
        }
        let body = serde_json::to_value(&payload).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::PUT, &path, &[], Some(body), payload.org.as_deref())
            .await
    }

    /// `POST /v1/zoo/families/{family}/generations/{gen}/updates`
    pub async fn post_update(
        &self,
        family: &str,
        gen: &str,
        req: &PostUpdateRequest,
    ) -> Result<PostUpdateOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}/updates",
            encode_segment(family),
            encode_segment(gen)
        );
        let mut payload = req.clone();
        if payload.org.is_none() {
            payload.org = self.org.clone();
        }
        let body = serde_json::to_value(&payload).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::POST, &path, &[], Some(body), payload.org.as_deref())
            .await
    }

    /// `POST /v1/zoo/families/{family}/generations/{gen}/claim`
    pub async fn claim_lease(
        &self,
        family: &str,
        gen: &str,
        req: &ClaimLeaseRequest,
    ) -> Result<LeaseOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}/claim",
            encode_segment(family),
            encode_segment(gen)
        );
        let mut payload = req.clone();
        if payload.org.is_none() {
            payload.org = self.org.clone();
        }
        let body = serde_json::to_value(&payload).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::POST, &path, &[], Some(body), payload.org.as_deref())
            .await
    }

    /// `POST /v1/zoo/families/{family}/generations/{gen}/renew`
    pub async fn renew_lease(
        &self,
        family: &str,
        gen: &str,
        req: &RenewLeaseRequest,
    ) -> Result<LeaseOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}/renew",
            encode_segment(family),
            encode_segment(gen)
        );
        let mut payload = req.clone();
        if payload.org.is_none() {
            payload.org = self.org.clone();
        }
        let body = serde_json::to_value(&payload).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::POST, &path, &[], Some(body), payload.org.as_deref())
            .await
    }

    /// `POST /v1/zoo/families/{family}/generations/{gen}/release`
    pub async fn release_lease(
        &self,
        family: &str,
        gen: &str,
        req: &ReleaseLeaseRequest,
    ) -> Result<LeaseOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}/release",
            encode_segment(family),
            encode_segment(gen)
        );
        let mut payload = req.clone();
        if payload.org.is_none() {
            payload.org = self.org.clone();
        }
        let body = serde_json::to_value(&payload).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::POST, &path, &[], Some(body), payload.org.as_deref())
            .await
    }

    /// `POST /v1/zoo/families/{family}/generations/{gen}/audits`
    pub async fn record_audit(
        &self,
        family: &str,
        gen: &str,
        req: &RecordAuditRequest,
    ) -> Result<AuditOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}/audits",
            encode_segment(family),
            encode_segment(gen)
        );
        let mut payload = req.clone();
        if payload.org.is_none() {
            payload.org = self.org.clone();
        }
        let body = serde_json::to_value(&payload).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::POST, &path, &[], Some(body), payload.org.as_deref())
            .await
    }

    /// `POST /v1/zoo/families/{family}/generations/{gen}/confirm`
    pub async fn confirm_audit(
        &self,
        family: &str,
        gen: &str,
        req: &ConfirmAuditRequest,
    ) -> Result<AuditOut, Error> {
        let path = format!(
            "/v1/zoo/families/{}/generations/{}/confirm",
            encode_segment(family),
            encode_segment(gen)
        );
        let mut payload = req.clone();
        if payload.org.is_none() {
            payload.org = self.org.clone();
        }
        let body = serde_json::to_value(&payload).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::POST, &path, &[], Some(body), payload.org.as_deref())
            .await
    }

    // ── Internal Wire Helpers ────────────────────────────────────────────────

    fn effective_org<'a>(&'a self, override_org: Option<&'a str>) -> Option<&'a str> {
        override_org
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.org.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    }

    fn scope_pairs<'a>(&'a self, scope: &'a ScopeQuery) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "org", self.effective_org(scope.org.as_deref()));
        if scope.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        pairs
    }

    fn build_url(&self, path: &str, query: &[(&str, String)]) -> String {
        let mut url = format!("{}{}", self.base, path);
        if !query.is_empty() {
            url.push('?');
            for (idx, (k, v)) in query.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                url.push_str(&encode_query(k));
                url.push('=');
                url.push_str(&encode_query(v));
            }
        }
        url
    }

    async fn get_json<R: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        org_override: Option<&str>,
    ) -> Result<R, Error> {
        self.send_json(Method::GET, path, query, None, org_override)
            .await
    }

    async fn send_json<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
        org_override: Option<&str>,
    ) -> Result<R, Error> {
        let url = self.build_url(path, query);
        let mut req = Request::new(method, url);
        if let Some(tok) = self.token.as_deref().filter(|s| !s.is_empty()) {
            req = req.token(tok);
        }
        if let Some(org) = self.effective_org(org_override) {
            req = req.org(org);
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        let reply = self.wire.send(req).await?;
        let status = reply.status;
        let value = reply.ok()?;
        serde_json::from_value(value).map_err(|source| Error::Decode { status, source })
    }
}

impl<T: Transport> Clone for ZooClient<T> {
    fn clone(&self) -> Self {
        Self {
            wire: self.wire.clone(),
            base: self.base.clone(),
            token: self.token.clone(),
            org: self.org.clone(),
        }
    }
}

/// Returns true for local loopback HTTP origins (`127.0.0.1`, `localhost`, `[::1]`).
pub fn is_loopback_url(base: &str) -> bool {
    let lower = base.trim().to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
}

fn push_opt(pairs: &mut Vec<(&'static str, String)>, key: &'static str, val: Option<&str>) {
    if let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) {
        pairs.push((key, v.to_string()));
    }
}

fn encode_segment(s: &str) -> String {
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

fn encode_query(s: &str) -> String {
    encode_segment(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http(
        responses: Vec<(&'static str, String)>,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen);
        tokio::spawn(async move {
            for (content_type, body) in responses {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                seen_bg.lock().unwrap().push(req);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    #[test]
    fn url_helpers_and_sse_parser() {
        let client = ZooClient::new()
            .base("https://api.hanzo.ai/")
            .org("hanzo");
        assert_eq!(client.dashboard_url(), "https://api.hanzo.ai/v1/zoo/dashboard");
        let stream_url = client.stream_url(&ZooStreamQuery {
            species: Some("zen".to_string()),
            include_private: true,
            ..Default::default()
        });
        assert_eq!(
            stream_url,
            "https://api.hanzo.ai/v1/zoo/stream?species=zen&org=hanzo&include_private=true"
        );

        let mut parser = ZooSseParser::default();
        assert!(parser.feed_line(": heartbeat").is_none());
        assert!(parser.feed_line("id: 7").is_none());
        assert!(parser.feed_line("event: generation_updated").is_none());
        assert!(parser
            .feed_line(r#"data: {"id":"zen7","stage":"public"}"#)
            .is_none());
        let ev = parser.feed_line("").expect("emits frame on blank line");
        assert_eq!(ev.event, "generation_updated");
        assert_eq!(ev.id.as_deref(), Some("7"));
        assert_eq!(ev.data["id"], json!("zen7"));
    }

    #[tokio::test]
    async fn sdk_covers_read_write_and_sse_over_loopback() {
        let overview_body = json!({
            "visibility": "public",
            "models": {"total": 18, "by_family": {"Zen 7": 4}},
            "studies_total": 6,
            "runs_total": 42,
            "datasets_total": 10,
            "confirmed_improvements": 5,
            "falsifications": 2,
            "scientific_credit": 7,
            "satori_milestones": [],
            "federated": {"mode": "spec_and_reference", "recorded_rounds": 0, "specs": ["ZIP-0410"], "governance_url": "https://zips.zoo.ngo"},
            "memory_banks": {"total": 3, "public_count": 2, "endpoint": "/v1/zoo/memory-banks", "commons_total": 9, "commons_public": 7, "commons_endpoint": "/v1/zoo/commons", "marketplace_url": "https://zoo.network"},
            "chain": {"status": "live", "zoo_chain_id": 200200, "zoo_height": 1234, "zoo_has_quorum": true, "hanzo_chain_id": 36963, "hanzo_height": 5678, "hanzo_has_quorum": true}
        })
        .to_string();

        let update_gen_body = json!({
            "visibility": "private_included",
            "family": "zen",
            "species": "zen",
            "generation": {
                "id": "zen7",
                "family": "zen",
                "species": "zen",
                "name": "Zen 7",
                "stage": "gating",
                "visibility": "public",
                "owner": "zen-release",
                "sha256_verified": true,
                "gate": {"program": "hanzo-gate-dual-12", "gate_total": 12, "bf16_gates_passed": 12, "quant_gates_passed": 12, "certified": true, "receipt_refs": []},
                "blockers": []
            },
            "benchmarks": {},
            "recent_runs": [],
            "recent_updates": []
        })
        .to_string();

        let post_update_body = json!({
            "visibility": "private_included",
            "update": {
                "id": "upd_1",
                "family": "zen",
                "species": "zen",
                "generation": "zen7",
                "kind": "gate",
                "title": "Dual 12/12 PASS",
                "body": "BF16 + PTQ1_0 verified",
                "commit_sha": "abc1234",
                "visibility": "public",
                "actor": "z",
                "created_at": "2026-12-27T21:00:00Z"
            }
        })
        .to_string();

        let (base, seen) = spawn_mock_http(vec![
            ("application/json", overview_body),
            ("application/json", update_gen_body),
            ("application/json", post_update_body),
        ])
        .await;

        let client = ZooClient::with_token("secret-tok")
            .base(base)
            .org("hanzo");

        let ov = client
            .overview(&ScopeQuery::public().include_private(true))
            .await
            .unwrap();
        assert_eq!(ov.models.total, 18);
        assert_eq!(ov.chain.zoo_height, 1234);

        let updated = client
            .update_generation(
                "zen",
                "zen7",
                &UpdateGenerationRequest {
                    stage: Some("gating".to_string()),
                    bf16_gates_passed: Some(12),
                    quant_gates_passed: Some(12),
                    gate_total: Some(12),
                    sha256_verified: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(updated.generation.gate.certified);

        let posted = client
            .post_update(
                "zen",
                "zen7",
                &PostUpdateRequest {
                    kind: "gate".to_string(),
                    title: "Dual 12/12 PASS".to_string(),
                    body: Some("BF16 + PTQ1_0 verified".to_string()),
                    commit_sha: Some("abc1234".to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(posted.update.id, "upd_1");

        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].starts_with("GET /v1/zoo/overview?org=hanzo&include_private=true "));
        assert!(reqs[0].to_ascii_lowercase().contains("authorization: bearer secret-tok"));
        assert!(reqs[0].to_ascii_lowercase().contains("x-org-id: hanzo"));
        assert!(reqs[1].starts_with("PUT /v1/zoo/families/zen/generations/zen7 "));
        assert!(reqs[2].starts_with("POST /v1/zoo/families/zen/generations/zen7/updates "));
    }

    #[tokio::test]
    async fn sdk_streams_sse_frames_without_polling() {
        let sse = concat!(
            "event: snapshot\n",
            "data: {\"visibility\":\"public\",\"families\":[]}\n\n",
            "id: 42\n",
            "event: status_update\n",
            "data: {\"id\":\"u1\",\"family\":\"zen\",\"generation\":\"zen7\",\"kind\":\"gate\",\"title\":\"12/12 PASS\"}\n\n"
        )
        .to_string();
        let (base, seen) = spawn_mock_http(vec![("text/event-stream", sse)]).await;
        let client = ZooClient::with_token("tok-sse").base(base).org("hanzo");

        let mut received = Vec::new();
        client
            .stream_events(
                &ZooStreamQuery {
                    include_private: true,
                    ..Default::default()
                },
                Duration::from_secs(5),
                |ev| {
                    received.push(ev);
                    true
                },
            )
            .await
            .unwrap();

        assert_eq!(received.len(), 2);
        assert_eq!(received[0].event, "snapshot");
        assert_eq!(received[1].event, "status_update");
        assert_eq!(received[1].id.as_deref(), Some("42"));
        let reqs = seen.lock().unwrap();
        assert!(reqs[0].starts_with("GET /v1/zoo/stream?org=hanzo&include_private=true "));
        assert!(reqs[0].to_ascii_lowercase().contains("accept: text/event-stream"));
        assert!(reqs[0].to_ascii_lowercase().contains("authorization: bearer tok-sse"));
    }
}
