//! Typed pure-Rust SDK client (`ZooClient`) for the full `/v1/zoo/*` Global
//! AI Zoo API (all 10 canonical species: `zen` 1–8, `kai`, `enso`, `sekai`,
//! `jin`, `satori`, `zoo`, `search`, `guard`, `agents`).
//!
//! Supports both anonymous public reads and authenticated Bearer + `X-Org-Id`
//! reads/writes, loopback `.no_proxy()`, and native binary ZAP v2 realtime
//! subscriptions over `POST /v1/zap` (cursor replay) and `GET /v1/ws` (full-duplex).

use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::Error;
use crate::http::{Http, Method, Request, Transport};
use crate::zoo_sse::ZooSseStream;
use crate::zoo_types::{
    AuditOut, ChainOut, ClaimLeaseRequest, CommonsArtifact, CommonsOut, CommonsQuery,
    ConfirmAuditRequest, DatasetsOut, DatasetsQuery, FamiliesOut, FamiliesQuery, FamilyDetailOut,
    FederatedOut, FrontierGenerationDetailOut, GenerationDetailOut, HealthOut, LeaseOut,
    MemoryBank, MemoryBanksOut, MemoryBanksQuery, ModelDetailOut, ModelsOut, ModelsQuery,
    OverviewOut, PostUpdateOut, PostUpdateRequest, RecordAuditRequest, ReleaseIndexOut,
    ReleaseIndexQuery, ReleaseLeaseRequest, RenewLeaseRequest, ResourceQuery, RunsOut, RunsQuery,
    ScopeQuery, UpdateGenerationRequest, UpdatesOut, UpdatesQuery, ZooAncestorsOut,
    ZooDescendantsOut, ZooFleetOut, ZooFleetQuery, ZooGenerationsOut, ZooHomeOut,
    ZooSpecimenOut, ZooSseQuery, ZooStreamQuery, ZooUpdateEntry, ZooUpdatePostRequest,
    ZooZapEvent,
};
use crate::zoo_zap::{self, ZooZapReplay, ZooZapStream};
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

    /// Perform one-shot binary `POST /v1/zap` (`0x0010` Subscribe) cursor replay
    /// catch-up from `query.cursor`, returning the server's `latest_seq` and all
    /// replayed events matching `query`.
    pub async fn subscribe_zap_replay(&self, query: &ZooStreamQuery) -> Result<ZooZapReplay, Error> {
        self.subscribe_zap_replay_with_timeout(query, Duration::from_secs(30))
            .await
    }

    /// Perform one-shot binary `POST /v1/zap` (`0x0010` Subscribe) cursor replay
    /// with an explicit request timeout.
    pub async fn subscribe_zap_replay_with_timeout(
        &self,
        query: &ZooStreamQuery,
        timeout: Duration,
    ) -> Result<ZooZapReplay, Error> {
        let org = self.effective_org(query.org.as_deref());
        zoo_zap::subscribe_zap_replay(&self.base, self.token.as_deref(), org, query, timeout).await
    }

    /// Open a full-duplex binary WebSocket ZAP v2 subscription on `GET /v1/ws`
    /// (`0x0010` Subscribe + `0x0013` EventPush + `0x0012` Ack + durable `seq` cursor).
    pub async fn open_zap_stream(
        &self,
        query: &ZooStreamQuery,
        connect_timeout: Duration,
    ) -> Result<ZooZapStream, Error> {
        let org = self.effective_org(query.org.as_deref());
        ZooZapStream::connect(
            &self.base,
            self.token.as_deref(),
            org,
            query.clone(),
            connect_timeout,
        )
        .await
    }

    /// Open a streaming HTTP SSE subscription on `GET /v1/zoo/stream`.
    pub async fn open_sse_stream(
        &self,
        query: &ZooSseQuery,
        connect_timeout: Duration,
    ) -> Result<ZooSseStream, Error> {
        let org = self.effective_org(query.org.as_deref());
        ZooSseStream::connect(
            &self.base,
            self.token.as_deref(),
            org,
            query.clone(),
            connect_timeout,
        )
        .await
    }

    /// Stream live binary ZAP v2 events over `GET /v1/ws` until EOF or until
    /// `on_event` returns `false`. Zero polling, zero sleep. Returns the highest
    /// observed durable bus sequence cursor.
    pub async fn stream_events(
        &self,
        query: &ZooStreamQuery,
        connect_timeout: Duration,
        mut on_event: impl FnMut(ZooZapEvent) -> bool,
    ) -> Result<u64, Error> {
        let mut stream = self.open_zap_stream(query, connect_timeout).await?;
        while let Some(ev) = stream.next_event().await? {
            if !on_event(ev) {
                let _ = stream.close().await;
                break;
            }
        }
        Ok(stream.last_seq())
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

    /// Returns true if a non-empty Bearer token is configured on this client.
    pub fn has_token(&self) -> bool {
        self.token
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    }

    /// Current API base URL (without trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Canonical interactive Zoo dashboard URL (`{base}/v1/zoo/dashboard`).
    pub fn dashboard_url(&self) -> String {
        format!("{}/v1/zoo/dashboard", self.base)
    }

    /// Canonical unary/replay binary ZAP URL (`{base}/v1/zap`).
    pub fn zap_url(&self) -> String {
        zoo_zap::zap_url_for(&self.base).unwrap_or_else(|_| format!("{}/v1/zap", self.base))
    }

    /// Canonical full-duplex binary WebSocket ZAP URL (`ws(s)://{host}/v1/ws`).
    pub fn ws_url(&self) -> String {
        zoo_zap::ws_url_for(&self.base).unwrap_or_else(|_| format!("{}/v1/ws", self.base))
    }

    /// Canonical Zoo ZAP pubsub subject (`t-<org>-zoo.public` / `t-<org>-zoo.private`,
    /// falling back to `zoo.public` / `zoo.private` when `org` is empty).
    pub fn zoo_subject(org: Option<&str>, include_private: bool) -> String {
        zoo_zap::zoo_subject(org, include_private)
    }

    // ── Read Endpoints ───────────────────────────────────────────────────────

    /// `GET /v1/zoo`
    pub async fn home(&self, scope: &ScopeQuery) -> Result<ZooHomeOut, Error> {
        let pairs = self.scope_pairs(scope);
        self.get_json("/v1/zoo", &pairs, scope.org.as_deref()).await
    }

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
        let family = validate_zoo_segment(family)?;
        let path = format!("/v1/zoo/families/{family}");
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
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}");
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

    /// `GET /v1/zoo/generations`
    pub async fn generations(&self, scope: &ScopeQuery) -> Result<ZooGenerationsOut, Error> {
        let pairs = self.scope_pairs(scope);
        self.get_json("/v1/zoo/generations", &pairs, scope.org.as_deref())
            .await
    }

    /// `GET /v1/zoo/generations/{gen}`
    pub async fn frontier_generation(
        &self,
        gen: &str,
        scope: &ScopeQuery,
    ) -> Result<FrontierGenerationDetailOut, Error> {
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/generations/{gen}");
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/specimens/{id}`
    pub async fn specimen(&self, id: &str, scope: &ScopeQuery) -> Result<ZooSpecimenOut, Error> {
        let id = validate_zoo_segment(id)?;
        let path = format!("/v1/zoo/specimens/{id}");
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/specimens/{id}/ancestors`
    pub async fn specimen_ancestors(
        &self,
        id: &str,
        scope: &ScopeQuery,
    ) -> Result<ZooAncestorsOut, Error> {
        let id = validate_zoo_segment(id)?;
        let path = format!("/v1/zoo/specimens/{id}/ancestors");
        let pairs = self.scope_pairs(scope);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/specimens/{id}/descendants`
    pub async fn specimen_descendants(
        &self,
        id: &str,
        relation: Option<&str>,
        scope: &ScopeQuery,
    ) -> Result<ZooDescendantsOut, Error> {
        let id = validate_zoo_segment(id)?;
        let path = format!("/v1/zoo/specimens/{id}/descendants");
        let mut pairs = self.scope_pairs(scope);
        push_opt(&mut pairs, "relation", relation);
        self.get_json(&path, &pairs, scope.org.as_deref()).await
    }

    /// `GET /v1/zoo/fleet` (strictly Bearer-authenticated)
    pub async fn fleet(&self, query: &ZooFleetQuery) -> Result<ZooFleetOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "status", query.status.as_deref());
        push_opt(&mut pairs, "target_model", query.target_model.as_deref());
        push_opt(&mut pairs, "machine_id", query.machine_id.as_deref());
        push_opt(&mut pairs, "phase", query.phase.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        self.get_json("/v1/zoo/fleet", &pairs, query.org.as_deref())
            .await
    }

    /// Generic live GET for Open Intelligence `/v1/zoo/*` resource endpoints
    /// (`hypotheses`, `experiments`, `evaluations`, `benchmarks`, `papers`,
    /// `network`, `contributions`, `verifications`, `rewards`, `releases`,
    /// `receipts`, `models/{id}/artifacts`, and their `/{id}` detail routes).
    pub async fn resource_get(
        &self,
        path: &str,
        query: &ResourceQuery,
    ) -> Result<Value, Error> {
        let path = validate_zoo_resource_path(path)?;
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "q", query.q.as_deref());
        push_opt(&mut pairs, "status", query.status.as_deref());
        push_opt(&mut pairs, "domain", query.domain.as_deref());
        push_opt(&mut pairs, "model", query.model.as_deref());
        push_opt(&mut pairs, "benchmark", query.benchmark.as_deref());
        push_opt(&mut pairs, "contributor", query.contributor.as_deref());
        push_opt(&mut pairs, "recipient", query.recipient.as_deref());
        push_opt(&mut pairs, "species", query.species.as_deref());
        push_opt(&mut pairs, "family", query.family.as_deref());
        if let Some(confirmed) = query.confirmed {
            pairs.push(("confirmed", confirmed.to_string()));
        }
        if let Some(limit) = query.limit {
            pairs.push(("limit", limit.to_string()));
        }
        push_opt(&mut pairs, "cursor", query.cursor.as_deref());
        push_opt(&mut pairs, "org", self.effective_org(query.org.as_deref()));
        if query.include_private {
            pairs.push(("include_private", "true".to_string()));
        }
        self.get_json(path, &pairs, query.org.as_deref()).await
    }

    /// `GET /v1/zoo/models`
    pub async fn models(&self, query: &ModelsQuery) -> Result<ModelsOut, Error> {
        let mut pairs = Vec::new();
        push_opt(&mut pairs, "family", query.family.as_deref());
        push_opt(&mut pairs, "tier", query.tier.as_deref());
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
        let id = validate_zoo_segment(id)?;
        let path = format!("/v1/zoo/models/{id}");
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
        let id = validate_zoo_segment(id)?;
        let path = format!("/v1/zoo/commons/{id}");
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
        let id = validate_zoo_segment(id)?;
        let path = format!("/v1/zoo/memory-banks/{id}");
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
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}");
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

    /// `POST /v1/zoo/updates`
    pub async fn post_zoo_update(
        &self,
        req: &ZooUpdatePostRequest,
    ) -> Result<ZooUpdateEntry, Error> {
        let body = serde_json::to_value(req).map_err(|source| Error::Decode {
            status: 0,
            source,
        })?;
        self.send_json(Method::POST, "/v1/zoo/updates", &[], Some(body), None)
            .await
    }

    /// `POST /v1/zoo/families/{family}/generations/{gen}/updates`
    pub async fn post_update(
        &self,
        family: &str,
        gen: &str,
        req: &PostUpdateRequest,
    ) -> Result<PostUpdateOut, Error> {
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}/updates");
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
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}/claim");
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
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}/renew");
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
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}/release");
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
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}/audits");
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
        let family = validate_zoo_segment(family)?;
        let gen = validate_zoo_segment(gen)?;
        let path = format!("/v1/zoo/families/{family}/generations/{gen}/confirm");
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

/// Strictly validate and percent-encode a single `/v1/zoo/*` URL path segment.
///
/// Rejects empty strings, dot-segments (`.` and `..`), path/URI delimiters
/// (`/`, `\`, `%`, `?`, `#`), and ASCII control characters fail-closed before
/// any URL is constructed or HTTP request is sent.
pub fn validate_zoo_segment(raw: &str) -> Result<String, Error> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::Wire {
            url: format!("invalid zoo path segment {raw:?}"),
            cause: "path segment must not contain ASCII control characters".to_string(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['/', '\\', '%', '?', '#'])
    {
        return Err(Error::Wire {
            url: format!("invalid zoo path segment {raw:?}"),
            cause: "path segment must be non-empty and must not be '.', '..' or contain '/', '\\', '%', '?', or '#'".to_string(),
        });
    }
    Ok(percent_encode_unreserved(trimmed))
}

/// Strictly validate a `/v1/zoo/*` resource path passed to [`ZooClient::resource_get`].
///
/// Requires `path == "/v1/zoo"` or `path.starts_with("/v1/zoo/")` and rejects
/// dot-segments (`..` or `.`), empty segments (`//`), `\`, `?`, `#`,
/// percent-encoded traversal (`%2e`, `%2f`, `%5c`), and ASCII control chars.
pub fn validate_zoo_resource_path(path: &str) -> Result<&str, Error> {
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::Wire {
            url: path.to_string(),
            cause: "zoo resource path must not contain ASCII control characters".to_string(),
        });
    }
    if path != "/v1/zoo" && !path.starts_with("/v1/zoo/") {
        return Err(Error::Wire {
            url: path.to_string(),
            cause: "zoo resource path must be '/v1/zoo' or start with '/v1/zoo/'".to_string(),
        });
    }
    if path.contains("..") || path.contains(['\\', '?', '#']) {
        return Err(Error::Wire {
            url: path.to_string(),
            cause: "zoo resource path must not contain '..', '\\', '?', or '#'".to_string(),
        });
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err(Error::Wire {
            url: path.to_string(),
            cause: "zoo resource path must not contain encoded traversal sequences (%2e/%2f/%5c)"
                .to_string(),
        });
    }
    if let Some(rest) = path.strip_prefix("/v1/zoo/") {
        if rest.is_empty()
            || rest
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(Error::Wire {
                url: path.to_string(),
                cause: "zoo resource path contains empty or dot path segments".to_string(),
            });
        }
    }
    Ok(path)
}

fn percent_encode_unreserved(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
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
    percent_encode_unreserved(s.trim())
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
    fn url_helpers_and_zoo_subjects() {
        let client = ZooClient::new()
            .base("https://api.hanzo.ai/")
            .org("hanzo");
        assert_eq!(client.dashboard_url(), "https://api.hanzo.ai/v1/zoo/dashboard");
        assert_eq!(client.zap_url(), "https://api.hanzo.ai/v1/zap");
        assert_eq!(client.ws_url(), "wss://api.hanzo.ai/v1/ws");
        assert_eq!(
            ZooClient::<Http>::zoo_subject(Some("hanzo"), false),
            "t-hanzo-zoo.public"
        );
        assert_eq!(
            ZooClient::<Http>::zoo_subject(Some("hanzo"), true),
            "t-hanzo-zoo.private"
        );
        assert_eq!(ZooClient::<Http>::zoo_subject(None, false), "zoo.public");
    }

    #[tokio::test]
    async fn sdk_covers_read_write_and_realtime_discovery_over_loopback() {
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
            "chain": {"status": "live", "zoo_chain_id": 200200, "zoo_height": 1234, "zoo_has_quorum": true, "hanzo_chain_id": 36963, "hanzo_height": 5678, "hanzo_has_quorum": true},
            "realtime": {"protocol": "zap", "endpoint": "/v1/zap", "ws_endpoint": "/v1/ws", "subjects": {"public": "t-hanzo-zoo.public", "private": "t-hanzo-zoo.private"}}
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
        assert_eq!(ov.realtime.protocol, "zap");
        assert_eq!(ov.realtime.endpoint, "/v1/zap");
        assert_eq!(ov.realtime.ws_endpoint, "/v1/ws");
        assert_eq!(ov.realtime.subjects.public, "t-hanzo-zoo.public");
        assert_eq!(ov.realtime.subjects.private, "t-hanzo-zoo.private");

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
    async fn sdk_streams_binary_zap_ws_frames_without_polling() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
            let Message::Binary(sub_raw) = ws.next().await.unwrap().unwrap() else {
                panic!("expected binary Subscribe");
            };
            let (method, promise, cap, payload) = crate::zap::router_request_parts(&sub_raw).unwrap();
            assert_eq!(method, zoo_zap::METHOD_SUBSCRIBE);
            assert_eq!(cap, b"tok-zap");
            let sub_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
            let mut ack = [0u8; 13];
            ack[0] = 1;
            ack[1..5].copy_from_slice(&sub_id.to_le_bytes());
            ack[5..13].copy_from_slice(&40u64.to_le_bytes());
            ws.send(Message::Binary(
                zoo_zap::encode_zap_response(200, promise, &ack).into(),
            ))
            .await
            .unwrap();

            let p1 = zoo_zap::encode_event_push(
                41,
                sub_id,
                "t-hanzo-zoo.private",
                br#"{"event":"generation_updated","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"private","timestamp":"2026-12-28T01:00:00Z","data":{"id":"zen7","stage":"gating"}}"#,
            );
            ws.send(Message::Binary(
                zoo_zap::encode_zap_response(200, promise, &p1).into(),
            ))
            .await
            .unwrap();

            let p2 = zoo_zap::encode_event_push(
                42,
                sub_id,
                "t-hanzo-zoo.private",
                br#"{"event":"status_update","org":"hanzo","family":"zen","species":"zen","generation":"zen7","visibility":"private","timestamp":"2026-12-28T01:00:01Z","data":{"id":"u1","kind":"gate","title":"12/12 PASS"}}"#,
            );
            ws.send(Message::Binary(
                zoo_zap::encode_zap_response(200, promise, &p2).into(),
            ))
            .await
            .unwrap();

            // Drain 2 Ack frames then close cleanly.
            for expected_seq in [41u64, 42u64] {
                let Message::Binary(ack_raw) = ws.next().await.unwrap().unwrap() else {
                    panic!("expected binary Ack");
                };
                let (m, p, _, pay) = crate::zap::router_request_parts(&ack_raw).unwrap();
                assert_eq!(m, zoo_zap::METHOD_ACK);
                assert_eq!(u64::from_le_bytes(pay[1..9].try_into().unwrap()), expected_seq);
                ws.send(Message::Binary(
                    zoo_zap::encode_zap_response(200, p, &[1, 1]).into(),
                ))
                .await
                .unwrap();
            }
            let _ = ws.close(None).await;
        });

        let client = ZooClient::with_token("tok-zap")
            .base(format!("http://{addr}"))
            .org("hanzo");

        let mut received = Vec::new();
        let last_seq = client
            .stream_events(
                &ZooStreamQuery {
                    include_private: true,
                    cursor: 40,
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
        server.await.unwrap();

        assert_eq!(last_seq, 42);
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].event, "generation_updated");
        assert_eq!(received[0].seq, 41);
        assert_eq!(received[1].event, "status_update");
        assert_eq!(received[1].seq, 42);
    }

    #[tokio::test]
    async fn zoo_client_rejects_path_traversal_and_non_zoo_paths_before_http() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone, Default)]
        struct CountingTransport(Arc<AtomicUsize>);

        impl Transport for CountingTransport {
            async fn send(&self, _req: Request) -> Result<crate::Reply, Error> {
                self.0.fetch_add(1, Ordering::SeqCst);
                panic!("transport must not be called for invalid zoo path/segment");
            }
        }

        let counter = Arc::new(AtomicUsize::new(0));
        let client = ZooClient::over(CountingTransport(Arc::clone(&counter)), "https://api.hanzo.ai");
        let scope = ScopeQuery::public();

        for bad_seg in [
            "",
            "   ",
            ".",
            "..",
            "../../admin",
            "foo/bar",
            "foo\\bar",
            "foo%2fbar",
            "foo?x=1",
            "foo#frag",
            "bad\nid",
            "bad\0id",
        ] {
            assert!(
                validate_zoo_segment(bad_seg).is_err(),
                "segment {bad_seg:?} must be rejected"
            );
            assert!(
                client.model(bad_seg, &scope).await.is_err(),
                "model({bad_seg:?}) must fail closed"
            );
            assert!(
                client.specimen(bad_seg, &scope).await.is_err(),
                "specimen({bad_seg:?}) must fail closed"
            );
            assert!(
                client.family(bad_seg, &scope).await.is_err(),
                "family({bad_seg:?}) must fail closed"
            );
        }

        // Legitimate versioned/dotted IDs remain accepted.
        assert_eq!(validate_zoo_segment("zen-7.0").unwrap(), "zen-7.0");
        assert_eq!(validate_zoo_segment("v1.2.3_rc1").unwrap(), "v1.2.3_rc1");

        // `resource_get` must enforce `/v1/zoo` prefix and block traversal/smuggling.
        for bad_path in [
            "",
            "/",
            "/v1/admin/users",
            "/v1/zoo-evil",
            "/v1/zoo/..",
            "/v1/zoo/../admin",
            "/v1/zoo/models/../../admin",
            "/v1/zoo/models/./zen7",
            "/v1/zoo/models//zen7",
            "/v1/zoo/models/",
            "/v1/zoo/models/%2e%2e/admin",
            "/v1/zoo/models/%2E%2E/admin",
            "/v1/zoo/models/a%2fb",
            "/v1/zoo/models/a\\b",
            "/v1/zoo/models/zen7?admin=1",
            "/v1/zoo/models/zen7#frag",
            "/v1/zoo/models/zen7\r\nX-Injected: 1",
        ] {
            assert!(
                validate_zoo_resource_path(bad_path).is_err(),
                "resource path {bad_path:?} must be rejected"
            );
            assert!(
                client
                    .resource_get(bad_path, &ResourceQuery::default())
                    .await
                    .is_err(),
                "resource_get({bad_path:?}) must fail closed"
            );
        }

        assert_eq!(validate_zoo_resource_path("/v1/zoo").unwrap(), "/v1/zoo");
        assert_eq!(
            validate_zoo_resource_path("/v1/zoo/models/zen-7.0/artifacts").unwrap(),
            "/v1/zoo/models/zen-7.0/artifacts"
        );
        assert_eq!(
            counter.load(Ordering::SeqCst),
            0,
            "zero HTTP requests may be issued for rejected paths or segments"
        );
    }
}
