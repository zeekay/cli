//! Typed request, query, response, and ZAP v2 realtime event models for the
//! `/v1/zoo/*` Global AI Zoo API (all 10 canonical species: `zen` 1–8, `kai`,
//! `enso`, `sekai`, `jin`, `satori`, `zoo`, `search`, `guard`, `agents`).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

pub use crate::zoo_catalog_types::*;
pub use crate::zoo_lease_types::*;
pub use crate::zoo_open_types::*;

/// All 10 canonical top-level AI species exposed by `/v1/zoo/families`.
pub const CANONICAL_SPECIES: &[&str] = &[
    "zen", "kai", "enso", "sekai", "jin", "satori", "zoo", "search", "guard", "agents",
];

/// Valid generation lifecycle stages accepted by `PUT /v1/zoo/families/{family}/generations/{gen}`.
pub const VALID_GENERATION_STAGES: &[&str] = &[
    "research", "training", "qat", "gating", "staged", "public", "private",
];

/// Valid update kinds accepted by `POST /v1/zoo/families/{family}/generations/{gen}/updates`.
pub const VALID_UPDATE_KINDS: &[&str] = &[
    "milestone",
    "training",
    "gate",
    "release",
    "blocker",
    "note",
];

pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// ── Shared Scope & Query Builders ────────────────────────────────────────────

/// Optional organization and visibility selectors shared across read endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default)]
    pub include_private: bool,
}

impl ScopeQuery {
    pub fn public() -> Self {
        Self::default()
    }

    pub fn with_org(mut self, org: impl Into<String>) -> Self {
        let s = org.into();
        self.org = (!s.trim().is_empty()).then_some(s);
        self
    }

    pub fn include_private(mut self, allow: bool) -> Self {
        self.include_private = allow;
        self
    }
}

/// Query filters for `GET /v1/zoo/families`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FamiliesQuery {
    pub species: Option<String>,
    pub family: Option<String>,
    pub q: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Query filters for `GET /v1/zoo/updates`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatesQuery {
    pub species: Option<String>,
    pub family: Option<String>,
    pub generation: Option<String>,
    pub kind: Option<String>,
    pub limit: Option<usize>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Query filters for `GET /v1/zoo/models`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelsQuery {
    pub family: Option<String>,
    pub tier: Option<String>,
    pub status: Option<String>,
    pub q: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Query filters and pagination for `GET /v1/zoo/runs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunsQuery {
    pub domain: Option<String>,
    pub model: Option<String>,
    pub system: Option<String>,
    pub study: Option<String>,
    pub benchmark: Option<String>,
    pub scientist: Option<String>,
    pub outcome: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Query filters for `GET /v1/zoo/datasets`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatasetsQuery {
    pub domain: Option<String>,
    pub q: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Query filters for `GET /v1/zoo/commons`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommonsQuery {
    pub kind: Option<String>,
    pub compatible_model: Option<String>,
    pub q: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Query filters for `GET /v1/zoo/memory-banks`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryBanksQuery {
    pub kind: Option<String>,
    pub compatible_model: Option<String>,
    pub q: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Filters and cursor options for live binary ZAP v2 Zoo event streaming
/// over `/v1/ws` (full-duplex) or `POST /v1/zap` (one-shot cursor replay).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooStreamQuery {
    pub species: Option<String>,
    pub family: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
    /// Optional durable bus sequence cursor (`0` = live tail; `> 0` = replay `seq > cursor`).
    #[serde(default)]
    pub cursor: u64,
}

// ── Health ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamStatus {
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub detail: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub latency_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthUpstreams {
    #[serde(default)]
    pub research: UpstreamStatus,
    #[serde(default)]
    pub models: UpstreamStatus,
    #[serde(default)]
    pub chain: UpstreamStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthOut {
    #[serde(default)]
    pub ok: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub subsystem: String,
    #[serde(default)]
    pub upstreams: HealthUpstreams,
}

// ── Overview ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelFamilySummary {
    #[serde(default)]
    pub total: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub by_family: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SatoriMilestone {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub title: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(default)]
    pub evidence_runs: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub study_ids: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederatedOverview {
    #[serde(default, deserialize_with = "null_as_default")]
    pub mode: String,
    #[serde(default)]
    pub recorded_rounds: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub specs: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub governance_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryBankOverview {
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub public_count: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub endpoint: String,
    #[serde(default)]
    pub commons_total: usize,
    #[serde(default)]
    pub commons_public: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub commons_endpoint: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub marketplace_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainOverview {
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(default)]
    pub zoo_chain_id: i64,
    #[serde(default)]
    pub zoo_height: u64,
    #[serde(default)]
    pub zoo_has_quorum: bool,
    #[serde(default)]
    pub hanzo_chain_id: i64,
    #[serde(default)]
    pub hanzo_height: u64,
    #[serde(default)]
    pub hanzo_has_quorum: bool,
    #[serde(default)]
    pub qchain_height: u64,
    #[serde(default)]
    pub quasar_has_quorum: bool,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub state_root: String,
}

/// Canonical `sdk/bus` and ZAP pubsub subjects advertised by `/v1/zoo` and `/v1/zoo/overview`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooRealtimeSubjects {
    #[serde(default, deserialize_with = "null_as_default")]
    pub public: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub private: String,
}

/// Realtime binary ZAP transport discovery metadata (`protocol: "zap"`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooRealtimeInfo {
    #[serde(default, deserialize_with = "null_as_default")]
    pub protocol: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub endpoint: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub ws_endpoint: String,
    #[serde(default)]
    pub subjects: ZooRealtimeSubjects,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverviewOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default)]
    pub models: ModelFamilySummary,
    #[serde(default)]
    pub studies_total: usize,
    #[serde(default)]
    pub runs_total: usize,
    #[serde(default)]
    pub datasets_total: usize,
    #[serde(default)]
    pub confirmed_improvements: usize,
    #[serde(default)]
    pub falsifications: usize,
    #[serde(default)]
    pub scientific_credit: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub satori_milestones: Vec<SatoriMilestone>,
    #[serde(default)]
    pub federated: FederatedOverview,
    #[serde(default)]
    pub memory_banks: MemoryBankOverview,
    #[serde(default)]
    pub chain: ChainOverview,
    #[serde(default)]
    pub realtime: ZooRealtimeInfo,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub families_endpoint: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub specimens_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance: Option<GovernanceLinks>,
}

/// Discovery & live status response returned by `GET /v1/zoo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZooHomeOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub generated_at: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub dashboard_url: String,
    #[serde(default)]
    pub realtime: ZooRealtimeInfo,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub gate_policy: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub gate_specs: Vec<ZooGateSpec>,
    #[serde(default)]
    pub kpis: ZooKPIs,
    #[serde(default, deserialize_with = "null_as_default")]
    pub generations: Vec<ZooGenerationSummary>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub specialists: Vec<ZooGenerationSummary>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub recent_updates: Vec<ZooUpdateEntry>,
    #[serde(default)]
    pub gpu: ZooGPUSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overview: Option<OverviewOut>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

// ── Species, Families, Generations & Live Status Updates ─────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FormatVariant {
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub format: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub precision: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub size: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub hf_repo: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub hf_url: String,
    #[serde(default)]
    pub sha256_ready: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub notes: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateStatus {
    #[serde(default, deserialize_with = "null_as_default")]
    pub program: String,
    #[serde(default)]
    pub gate_total: i64,
    #[serde(default)]
    pub bf16_gates_passed: i64,
    #[serde(default)]
    pub quant_gates_passed: i64,
    #[serde(default)]
    pub certified: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub receipt_refs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GenerationRecord {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub family: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub species: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub model_family_name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub title: String,
    #[serde(default)]
    pub order: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub stage: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub architecture: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub params_summary: String,
    #[serde(default)]
    pub context_length: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub license: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub owner: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub workstream: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub summary: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub docs_markdown: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub hf_org: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub hf_url: String,
    #[serde(default)]
    pub sha256_verified: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub formats: Vec<FormatVariant>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub model_ids: Vec<String>,
    #[serde(default)]
    pub gate: GateStatus,
    #[serde(default, deserialize_with = "null_as_default")]
    pub blockers: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub next_milestone: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub updated_at: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub updated_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<GenerationLease>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub leases: Vec<GenerationLease>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub audits: Vec<ReleaseAuditRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FamilyReadiness {
    #[serde(default)]
    pub generations_total: usize,
    #[serde(default)]
    pub public_generations: usize,
    #[serde(default)]
    pub certified_generations: usize,
    #[serde(default)]
    pub active_runs: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub formats: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub stage_counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub bf16_gates_passed: i64,
    #[serde(default)]
    pub quant_gates_passed: i64,
    #[serde(default)]
    pub gates_total: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FamilySummary {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub species: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub tagline: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub category: String,
    #[serde(default)]
    pub order: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub description: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub organization: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub homepage_url: String,
    #[serde(default)]
    pub readiness: FamilyReadiness,
    #[serde(default, deserialize_with = "null_as_default")]
    pub generations: Vec<GenerationRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalSpeciesSummary {
    #[serde(default)]
    pub species_total: usize,
    #[serde(default)]
    pub generations_total: usize,
    #[serde(default)]
    pub public_weights: usize,
    #[serde(default)]
    pub certified_dual_12: usize,
    #[serde(default)]
    pub active_runs: usize,
    #[serde(default)]
    pub zen_generations_total: usize,
    #[serde(default)]
    pub recent_updates_total: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FamiliesOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub data: Vec<FamilySummary>,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub summary: GlobalSpeciesSummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StatusUpdate {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub family: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub species: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub generation: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub title: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub body: String,
    #[serde(
        default,
        skip_serializing_if = "Map::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub metrics: Map<String, Value>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub commit_sha: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub receipt_url: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub actor: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FamilyDetailOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default)]
    pub family: FamilySummary,
    #[serde(default, deserialize_with = "null_as_default")]
    pub recent_runs: Vec<ZooRun>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub recent_updates: Vec<StatusUpdate>,
    #[serde(default)]
    pub experiments_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GenerationDetailOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub family: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub species: String,
    #[serde(default)]
    pub generation: GenerationRecord,
    #[serde(default, deserialize_with = "null_as_default")]
    pub benchmarks: BTreeMap<String, BenchmarkScore>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub recent_runs: Vec<ZooRun>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub recent_updates: Vec<StatusUpdate>,
}

/// Request payload for `PUT /v1/zoo/families/{family}/generations/{gen}`.
/// Unset optional fields are omitted so partial updates preserve server state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateGenerationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workstream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_markdown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_milestone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bf16_gates_passed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quant_gates_passed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_total: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formats: Option<Vec<FormatVariant>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blockers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fencing_token: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
}

/// Request payload for `POST /v1/zoo/families/{family}/generations/{gen}/updates`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PostUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    pub kind: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PostUpdateOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default)]
    pub update: StatusUpdate,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UpdatesOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub data: Vec<StatusUpdate>,
    #[serde(default)]
    pub total: usize,
}

// ── Binary ZAP v2 Realtime Events (`/v1/zap` & `/v1/ws`) ─────────────────────

/// One decoded binary ZAP v2 `MethodEventPush` (`0x0013`) Zoo event delivered
/// over `/v1/ws` (full-duplex) or `POST /v1/zap` (length-prefixed cursor replay).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ZooZapEvent {
    /// Durable bus sequence number for cursor tracking and `0x0012` Ack.
    pub seq: u64,
    /// Subscription identifier echoed by the ZAP router.
    pub sub_id: u32,
    /// Subject/topic the event arrived on (e.g. `zoo.public`, `t-hanzo-zoo.private`).
    pub topic: String,
    /// Event kind (`generation_updated`, `status_update`, `update_posted`, `lease_claimed`, `audit_confirmed`, etc.).
    pub event: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub org: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub family: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub species: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub generation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub visibility: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub timestamp: String,
    pub data: Value,
    #[serde(skip_serializing)]
    pub raw_payload: String,
}

impl ZooZapEvent {
    /// Returns true if this event satisfies optional `--species` and `--family` filters.
    pub fn matches_query(&self, query: &ZooStreamQuery) -> bool {
        if let Some(want) = query
            .species
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let got = if !self.species.is_empty() {
                self.species.as_str()
            } else {
                self.data["species"]
                    .as_str()
                    .or_else(|| self.data["family"].as_str())
                    .unwrap_or("")
            };
            if !got.eq_ignore_ascii_case(want) {
                return false;
            }
        }
        if let Some(want) = query
            .family
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let got = if !self.family.is_empty() {
                self.family.as_str()
            } else {
                self.data["family"]
                    .as_str()
                    .or_else(|| self.data["species"].as_str())
                    .unwrap_or("")
            };
            if !got.eq_ignore_ascii_case(want) {
                return false;
            }
        }
        true
    }
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
