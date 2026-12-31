//! Typed Open Intelligence models for the canonical `/v1/zoo/*` surface:
//! - Live status / generations / dual-format 12-gate tracking (`GET /v1/zoo`,
//!   `GET /v1/zoo/generations[/{gen}]`, `POST /v1/zoo/updates`)
//! - Specimen & Model Lineage DAG (`GET /v1/zoo/specimens/{id}[/ancestors|/descendants]`)
//! - Autonomous Science Fleet (`GET /v1/zoo/fleet`)
//! - Flexible query builder for Open Intelligence resource endpoints
//!   (`hypotheses`, `experiments`, `evaluations`, `benchmarks`, `papers`,
//!   `network`, `contributions`, `verifications`, `rewards`, `releases`, `receipts`)
//! - Server-Sent Events (`GET /v1/zoo/stream`) query & frame types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::zoo_catalog_types::{BenchmarkScore, MemoryBankRef, RunRef, ZooModel};
use crate::zoo_types::null_as_default;

// ── Live Gate Specs, Formats & Frontier Generations ──────────────────────────

/// One gate definition retrieved live from `/v1/zoo` (never hardcoded in the CLI).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooGateSpec {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub description: String,
}

/// One measured gate status entry on a model format, retrieved live from `/v1/zoo/*`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZooGateResult {
    #[serde(default, deserialize_with = "null_as_default")]
    pub gate: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub description: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub receipt_ref: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub detail: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub updated_at: String,
}

/// Master or quantized serving format tracked on a model record with its live gate checks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZooModelFormat {
    #[serde(default, deserialize_with = "null_as_default")]
    pub format: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub label: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub role: String,
    #[serde(default)]
    pub required_for_cert: bool,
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
    pub checkpoint_sha256: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub gate_binary: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub hardware_class: String,
    #[serde(default)]
    pub gates_passed: i64,
    #[serde(default)]
    pub gates_total: i64,
    #[serde(default)]
    pub certified: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub gates: Vec<ZooGateResult>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub updated_at: String,
}

/// Dual-format certification progress summary on a model record.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooGatesSummary {
    #[serde(default)]
    pub master_passed: i64,
    #[serde(default)]
    pub master_total: i64,
    #[serde(default)]
    pub quant_passed: i64,
    #[serde(default)]
    pub quant_total: i64,
    #[serde(default)]
    pub formats_certified: i64,
    #[serde(default)]
    pub formats_total: i64,
    #[serde(default)]
    pub paired_certified: bool,
}

/// Provenance block attached to `GET /v1/zoo/models/{id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooModelProvenance {
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub foundation: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub license: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub hf_repos: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub gate_policy: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub hardware_class: String,
    #[serde(default)]
    pub shared_weights: bool,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub shared_base_slug: String,
}

/// Curated editorial claim approved on a model's publication state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishedClaim {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub label: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub value: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub track: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub methodology: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub receipt_ref: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub published_at: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub published_by: String,
}

/// Editorial publication gate state on a model record.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicationState {
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub published_summary: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub published_claims: Vec<PublishedClaim>,
    #[serde(default)]
    pub publish_gate_receipts: bool,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub updated_at: String,
}

/// Aggregated generation or specialist family summary returned by `GET /v1/zoo` and `/v1/zoo/generations`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooGenerationSummary {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub kind: String,
    #[serde(default)]
    pub generation: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub availability: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub description: String,
    #[serde(default)]
    pub models_total: usize,
    #[serde(default)]
    pub models_certified: usize,
    #[serde(default)]
    pub formats_total: usize,
    #[serde(default)]
    pub formats_passed: usize,
    #[serde(default)]
    pub gates_passed: usize,
    #[serde(default)]
    pub gates_total: usize,
    #[serde(default)]
    pub open_blockers: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub blockers: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub eta: String,
}

/// Response returned by `GET /v1/zoo/generations`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooGenerationsOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub core: Vec<ZooGenerationSummary>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub specialists: Vec<ZooGenerationSummary>,
    #[serde(default)]
    pub total: usize,
}

/// Chronological Zoo milestone/status update entry returned by `/v1/zoo`, `/v1/zoo/generations/{gen}`, and `POST /v1/zoo/updates`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooUpdateEntry {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub family: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub model_slug: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub title: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub message: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub actor: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub receipt_ref: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub created_at: String,
}

/// Request payload for `POST /v1/zoo/updates`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooUpdatePostRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub title: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

/// Response returned by `GET /v1/zoo/generations/{gen}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FrontierGenerationDetailOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default)]
    pub generation: ZooGenerationSummary,
    #[serde(default, deserialize_with = "null_as_default")]
    pub models: Vec<ZooModel>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub updates: Vec<ZooUpdateEntry>,
}

/// Top-level Model Zoo KPIs returned by `GET /v1/zoo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooKPIs {
    #[serde(default)]
    pub core_models_total: usize,
    #[serde(default)]
    pub core_generations: usize,
    #[serde(default)]
    pub dual_format_certified: usize,
    #[serde(default)]
    pub specialist_models_total: usize,
    #[serde(default)]
    pub specialist_families: usize,
    #[serde(default)]
    pub global_species_total: usize,
    #[serde(default)]
    pub open_blockers: usize,
    #[serde(default)]
    pub active_jobs: usize,
    #[serde(default)]
    pub observed_science_models: usize,
    #[serde(default)]
    pub recent_updates_count: usize,
}

/// Live GPU summary embedded in `GET /v1/zoo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooGPUSummary {
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(default)]
    pub active_jobs: usize,
    #[serde(default)]
    pub queued_jobs: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub hardware_classes: Vec<String>,
}

// ── Specimen & Lineage DAG (`/v1/zoo/specimens/{id}*`) ───────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooSpecimenWeights {
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub artifact_sha256: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub content_sha256: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub format: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub precision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub uri: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooSpecimenParent {
    #[serde(default, deserialize_with = "null_as_default")]
    pub parent_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub relation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooLineagePolicy {
    #[serde(default)]
    pub license_compatible: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub decontamination_status: String,
    #[serde(default)]
    pub derivation_allowed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZooSpecimenOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub family: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub family_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub architecture: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_parameter_count: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub parameter_label: String,
    #[serde(default)]
    pub weights: ZooSpecimenWeights,
    #[serde(default, deserialize_with = "null_as_default")]
    pub dataset_tags: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub parents: Vec<ZooSpecimenParent>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub derivation_relation: String,
    #[serde(default)]
    pub lineage_policy: ZooLineagePolicy,
    #[serde(default, deserialize_with = "null_as_default")]
    pub benchmarks: BTreeMap<String, BenchmarkScore>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub recent_runs: Vec<RunRef>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub shared_memory_banks: Vec<MemoryBankRef>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooLineageEdge {
    #[serde(default, deserialize_with = "null_as_default")]
    pub from: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub to: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub relation: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooAncestorNode {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub family: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub relation: String,
    #[serde(default)]
    pub depth: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub direct_parent_of: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_count: Option<i64>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub dataset_tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooAncestorsOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub specimen_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub ancestors: Vec<ZooAncestorNode>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub edges: Vec<ZooLineageEdge>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub root_base_models: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub pretraining_corpora: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub merged_parents: Vec<String>,
    #[serde(default)]
    pub max_depth: usize,
    #[serde(default)]
    pub total: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooDescendantNode {
    #[serde(default, deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub family: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub relation: String,
    #[serde(default)]
    pub depth: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub parent_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_count: Option<i64>,
    #[serde(default)]
    pub weights: ZooSpecimenWeights,
    #[serde(default, deserialize_with = "null_as_default")]
    pub dataset_tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooDescendantsOut {
    #[serde(default, deserialize_with = "null_as_default")]
    pub specimen_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub relation_filter: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub descendants: Vec<ZooDescendantNode>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub edges: Vec<ZooLineageEdge>,
    #[serde(default)]
    pub total: usize,
}

/// Composed lineage document returned by `hanzo zoo lineage <id>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZooLineageView {
    pub specimen: ZooSpecimenOut,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestors: Option<ZooAncestorsOut>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descendants: Option<ZooDescendantsOut>,
}

// ── Autonomous Science Fleet (`/v1/zoo/fleet`) ───────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooFleetQuery {
    pub status: Option<String>,
    pub target_model: Option<String>,
    pub machine_id: Option<String>,
    pub phase: Option<String>,
    pub org: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooAgentHeartbeat {
    #[serde(default, deserialize_with = "null_as_default")]
    pub agent_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub session_name: String,
    #[serde(
        default,
        alias = "harness",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub agent_harness: String,
    #[serde(
        default,
        alias = "llm",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub agent_llm: String,
    #[serde(
        default,
        alias = "machine",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub machine_id: String,
    #[serde(
        default,
        alias = "hardware",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub hardware_class: String,
    #[serde(
        default,
        alias = "backend",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub gpu_backend: String,
    #[serde(
        default,
        alias = "model",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub target_model: String,
    #[serde(
        default,
        alias = "study",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub study_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub phase: String,
    #[serde(default)]
    pub step_current: i64,
    #[serde(default)]
    pub step_total: i64,
    #[serde(
        default,
        alias = "metric",
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub last_metric: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub job_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub eta: String,
    #[serde(default)]
    pub ttl_seconds: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub actor: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub last_heartbeat_at: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooFleetSummary {
    #[serde(default)]
    pub active_agents: usize,
    #[serde(default)]
    pub stale_agents: usize,
    #[serde(default)]
    pub idle_machines: usize,
    #[serde(default)]
    pub active_models: usize,
    #[serde(default)]
    pub alerts_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooFleetAlert {
    #[serde(default, deserialize_with = "null_as_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub severity: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub agent_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub agent_ids: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub target_model: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub machine_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooFleetOut {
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
    pub org: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub visibility: String,
    #[serde(default)]
    pub summary: ZooFleetSummary,
    #[serde(default, deserialize_with = "null_as_default")]
    pub agents: Vec<ZooAgentHeartbeat>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub alerts: Vec<ZooFleetAlert>,
}

// ── Generic Open Intelligence Resource Queries & SSE Watch ───────────────────

/// Shared query filters for Open Intelligence `/v1/zoo/*` collection & detail endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub domain: Option<String>,
    pub model: Option<String>,
    pub benchmark: Option<String>,
    pub contributor: Option<String>,
    pub recipient: Option<String>,
    pub species: Option<String>,
    pub family: Option<String>,
    pub confirmed: Option<bool>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// Filters for SSE streaming from `GET /v1/zoo/stream`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZooSseQuery {
    pub species: Option<String>,
    pub family: Option<String>,
    pub event: Option<String>,
    pub last_event_id: Option<String>,
    pub org: Option<String>,
    pub include_private: bool,
}

/// One parsed Server-Sent Event from `GET /v1/zoo/stream`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZooSseEvent {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default)]
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_ms: Option<u64>,
    pub data: Value,
    #[serde(skip_serializing)]
    pub raw_data: String,
}

impl ZooSseEvent {
    /// Returns true if this SSE event matches optional `--species`, `--family`, and `--event` filters.
    pub fn matches_query(&self, query: &ZooSseQuery) -> bool {
        if let Some(want) = query
            .event
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !self.event.eq_ignore_ascii_case(want) {
                return false;
            }
        }
        if let Some(want) = query
            .species
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let got = self.data["species"]
                .as_str()
                .or_else(|| self.data["family"].as_str())
                .unwrap_or("");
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
            let got = self.data["family"]
                .as_str()
                .or_else(|| self.data["species"].as_str())
                .unwrap_or("");
            if !got.eq_ignore_ascii_case(want) {
                return false;
            }
        }
        true
    }
}
