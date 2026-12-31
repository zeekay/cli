// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Public RLVR mining & PoAI credit/proof CLI commands (`hanzo contribute credits`,
//! `hanzo contribute mine`).
//!
//! Connects any community contributor to the isolated `/v1/rlvr/*` control plane
//! and the sandboxed `hanzod public-rlvr` community worker:
//!
//! - `hanzo contribute credits [--epoch <N>] [--recipient <0x...>] [--proof] [--json]`
//!   Fetches `/v1/rlvr/status`, `/v1/rlvr/credits` (verifying its FIPS 204 ML-DSA-65
//!   ledger attestation), and optionally `/v1/rlvr/epochs/{N}/proof` with exact
//!   `PoAIMerkleDistributorV1.claim(epochId, recipient, amountWei, proof[])`
//!   calldata parameters.
//! - `hanzo contribute mine [--model-id <ID>] [--model-sha <SHA>] [--engine-url <URL>] [--wallet <0x...>] [--domain <D>] [--once]`
//!   Pre-checks `~/.hanzo/contribute/policy.json`, strictly validates `--wallet`,
//!   loopback-only `--engine-url`, and `--domain`, resolves the contributor bearer
//!   token strictly into child env `HANZO_RLVR_TOKEN` (never CLI argv), and launches
//!   `hanzod public-rlvr`.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use colored::*;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Keccak256};

use crate::commands::network;
use crate::config::Config;
use crate::iam::{context_switch, paths as iam_paths, store};

/// Default pinned Zen 8 model identifier advertised to the public RLVR broker.
pub const DEFAULT_RLVR_MODEL_ID: &str = "zenlm/zen8";

/// Canonical production RLVR control-plane origin.
pub const DEFAULT_RLVR_API_BASE: &str = "https://api.hanzo.ai";

/// Exact FIPS 204 ML-DSA-65 context & binary domain separator for `GET /v1/rlvr/credits`.
pub const CREDIT_ATTESTATION_DOMAIN: &str = "hanzo:rlvr:credit-balance:v1";

/// Sole accepted post-quantum signature algorithm for RLVR credit attestations.
pub const SIGNATURE_ALG_MLDSA65: &str = "ML-DSA-65";

/// Canonical Solidity claim function signature on `PoAIMerkleDistributorV1`.
pub const POAI_CLAIM_FUNCTION: &str = "claim(uint256,address,uint256,bytes32[])";

/// Allowed verifiable RLVR task domains.
pub const ALLOWED_RLVR_DOMAINS: &[&str] = &["math", "code", "tool", "reasoning"];

/// Environment variable used strictly to pass contributor auth to `hanzod public-rlvr`.
pub const HANZO_RLVR_TOKEN_ENV: &str = "HANZO_RLVR_TOKEN";

/// Environment variable carrying the trusted base64-encoded FIPS 204 ML-DSA-65
/// verifying key that anchors `GET /v1/rlvr/credits` attestations.
pub const HANZO_RLVR_LEDGER_PUBKEY_ENV: &str = "HANZO_RLVR_LEDGER_PUBKEY";

/// Optional compiled-in canonical Hanzo production RLVR ledger verifying key (base64).
/// Remains `None` until the production ML-DSA-65 verifying key is published and pinned;
/// without an explicit `--ledger-pubkey` or `HANZO_RLVR_LEDGER_PUBKEY`, verification
/// fails closed so self-attested response keys can never be trusted.
pub const CANONICAL_RLVR_LEDGER_PUBKEY_B64: Option<&str> = None;

/// Resolves the trusted ML-DSA-65 ledger verifying key anchor from an explicit CLI
/// flag, `HANZO_RLVR_LEDGER_PUBKEY`, or the compiled-in canonical key.
pub fn resolve_trusted_ledger_pubkey(explicit: Option<&str>) -> Option<String> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(raw.to_string());
    }
    if let Ok(env_val) = std::env::var(HANZO_RLVR_LEDGER_PUBKEY_ENV) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    CANONICAL_RLVR_LEDGER_PUBKEY_B64
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Hard upper bound on local `~/.hanzo/contribute/policy.json` file size.
const MAX_POLICY_BYTES: usize = 256 * 1024;

/// Hard upper bound on HTTP JSON responses from `/v1/rlvr/*`.
const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// HTTP client timeout for `/v1/rlvr/*` control-plane queries.
const RLVR_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Clear onboarding command shown when local contribution policy is missing or disabled.
const ENABLE_HINT: &str = "hanzo contribute enable --zen8-beta --consent --sync";

// ---------------------------------------------------------------------------
// Wire Types (parity with Cloud `apps/rlvr/types.go`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedCheckpoint {
    pub model_id: String,
    pub model_sha: String,
    #[serde(default)]
    pub format: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct VerifierPolicy {
    #[serde(default)]
    pub signature_alg: String,
    #[serde(default)]
    pub signature_domain: String,
    #[serde(default)]
    pub promotion_state: String,
    #[serde(default)]
    pub auto_merge_enabled: bool,
    #[serde(default)]
    pub pull_only: bool,
    #[serde(default)]
    pub spot_check_rate_bps: u16,
    #[serde(default)]
    pub merkle_chain_id: u64,
    #[serde(default)]
    pub settlement_contract: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RlvrStatusResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub subsystem: String,
    #[serde(default)]
    pub active_epoch_id: u64,
    #[serde(default)]
    pub pinned_checkpoints: Vec<PinnedCheckpoint>,
    #[serde(default)]
    pub verifier_policy: VerifierPolicy,
    #[serde(default)]
    pub active_contributors: i64,
    #[serde(default)]
    pub verified_rollouts: i64,
    #[serde(default)]
    pub active_leases: i64,
    #[serde(default)]
    pub sealed_epochs: i64,
    #[serde(default)]
    pub task_pool_size: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochCreditBreakdown {
    #[serde(default)]
    pub epoch_id: u64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub recipient_address: String,
    #[serde(default)]
    pub verified_rollouts: i64,
    #[serde(default)]
    pub credit_wei: String,
    #[serde(default)]
    pub merkle_root: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RlvrCreditsResponse {
    #[serde(default)]
    pub contributor_id: String,
    #[serde(default)]
    pub org_id: String,
    #[serde(default)]
    pub recipient_address: String,
    #[serde(default)]
    pub total_credit_wei: String,
    #[serde(default)]
    pub pending_credit_wei: String,
    #[serde(default)]
    pub finalized_credit_wei: String,
    #[serde(default)]
    pub verified_rollout_count: i64,
    #[serde(default)]
    pub spot_checked_count: i64,
    #[serde(default)]
    pub epochs: Vec<EpochCreditBreakdown>,
    #[serde(default)]
    pub signed_at: String,
    #[serde(default)]
    pub signature_alg: String,
    #[serde(default)]
    pub signature_domain: String,
    #[serde(default)]
    pub ledger_public_key_b64: String,
    #[serde(default)]
    pub ledger_signature_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RlvrEpochProofResponse {
    #[serde(default)]
    pub epoch_id: u64,
    #[serde(default)]
    pub chain_id: u64,
    #[serde(default)]
    pub contract_placeholder: String,
    #[serde(default)]
    pub recipient_address: String,
    #[serde(default)]
    pub amount_wei: String,
    #[serde(default)]
    pub leaf_index: usize,
    #[serde(default)]
    pub leaf: String,
    #[serde(default)]
    pub proof: Vec<String>,
    #[serde(default)]
    pub root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerAttestationStatus {
    pub verified: bool,
    pub algorithm: String,
    pub domain: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoAiClaimCalldata {
    pub function: String,
    pub contract: String,
    pub chain_id: u64,
    pub epoch_id: u64,
    pub recipient: String,
    pub amount_wei: String,
    pub amount_ai: String,
    pub leaf_index: usize,
    pub leaf: String,
    pub root: String,
    pub proof: Vec<String>,
    pub calldata: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditsReport {
    pub api_base: String,
    pub status: Option<RlvrStatusResponse>,
    pub credits: RlvrCreditsResponse,
    pub attestation: LedgerAttestationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<RlvrEpochProofResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_calldata: Option<PoAiClaimCalldata>,
}

/// Minimal policy structure read from `~/.hanzo/contribute/policy.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalContributePolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub consent_granted: bool,
    #[serde(default)]
    pub share_scope: Option<String>,
    #[serde(default)]
    pub zen8_beta_opt_in: bool,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub max_gpu_percent: Option<u8>,
    #[serde(default)]
    pub hours_per_day: Option<f64>,
}

/// Options for `hanzo contribute credits`.
#[derive(Debug, Clone, Default)]
pub struct CreditsOptions {
    pub epoch: Option<u64>,
    pub recipient: Option<String>,
    pub ledger_pubkey: Option<String>,
    pub proof: bool,
    pub json: bool,
}

/// Options for `hanzo contribute mine`.
#[derive(Debug, Clone, Default)]
pub struct MineOptions {
    pub model_id: Option<String>,
    pub model_sha: Option<String>,
    pub engine_url: Option<String>,
    pub wallet: Option<String>,
    pub domain: Option<String>,
    pub once: bool,
}

/// Validated launch specification for `hanzod public-rlvr`.
///
/// The bearer token is held ONLY in `bearer_token` for injection into the child
/// process environment (`HANZO_RLVR_TOKEN`) and is NEVER placed in `args`.
#[derive(Clone, PartialEq, Eq)]
pub struct HanzodMineSpec {
    pub args: Vec<String>,
    pub model_id: String,
    pub model_sha: String,
    pub engine_url: Option<String>,
    pub wallet: Option<String>,
    pub domain: Option<String>,
    pub api_base: Option<String>,
    pub once: bool,
    bearer_token: String,
}

impl std::fmt::Debug for HanzodMineSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HanzodMineSpec")
            .field("args", &self.args)
            .field("model_id", &self.model_id)
            .field("model_sha", &self.model_sha)
            .field("engine_url", &self.engine_url)
            .field("wallet", &self.wallet)
            .field("domain", &self.domain)
            .field("api_base", &self.api_base)
            .field("once", &self.once)
            .field("bearer_token", &"<redacted>")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Strict Validators
// ---------------------------------------------------------------------------

/// Validates a strict non-zero 20-byte `0x`-prefixed EVM address and returns its
/// canonical lowercase `0x...` representation.
pub fn validate_evm_address(raw: &str, flag_name: &str) -> Result<String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| anyhow!("{flag_name} must start with `0x` (got {raw:?})"))?;
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{flag_name} must be a 20-byte 0x hex address (40 hex chars after 0x, got {raw:?})");
    }
    if hex_part.bytes().all(|b| b == b'0') {
        bail!("{flag_name} cannot be the zero address (0x0000000000000000000000000000000000000000)");
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

/// Validates an RLVR model identifier against `^[A-Za-z0-9._/-]{1,128}$`,
/// rejecting leading `-` (CLI flag injection), `..`, whitespace, and control chars.
pub fn validate_model_id(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("--model-id cannot be empty");
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("--model-id must not contain whitespace or control characters (got {raw:?})");
    }
    if raw.len() > 128 {
        bail!(
            "--model-id exceeds maximum length of 128 characters (got {} bytes)",
            raw.len()
        );
    }
    if raw.starts_with('-') {
        bail!("--model-id must not start with `-` (got {raw:?})");
    }
    if raw.contains("..") {
        bail!("--model-id must not contain `..` (got {raw:?})");
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        bail!("--model-id must match ^[A-Za-z0-9._/-]{{1,128}}$ (got {raw:?})");
    }
    Ok(raw.to_string())
}

/// Validates a pinned 64-hex SHA-256 checkpoint digest.
pub fn validate_model_sha(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("--model-sha must be a 64-character lowercase/uppercase hex SHA-256 (got {raw:?})");
    }
    if trimmed.bytes().all(|b| b == b'0') {
        bail!("--model-sha cannot be all zeros");
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates an RLVR task domain (`math`, `code`, `tool`, or `reasoning`).
pub fn validate_domain(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if ALLOWED_RLVR_DOMAINS.contains(&norm.as_str()) {
        Ok(norm)
    } else {
        bail!(
            "invalid --domain {raw:?}: expected one of {}",
            ALLOWED_RLVR_DOMAINS.join(", ")
        )
    }
}

/// Validates that `--engine-url` targets strictly loopback `127.0.0.1` or `[::1]`
/// with `http://` or `https://`, optional valid port, no userinfo, no percent
/// encoding, no query/fragment, and no non-empty path prefix.
pub fn validate_loopback_engine_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--engine-url cannot be empty");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("--engine-url must not contain whitespace or control characters");
    }
    if trimmed.contains('%') || trimmed.contains('?') || trimmed.contains('#') || trimmed.contains('@')
    {
        bail!("--engine-url must not contain userinfo, query, fragment, or percent-encoding");
    }

    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| anyhow!("--engine-url must include scheme `http://` or `https://`"))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        bail!("--engine-url scheme must be `http` or `https` (got {scheme_raw:?})");
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        bail!("--engine-url must be an origin without a path prefix (got path {path:?})");
    }
    if authority.is_empty() {
        bail!("--engine-url missing host");
    }

    let normalized_authority = if let Some(after_v6) = authority.strip_prefix("[::1]") {
        if after_v6.is_empty() {
            "[::1]".to_string()
        } else if let Some(port_str) = after_v6.strip_prefix(':') {
            let port = parse_strict_port(port_str)?;
            format!("[::1]:{port}")
        } else {
            bail!("--engine-url must target strictly 127.0.0.1 or [::1] (got {authority:?})");
        }
    } else if let Some(after_v4) = authority.strip_prefix("127.0.0.1") {
        if after_v4.is_empty() {
            "127.0.0.1".to_string()
        } else if let Some(port_str) = after_v4.strip_prefix(':') {
            let port = parse_strict_port(port_str)?;
            format!("127.0.0.1:{port}")
        } else {
            bail!("--engine-url must target strictly 127.0.0.1 or [::1] (got {authority:?})");
        }
    } else {
        bail!(
            "--engine-url host {authority:?} is forbidden: strictly loopback `127.0.0.1` or `[::1]` only"
        );
    };

    Ok(format!("{scheme}://{normalized_authority}"))
}

fn parse_strict_port(port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid port {port_str:?} in --engine-url");
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow!("port {port_str:?} out of range (1..=65535)"))?;
    if port == 0 {
        bail!("port 0 is not allowed in --engine-url");
    }
    Ok(port)
}

/// Default local contribution policy path (`~/.hanzo/contribute/policy.json`).
pub fn default_contribute_policy_path() -> Result<PathBuf> {
    let home = dirs::home_dir().context("cannot determine home directory")?;
    Ok(home.join(".hanzo").join("contribute").join("policy.json"))
}

/// Reads and validates `~/.hanzo/contribute/policy.json` using symlink-safe bounded I/O.
pub fn check_contribute_policy(path: &Path) -> Result<LocalContributePolicy> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "contribution policy not found at {}.\nRun `{ENABLE_HINT}` to enable Zen 8 Open Network contribution first.",
                path.display()
            );
        }
        Err(e) => {
            bail!(
                "failed to open contribution policy {}: {e}.\nRe-generate it with `{ENABLE_HINT}`.",
                path.display()
            );
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("inspecting {}", path.display()))?;
    if !meta.is_file() {
        bail!(
            "contribution policy {} is not a regular file.\nRe-generate it with `{ENABLE_HINT}`.",
            path.display()
        );
    }
    if meta.len() > MAX_POLICY_BYTES as u64 {
        bail!(
            "contribution policy {} exceeds maximum size ({MAX_POLICY_BYTES} bytes)",
            path.display()
        );
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_POLICY_BYTES));
    file.take((MAX_POLICY_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    if buf.len() > MAX_POLICY_BYTES {
        bail!(
            "contribution policy {} exceeded maximum size ({MAX_POLICY_BYTES} bytes)",
            path.display()
        );
    }

    let policy: LocalContributePolicy = serde_json::from_slice(&buf).with_context(|| {
        format!(
            "invalid JSON in contribution policy {}.\nRe-generate it with `{ENABLE_HINT}`.",
            path.display()
        )
    })?;

    if !policy.enabled {
        bail!(
            "contribution policy at {} is disabled.\nRun `{ENABLE_HINT}` to enable Zen 8 RLVR mining.",
            path.display()
        );
    }
    if !policy.consent_granted {
        bail!(
            "contribution policy at {} is missing signed consent.\nRun `{ENABLE_HINT}` to authorize Zen 8 RLVR mining.",
            path.display()
        );
    }
    match policy.share_scope.as_deref().map(str::trim) {
        Some(scope) if scope.eq_ignore_ascii_case("network") => {}
        other => {
            bail!(
                "contribution policy at {} has share_scope={other:?}, but public RLVR requires share_scope=\"network\".\nRun `{ENABLE_HINT}` to opt in.",
                path.display()
            );
        }
    }

    Ok(policy)
}

// ---------------------------------------------------------------------------
// ML-DSA-65 Credit Ledger Attestation Verification
// ---------------------------------------------------------------------------

fn append_len_bytes(dst: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(bytes);
}

/// Constructs the exact canonical binary payload signed by the RLVR broker's
/// ML-DSA-65 ledger attestation key (`apps/rlvr/crypto.go::CanonicalCreditPayload`).
pub fn canonical_credit_payload(out: &RlvrCreditsResponse) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(CREDIT_ATTESTATION_DOMAIN.as_bytes());
    buf.push(0x00);
    append_len_bytes(&mut buf, out.contributor_id.as_bytes());
    append_len_bytes(&mut buf, out.org_id.as_bytes());
    append_len_bytes(
        &mut buf,
        out.recipient_address.to_ascii_lowercase().as_bytes(),
    );
    append_len_bytes(&mut buf, out.total_credit_wei.as_bytes());
    append_len_bytes(&mut buf, out.pending_credit_wei.as_bytes());
    append_len_bytes(&mut buf, out.finalized_credit_wei.as_bytes());
    buf.extend_from_slice(&(out.verified_rollout_count as u64).to_be_bytes());
    buf.extend_from_slice(&(out.spot_checked_count as u64).to_be_bytes());
    append_len_bytes(&mut buf, out.signed_at.as_bytes());
    for ep in &out.epochs {
        buf.extend_from_slice(&ep.epoch_id.to_be_bytes());
        buf.extend_from_slice(&(ep.verified_rollouts as u64).to_be_bytes());
        append_len_bytes(&mut buf, ep.status.as_bytes());
        append_len_bytes(&mut buf, ep.credit_wei.as_bytes());
        append_len_bytes(&mut buf, ep.merkle_root.as_bytes());
    }
    buf
}

/// Constant-time byte-slice equality check for comparing verifying keys.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifies the FIPS 204 ML-DSA-65 ledger attestation signature on `RlvrCreditsResponse`
/// against a trusted verifying key anchor (`expected_pubkey_b64`).
///
/// Fail-closed: if no trusted verifying key anchor is provided, or if the response's
/// `ledger_public_key_b64` does not match the anchored verifying key byte-for-byte,
/// verification ALWAYS fails (`verified: false`) so an untrusted server cannot self-attest.
pub fn verify_credit_attestation(
    credits: &RlvrCreditsResponse,
    expected_pubkey_b64: Option<&str>,
) -> LedgerAttestationStatus {
    let alg = credits.signature_alg.trim().to_string();
    let raw_domain = credits.signature_domain.trim();
    if !raw_domain.is_empty() && raw_domain != CREDIT_ATTESTATION_DOMAIN {
        return LedgerAttestationStatus {
            verified: false,
            algorithm: alg,
            domain: raw_domain.to_string(),
            detail: format!(
                "unexpected signature_domain {raw_domain:?} (expected {CREDIT_ATTESTATION_DOMAIN:?})"
            ),
        };
    }
    let domain = if raw_domain.is_empty() {
        CREDIT_ATTESTATION_DOMAIN.to_string()
    } else {
        raw_domain.to_string()
    };

    if credits.ledger_public_key_b64.trim().is_empty()
        || credits.ledger_signature_b64.trim().is_empty()
    {
        return LedgerAttestationStatus {
            verified: false,
            algorithm: alg,
            domain,
            detail: "missing ledger_public_key_b64 or ledger_signature_b64".to_string(),
        };
    }

    if alg != SIGNATURE_ALG_MLDSA65 {
        return LedgerAttestationStatus {
            verified: false,
            algorithm: alg.clone(),
            domain,
            detail: format!("unexpected signature_alg {alg:?} (expected {SIGNATURE_ALG_MLDSA65})"),
        };
    }

    let Some(anchor_b64) = expected_pubkey_b64.map(str::trim).filter(|s| !s.is_empty()) else {
        return LedgerAttestationStatus {
            verified: false,
            algorithm: alg,
            domain,
            detail: format!(
                "UNANCHORED / UNVERIFIED: trusted ML-DSA-65 ledger verifying key anchor required (pass `--ledger-pubkey <BASE64>` or set `{HANZO_RLVR_LEDGER_PUBKEY_ENV}`)"
            ),
        };
    };

    let expected_raw = match B64.decode(anchor_b64) {
        Ok(b) => b,
        Err(e) => {
            return LedgerAttestationStatus {
                verified: false,
                algorithm: alg,
                domain,
                detail: format!("invalid trusted --ledger-pubkey base64: {e}"),
            };
        }
    };
    let expected_pk_enc = match EncodedVerifyingKey::<MlDsa65>::try_from(expected_raw.as_slice()) {
        Ok(k) => k,
        Err(_) => {
            return LedgerAttestationStatus {
                verified: false,
                algorithm: alg,
                domain,
                detail: format!(
                    "invalid trusted ML-DSA-65 public key length ({} bytes)",
                    expected_raw.len()
                ),
            };
        }
    };

    let pub_raw = match B64.decode(credits.ledger_public_key_b64.trim()) {
        Ok(b) => b,
        Err(e) => {
            return LedgerAttestationStatus {
                verified: false,
                algorithm: alg,
                domain,
                detail: format!("invalid ledger_public_key_b64: {e}"),
            };
        }
    };
    if !ct_eq(&pub_raw, &expected_raw) {
        return LedgerAttestationStatus {
            verified: false,
            algorithm: alg,
            domain,
            detail: "UNTRUSTED ledger public key: response ledger_public_key_b64 does not match trusted --ledger-pubkey anchor".to_string(),
        };
    }

    let sig_raw = match B64.decode(credits.ledger_signature_b64.trim()) {
        Ok(b) => b,
        Err(e) => {
            return LedgerAttestationStatus {
                verified: false,
                algorithm: alg,
                domain,
                detail: format!("invalid ledger_signature_b64: {e}"),
            };
        }
    };
    let sig_enc = match EncodedSignature::<MlDsa65>::try_from(sig_raw.as_slice()) {
        Ok(s) => s,
        Err(_) => {
            return LedgerAttestationStatus {
                verified: false,
                algorithm: alg,
                domain,
                detail: format!("invalid ML-DSA-65 signature length ({} bytes)", sig_raw.len()),
            };
        }
    };

    let vk = VerifyingKey::<MlDsa65>::decode(&expected_pk_enc);
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_enc) else {
        return LedgerAttestationStatus {
            verified: false,
            algorithm: alg,
            domain,
            detail: "malformed ML-DSA-65 signature encoding".to_string(),
        };
    };

    let payload = canonical_credit_payload(credits);
    if vk.verify_with_context(&payload, CREDIT_ATTESTATION_DOMAIN.as_bytes(), &sig) {
        LedgerAttestationStatus {
            verified: true,
            algorithm: alg,
            domain,
            detail: "verified (FIPS 204 ML-DSA-65) [anchored]".to_string(),
        }
    } else {
        LedgerAttestationStatus {
            verified: false,
            algorithm: alg,
            domain,
            detail: "INVALID ML-DSA-65 signature over credit ledger payload".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Wei Formatting & PoAIMerkleDistributorV1.claim Calldata Encoding
// ---------------------------------------------------------------------------

/// Formats an unsigned integer wei string (18 decimals) as a crisp human-readable
/// `$AI` amount without floating-point precision loss.
pub fn format_wei_as_ai(wei_str: &str) -> String {
    let trimmed = wei_str.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return format!("{trimmed} wei");
    }
    let digits = trimmed.trim_start_matches('0');
    if digits.is_empty() {
        return "0 AI".to_string();
    }
    const DECIMALS: usize = 18;
    let (whole, frac_full) = if digits.len() <= DECIMALS {
        let mut frac = String::with_capacity(DECIMALS);
        for _ in 0..(DECIMALS - digits.len()) {
            frac.push('0');
        }
        frac.push_str(digits);
        ("0".to_string(), frac)
    } else {
        let split = digits.len() - DECIMALS;
        (digits[..split].to_string(), digits[split..].to_string())
    };
    let frac_trimmed = frac_full.trim_end_matches('0');
    if frac_trimmed.is_empty() {
        format!("{whole} AI")
    } else {
        format!("{whole}.{frac_trimmed} AI")
    }
}

/// Converts a base-10 non-negative integer string into a 32-byte big-endian `uint256`.
fn decimal_to_u256_be(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid uint256 decimal value {raw:?}");
    }
    let mut out = [0u8; 32];
    for b in trimmed.bytes() {
        let digit = (b - b'0') as u16;
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let acc = (*byte as u16) * 10 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            bail!("uint256 overflow for value {raw:?}");
        }
    }
    Ok(out)
}

fn decode_hex_fixed<const N: usize>(raw: &str, label: &str) -> Result<[u8; N]> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| anyhow!("{label} must start with 0x (got {raw:?})"))?;
    if hex_part.len() != N * 2 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{label} must be {N} bytes ({} hex chars, got {raw:?})", N * 2);
    }
    let mut out = [0u8; N];
    for (idx, chunk) in hex_part.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).expect("ascii hex");
        out[idx] = u8::from_str_radix(s, 16)?;
    }
    Ok(out)
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Builds exact `PoAIMerkleDistributorV1.claim(epochId, recipient, amountWei, proof[])`
/// ABI-encoded calldata and structured parameters from an `RlvrEpochProofResponse`.
///
/// Validates both `proof.contract_placeholder` and `proof.recipient_address` as strict
/// non-zero 20-byte EVM addresses, and when `expected_settlement_contract` (e.g. from
/// `status.verifier_policy.settlement_contract`) is present, requires exact
/// case-insensitive EVM address match fail-closed.
pub fn build_claim_calldata(
    proof: &RlvrEpochProofResponse,
    expected_settlement_contract: Option<&str>,
) -> Result<PoAiClaimCalldata> {
    let contract_norm =
        validate_evm_address(&proof.contract_placeholder, "proof.contract_placeholder")?;
    if let Some(raw_expected) = expected_settlement_contract
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let expected_norm =
            validate_evm_address(raw_expected, "status.verifier_policy.settlement_contract")?;
        if contract_norm != expected_norm {
            bail!(
                "proof.contract_placeholder ({contract_norm}) does not match status.verifier_policy.settlement_contract ({expected_norm})"
            );
        }
    }
    let recipient_norm = validate_evm_address(&proof.recipient_address, "proof.recipient_address")?;
    let recipient_bytes = decode_hex_fixed::<20>(&recipient_norm, "proof.recipient_address")?;
    let amount_word = decimal_to_u256_be(&proof.amount_wei)?;
    if amount_word.iter().all(|&b| b == 0) {
        bail!("proof.amount_wei must be greater than zero");
    }

    let mut proof_words = Vec::with_capacity(proof.proof.len());
    let mut normalized_proof = Vec::with_capacity(proof.proof.len());
    for (i, item) in proof.proof.iter().enumerate() {
        let word = decode_hex_fixed::<32>(item, &format!("proof[{i}]"))?;
        normalized_proof.push(format!("0x{}", hex_encode_lower(&word)));
        proof_words.push(word);
    }

    let selector_hash = Keccak256::digest(POAI_CLAIM_FUNCTION.as_bytes());
    let mut data = Vec::with_capacity(4 + 32 * (5 + proof_words.len()));
    data.extend_from_slice(&selector_hash[..4]);

    // Word 0: uint256 epochId
    let mut epoch_word = [0u8; 32];
    epoch_word[24..].copy_from_slice(&proof.epoch_id.to_be_bytes());
    data.extend_from_slice(&epoch_word);

    // Word 1: address recipient (right-aligned in 32 bytes)
    let mut addr_word = [0u8; 32];
    addr_word[12..].copy_from_slice(&recipient_bytes);
    data.extend_from_slice(&addr_word);

    // Word 2: uint256 amountWei
    data.extend_from_slice(&amount_word);

    // Word 3: dynamic offset for bytes32[] proof (4 * 32 = 128 = 0x80)
    let mut offset_word = [0u8; 32];
    offset_word[31] = 0x80;
    data.extend_from_slice(&offset_word);

    // Word 4: proof.length
    let mut len_word = [0u8; 32];
    len_word[24..].copy_from_slice(&(proof_words.len() as u64).to_be_bytes());
    data.extend_from_slice(&len_word);

    // Words 5..: proof elements
    for word in &proof_words {
        data.extend_from_slice(word);
    }

    Ok(PoAiClaimCalldata {
        function: format!("PoAIMerkleDistributorV1.{POAI_CLAIM_FUNCTION}"),
        contract: contract_norm,
        chain_id: proof.chain_id,
        epoch_id: proof.epoch_id,
        recipient: recipient_norm,
        amount_wei: proof.amount_wei.clone(),
        amount_ai: format_wei_as_ai(&proof.amount_wei),
        leaf_index: proof.leaf_index,
        leaf: proof.leaf.clone(),
        root: proof.root.clone(),
        proof: normalized_proof,
        calldata: format!("0x{}", hex_encode_lower(&data)),
    })
}

// ---------------------------------------------------------------------------
// Auth & API Resolution
// ---------------------------------------------------------------------------

/// Validates an RLVR control-plane `api_base` URL before sending any Bearer token.
///
/// Production builds unconditionally require `https://` and reject `.zt` / `.local`
/// hosts, userinfo, query/fragment, percent-encoding, and non-empty path prefixes.
/// Unit tests additionally allow `http://127.0.0.1` and `http://[::1]` for local
/// mock HTTP servers.
#[cfg(not(test))]
pub fn validate_rlvr_api_base(raw: &str) -> Result<String> {
    validate_rlvr_api_base_strict(raw)
}

/// Test-mode wrapper around `validate_rlvr_api_base_inner` allowing loopback mock HTTP.
#[cfg(test)]
pub fn validate_rlvr_api_base(raw: &str) -> Result<String> {
    validate_rlvr_api_base_inner(raw, true)
}

/// Strict production validator for RLVR control-plane `api_base` URLs (`https://` only).
pub fn validate_rlvr_api_base_strict(raw: &str) -> Result<String> {
    validate_rlvr_api_base_inner(raw, false)
}

fn validate_rlvr_api_base_inner(raw: &str, allow_test_loopback_http: bool) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("RLVR API base URL cannot be empty");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("RLVR API base URL must not contain whitespace or control characters");
    }
    if trimmed.contains('%') || trimmed.contains('?') || trimmed.contains('#') || trimmed.contains('@')
    {
        bail!("RLVR API base URL must not contain userinfo, query, fragment, or percent-encoding");
    }

    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| anyhow!("RLVR API base URL must include `https://` scheme (got {raw:?})"))?;
    let scheme = scheme_raw.to_ascii_lowercase();

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        bail!("RLVR API base URL must not contain a path prefix (got {path:?})");
    }
    if authority.is_empty() {
        bail!("RLVR API base URL missing host");
    }

    let (host_lower, port_opt) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let (addr, after) = rest_v6
            .split_once(']')
            .ok_or_else(|| anyhow!("malformed IPv6 host in RLVR API base URL {raw:?}"))?;
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(parse_strict_port(p)?)
        } else {
            bail!("malformed authority in RLVR API base URL {raw:?}");
        };
        (format!("[{}]", addr.to_ascii_lowercase()), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            bail!("malformed authority in RLVR API base URL {raw:?}");
        }
        (h.to_ascii_lowercase(), Some(parse_strict_port(p)?))
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    if host_lower.is_empty() {
        bail!("RLVR API base URL missing host");
    }
    let bare_host = host_lower.trim_end_matches('.');
    if bare_host == "zt" || bare_host.ends_with(".zt") || bare_host.ends_with(".local") {
        bail!("RLVR API base host {host_lower:?} is forbidden (public HTTPS control plane only)");
    }

    match scheme.as_str() {
        "https" => {}
        "http" => {
            let is_loopback = host_lower == "127.0.0.1" || host_lower == "[::1]";
            if !(allow_test_loopback_http && is_loopback) {
                bail!(
                    "RLVR API base URL must use `https://` before sending bearer credentials (got {raw:?})"
                );
            }
        }
        _ => bail!("RLVR API base URL must use `https://` scheme (got {scheme_raw:?})"),
    }

    Ok(match port_opt {
        Some(port) => format!("{scheme}://{host_lower}:{port}"),
        None => format!("{scheme}://{host_lower}"),
    })
}

fn truncate_utf8_snippet(snippet: &str, max_bytes: usize) -> &str {
    if snippet.len() <= max_bytes {
        return snippet;
    }
    let mut end = max_bytes;
    while end > 0 && !snippet.is_char_boundary(end) {
        end -= 1;
    }
    &snippet[..end]
}

fn resolve_api_base(cfg: &Config) -> String {
    if let Ok(override_url) = std::env::var("HANZO_RLVR_API_BASE") {
        let trimmed = override_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let active = network::active(cfg).api;
    let trimmed = active.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_RLVR_API_BASE.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Resolves the contributor bearer token cleanly from `HANZO_RLVR_TOKEN`, active
/// `hanzo` auth session, or `HANZO_API_TOKEN`/`HANZO_API_KEY`.
async fn resolve_contributor_token(cfg: &mut Config) -> Result<String> {
    if let Ok(tok) = std::env::var(HANZO_RLVR_TOKEN_ENV) {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    let brand = iam_paths::DEFAULT_BRAND;
    store::pin(cfg, brand)?;
    if !context_switch::is_saved_org_override(cfg, brand) {
        store::within(cfg, brand)?;
    }
    if let Some((id, tok)) = store::active_token(cfg, brand).await? {
        if store::spent(&tok.access_token) {
            bail!("{}", store::expired_token_message(cfg, brand, &id, &tok));
        }
        if !tok.access_token.trim().is_empty() {
            return Ok(tok.access_token);
        }
    }

    for var in ["HANZO_API_TOKEN", "HANZO_API_KEY"] {
        if let Ok(tok) = std::env::var(var) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }

    bail!("not signed in — run `hanzo auth login` (or set {HANZO_RLVR_TOKEN_ENV}) first")
}

fn build_rlvr_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(RLVR_HTTP_TIMEOUT)
        .user_agent(concat!("hanzo-cli/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("initializing RLVR HTTP client")
}

async fn read_bounded_response(mut resp: reqwest::Response, endpoint: &str) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length() {
        if cl > MAX_RESPONSE_BYTES as u64 {
            bail!("response from {endpoint} exceeds {MAX_RESPONSE_BYTES} byte cap ({cl} bytes)");
        }
    }
    let initial_cap = resp
        .content_length()
        .map(|n| (n as usize).min(MAX_RESPONSE_BYTES))
        .unwrap_or(4096);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading body from {endpoint}"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            bail!("response from {endpoint} exceeded {MAX_RESPONSE_BYTES} byte cap");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn get_rlvr_json<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
    org: Option<&str>,
) -> Result<T> {
    let mut req = client.get(url).header(ACCEPT, "application/json");
    if let Some(token) = bearer {
        req = req.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(org_id) = org.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("X-Org-Id", org_id);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("requesting {url}"))?;
    let status = resp.status();
    let body = read_bounded_response(resp, url).await?;
    if !status.is_success() {
        let detail = String::from_utf8_lossy(&body);
        let snippet = detail.trim();
        let truncated = truncate_utf8_snippet(snippet, 240);
        if status.as_u16() == 401 {
            bail!(
                "HTTP 401 Unauthorized from {url}: {truncated} — run `hanzo auth login` or set {HANZO_RLVR_TOKEN_ENV}"
            );
        }
        bail!("HTTP {} from {url}: {truncated}", status.as_u16());
    }
    serde_json::from_slice(&body).with_context(|| format!("decoding JSON from {url}"))
}

// ---------------------------------------------------------------------------
// `hanzo contribute credits`
// ---------------------------------------------------------------------------

/// Enforces fail-closed exit when the ML-DSA-65 ledger attestation is invalid.
pub fn enforce_credits_attestation(report: &CreditsReport) -> Result<()> {
    if !report.attestation.verified {
        bail!(
            "credit ledger ML-DSA-65 attestation failed: {}",
            report.attestation.detail
        );
    }
    Ok(())
}

/// Fetches `/v1/rlvr/status`, `/v1/rlvr/credits`, and (when `--proof` is set and
/// ML-DSA-65 ledger attestation succeeds) `/v1/rlvr/epochs/{N}/proof` against
/// `api_base`, verifying the ML-DSA-65 ledger attestation and constructing
/// `PoAIMerkleDistributorV1.claim` calldata.
pub async fn fetch_credits_report(
    api_base: &str,
    bearer_token: &str,
    org_id: Option<&str>,
    opts: &CreditsOptions,
) -> Result<CreditsReport> {
    let validated_recipient = match opts.recipient.as_deref() {
        Some(raw) => Some(validate_evm_address(raw, "--recipient")?),
        None => None,
    };

    let base = validate_rlvr_api_base(api_base)?;
    let client = build_rlvr_http_client()?;

    let status_url = format!("{base}/v1/rlvr/status");
    let status = get_rlvr_json::<RlvrStatusResponse>(&client, &status_url, None, None)
        .await
        .ok();

    let credits_url = format!("{base}/v1/rlvr/credits");
    let credits = get_rlvr_json::<RlvrCreditsResponse>(
        &client,
        &credits_url,
        Some(bearer_token),
        org_id,
    )
    .await?;

    let trusted_pubkey = opts
        .ledger_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(CANONICAL_RLVR_LEDGER_PUBKEY_B64);
    let attestation = verify_credit_attestation(&credits, trusted_pubkey);

    // Refuse emitting `--proof` claim calldata when ML-DSA-65 ledger attestation fails.
    let (proof, claim_calldata) = if opts.proof && attestation.verified {
        let target_epoch = opts
            .epoch
            .or_else(|| {
                credits
                    .epochs
                    .iter()
                    .filter(|e| e.status.eq_ignore_ascii_case("sealed"))
                    .map(|e| e.epoch_id)
                    .max()
            })
            .or_else(|| {
                status.as_ref().and_then(|s| {
                    if s.sealed_epochs > 0 && s.active_epoch_id > 0 {
                        Some(s.active_epoch_id - 1)
                    } else {
                        None
                    }
                })
            })
            .ok_or_else(|| {
                anyhow!(
                    "no sealed epoch found for Merkle proof lookup; specify `--epoch <N>` once an epoch is sealed"
                )
            })?;

        let proof_url = match validated_recipient.as_deref() {
            Some(addr) => format!("{base}/v1/rlvr/epochs/{target_epoch}/proof?recipient={addr}"),
            None => format!("{base}/v1/rlvr/epochs/{target_epoch}/proof"),
        };
        let proof_resp = get_rlvr_json::<RlvrEpochProofResponse>(
            &client,
            &proof_url,
            Some(bearer_token),
            org_id,
        )
        .await?;
        let policy_contract = status
            .as_ref()
            .map(|s| s.verifier_policy.settlement_contract.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let calldata = build_claim_calldata(&proof_resp, policy_contract)?;
        if let Some(expected_recipient) = validated_recipient.as_deref() {
            if calldata.recipient != expected_recipient {
                bail!(
                    "proof.recipient_address ({}) does not match requested --recipient ({expected_recipient})",
                    calldata.recipient
                );
            }
        }
        (Some(proof_resp), Some(calldata))
    } else {
        (None, None)
    };

    Ok(CreditsReport {
        api_base: base.to_string(),
        status,
        credits,
        attestation,
        requested_epoch: opts.epoch,
        proof,
        claim_calldata,
    })
}

/// Renders a crisp human-readable table for `hanzo contribute credits`.
pub fn format_credits_table(report: &CreditsReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{}", "Public RLVR PoAI Credits".bold()));

    if let Some(ref st) = report.status {
        lines.push(format!(
            "  active_epoch     {} (sealed={}, network_rollouts={}, contributors={})",
            st.active_epoch_id.to_string().cyan().bold(),
            st.sealed_epochs,
            st.verified_rollouts,
            st.active_contributors,
        ));
    }

    let c = &report.credits;
    lines.push(format!(
        "  contributor      {} (org={})",
        c.contributor_id.cyan(),
        c.org_id
    ));
    if !c.recipient_address.is_empty() {
        lines.push(format!("  recipient        {}", c.recipient_address));
    }
    lines.push(format!(
        "  verified_rollouts {} (spot_checked={})",
        c.verified_rollout_count, c.spot_checked_count
    ));
    lines.push(format!(
        "  pending_credits  {} ({} wei)",
        format_wei_as_ai(&c.pending_credit_wei).yellow(),
        c.pending_credit_wei
    ));
    lines.push(format!(
        "  finalized_credits {} ({} wei)",
        format_wei_as_ai(&c.finalized_credit_wei).green().bold(),
        c.finalized_credit_wei
    ));
    lines.push(format!(
        "  total_credits    {} ({} wei)",
        format_wei_as_ai(&c.total_credit_wei).bold(),
        c.total_credit_wei
    ));

    let att_str = if report.attestation.verified {
        report.attestation.detail.green().bold().to_string()
    } else {
        report.attestation.detail.red().bold().to_string()
    };
    lines.push(format!(
        "  attestation      {} [{}]",
        att_str, report.attestation.domain
    ));

    let filtered_epochs: Vec<&EpochCreditBreakdown> = match report.requested_epoch {
        Some(ep_id) => c.epochs.iter().filter(|e| e.epoch_id == ep_id).collect(),
        None => c.epochs.iter().collect(),
    };
    if !filtered_epochs.is_empty() {
        lines.push(String::new());
        lines.push(format!("{}", "Epochs".bold()));
        lines.push(format!(
            "  {:<8} {:<10} {:<10} {:<24} {}",
            "EPOCH", "STATUS", "ROLLOUTS", "CREDIT ($AI)", "CREDIT (WEI)"
        ));
        for ep in filtered_epochs {
            lines.push(format!(
                "  {:<8} {:<10} {:<10} {:<24} {}",
                ep.epoch_id,
                ep.status,
                ep.verified_rollouts,
                format_wei_as_ai(&ep.credit_wei),
                ep.credit_wei,
            ));
        }
    }

    if let Some(ref claim) = report.claim_calldata {
        lines.push(String::new());
        lines.push(format!(
            "{}",
            "PoAIMerkleDistributorV1.claim Calldata".bold()
        ));
        lines.push(format!("  function         {}", claim.function));
        lines.push(format!(
            "  contract         {} (chain_id={})",
            claim.contract, claim.chain_id
        ));
        lines.push(format!("  epochId          {}", claim.epoch_id));
        lines.push(format!("  recipient        {}", claim.recipient));
        lines.push(format!(
            "  amountWei        {} ({})",
            claim.amount_wei, claim.amount_ai
        ));
        lines.push(format!("  leafIndex        {}", claim.leaf_index));
        lines.push(format!("  leaf             {}", claim.leaf));
        lines.push(format!("  merkleRoot       {}", claim.root));
        lines.push(format!(
            "  proof[]          {}",
            serde_json::to_string(&claim.proof).unwrap_or_else(|_| "[]".to_string())
        ));
        lines.push(format!("  calldata         {}", claim.calldata));
    }

    lines.join("\n")
}

/// Entrypoint for `hanzo contribute credits`.
pub async fn credits(cfg: &mut Config, mut opts: CreditsOptions) -> Result<()> {
    // Fail fast on malformed `--recipient` or insecure `api_base` before resolving tokens or hitting network.
    if let Some(ref raw) = opts.recipient {
        validate_evm_address(raw, "--recipient")?;
    }
    if opts
        .ledger_pubkey
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        opts.ledger_pubkey = resolve_trusted_ledger_pubkey(None);
    }
    let api_base = validate_rlvr_api_base(&resolve_api_base(cfg))?;
    let token = resolve_contributor_token(cfg).await?;
    let report = fetch_credits_report(&api_base, &token, cfg.org.as_deref(), &opts).await?;

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", format_credits_table(&report));
    }
    enforce_credits_attestation(&report)
}

// ---------------------------------------------------------------------------
// `hanzo contribute mine`
// ---------------------------------------------------------------------------

/// Selects the pinned `model_sha` for `model_id` from a `GET /v1/rlvr/status` payload.
pub fn select_pinned_model_sha(
    status: &RlvrStatusResponse,
    preferred_model_id: Option<&str>,
) -> Result<(String, String)> {
    if let Some(pref) = preferred_model_id.map(str::trim).filter(|s| !s.is_empty()) {
        let pref_valid = validate_model_id(pref)?;
        if let Some(cp) = status
            .pinned_checkpoints
            .iter()
            .find(|c| c.model_id.eq_ignore_ascii_case(&pref_valid))
        {
            let mid = validate_model_id(&cp.model_id)?;
            let sha = validate_model_sha(&cp.model_sha)?;
            return Ok((mid, sha));
        }
        let available: Vec<&str> = status
            .pinned_checkpoints
            .iter()
            .map(|c| c.model_id.as_str())
            .collect();
        bail!(
            "model_id {pref:?} is not in /v1/rlvr/status pinned_checkpoints (available: {}); pass `--model-sha <64-hex>` explicitly",
            available.join(", ")
        );
    }

    if let Some(cp) = status
        .pinned_checkpoints
        .iter()
        .find(|c| c.model_id.eq_ignore_ascii_case(DEFAULT_RLVR_MODEL_ID))
        .or_else(|| status.pinned_checkpoints.first())
    {
        let mid = validate_model_id(&cp.model_id)?;
        let sha = validate_model_sha(&cp.model_sha)?;
        return Ok((mid, sha));
    }

    bail!("no pinned checkpoints advertised by /v1/rlvr/status; pass `--model-sha <64-hex>` explicitly")
}

/// Validates all `hanzo contribute mine` options and builds a clean `hanzod public-rlvr`
/// invocation spec where the bearer token is kept strictly out of CLI argv.
pub fn build_hanzod_mine_spec(
    opts: &MineOptions,
    resolved_model_id: String,
    resolved_model_sha: String,
    api_base: Option<&str>,
    bearer_token: String,
) -> Result<HanzodMineSpec> {
    let model_sha = validate_model_sha(&resolved_model_sha)?;
    let model_id = validate_model_id(&resolved_model_id)?;
    let engine_url = match opts.engine_url.as_deref() {
        Some(raw) => Some(validate_loopback_engine_url(raw)?),
        None => None,
    };
    let wallet = match opts.wallet.as_deref() {
        Some(raw) => Some(validate_evm_address(raw, "--wallet")?),
        None => None,
    };
    let domain = match opts.domain.as_deref() {
        Some(raw) => Some(validate_domain(raw)?),
        None => None,
    };
    let token_trimmed = bearer_token.trim().to_string();
    if token_trimmed.is_empty() {
        bail!("contributor bearer token cannot be empty");
    }

    // Only forward `--api-base` to `hanzod public-rlvr` when it is HTTPS (matching
    // `hanzod`'s strict HTTPS control-plane invariant).
    let forwarded_api_base = api_base
        .map(str::trim)
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| s.starts_with("https://"))
        .map(str::to_string);

    let mut args = vec![
        "public-rlvr".to_string(),
        "--model-sha".to_string(),
        model_sha.clone(),
        "--model-id".to_string(),
        model_id.clone(),
    ];
    if let Some(ref eng) = engine_url {
        args.push("--engine-url".to_string());
        args.push(eng.clone());
    }
    if let Some(ref w) = wallet {
        args.push("--wallet".to_string());
        args.push(w.clone());
    }
    if let Some(ref d) = domain {
        args.push("--domain".to_string());
        args.push(d.clone());
    }
    if let Some(ref base) = forwarded_api_base {
        args.push("--api-base".to_string());
        args.push(base.clone());
    }
    if opts.once {
        args.push("--once".to_string());
    }

    Ok(HanzodMineSpec {
        args,
        model_id,
        model_sha,
        engine_url,
        wallet,
        domain,
        api_base: forwarded_api_base,
        once: opts.once,
        bearer_token: token_trimmed,
    })
}

/// Builds the child `Command` for `hanzod public-rlvr` injecting auth strictly via
/// `HANZO_RLVR_TOKEN` environment variable (never CLI argv).
pub fn build_hanzod_command(hanzod_bin: &Path, spec: &HanzodMineSpec) -> Command {
    let mut cmd = Command::new(hanzod_bin);
    cmd.args(&spec.args);
    cmd.env(HANZO_RLVR_TOKEN_ENV, &spec.bearer_token);
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    cmd
}

/// Locates `hanzod` in `~/.hanzo/bin/hanzod`, beside the current binary, or on `PATH`.
pub fn find_hanzod_binary() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "hanzod.exe"
    } else {
        "hanzod"
    };
    let mut candidates = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".hanzo").join("bin").join(name));
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
    {
        candidates.push(dir.join(name));
    }
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    which::which("hanzod").ok()
}

/// Formats a safe dry-run/install summary when `hanzod` is not installed yet.
/// Never prints the bearer token.
pub fn format_missing_hanzod_summary(spec: &HanzodMineSpec) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{} `hanzod` is not installed on this machine (dry-run summary):",
        "!".yellow().bold()
    ));
    lines.push(format!("  model_id         {}", spec.model_id));
    lines.push(format!("  model_sha        {}", spec.model_sha));
    if let Some(ref eng) = spec.engine_url {
        lines.push(format!("  engine_url       {eng}"));
    }
    if let Some(ref w) = spec.wallet {
        lines.push(format!("  wallet           {w}"));
    }
    if let Some(ref d) = spec.domain {
        lines.push(format!("  domain           {d}"));
    }
    if let Some(ref api) = spec.api_base {
        lines.push(format!("  api_base         {api}"));
    }
    lines.push(format!("  once             {}", spec.once));
    lines.push(format!(
        "  auth             env:{HANZO_RLVR_TOKEN_ENV} (never passed on CLI argv)"
    ));
    lines.push(format!("  command          hanzod {}", spec.args.join(" ")));
    lines.push(String::new());
    lines.push(
        "Install `hanzod` with `hanzo upgrade node`, then re-run `hanzo contribute mine`."
            .to_string(),
    );
    lines.join("\n")
}

/// Entrypoint for `hanzo contribute mine`.
pub async fn mine(cfg: &mut Config, opts: MineOptions) -> Result<()> {
    // 1. Pre-check local `~/.hanzo/contribute/policy.json` (fail fast).
    let policy_path = default_contribute_policy_path()?;
    let _policy = check_contribute_policy(&policy_path)?;

    // 2. Validate explicit user flags before network/auth work.
    if let Some(ref raw) = opts.model_id {
        validate_model_id(raw)?;
    }
    if let Some(ref raw) = opts.wallet {
        validate_evm_address(raw, "--wallet")?;
    }
    if let Some(ref raw) = opts.engine_url {
        validate_loopback_engine_url(raw)?;
    }
    if let Some(ref raw) = opts.domain {
        validate_domain(raw)?;
    }
    if let Some(ref raw) = opts.model_sha {
        validate_model_sha(raw)?;
    }

    // 3. Validate control-plane api_base strictly before resolving/sending any Bearer token.
    let api_base = validate_rlvr_api_base(&resolve_api_base(cfg))?;

    // 4. Resolve contributor bearer token from active session / env (never argv).
    let token = resolve_contributor_token(cfg).await?;

    // 5. Resolve model_id + model_sha (explicit flag -> HANZO_RLVR_MODEL_SHA -> /v1/rlvr/status).
    let (model_id, model_sha) = if let Some(ref sha) = opts.model_sha {
        let mid = opts
            .model_id
            .clone()
            .unwrap_or_else(|| DEFAULT_RLVR_MODEL_ID.to_string());
        (mid, validate_model_sha(sha)?)
    } else if let Ok(env_sha) = std::env::var("HANZO_RLVR_MODEL_SHA") {
        let trimmed = env_sha.trim();
        if !trimmed.is_empty() {
            let mid = opts
                .model_id
                .clone()
                .unwrap_or_else(|| DEFAULT_RLVR_MODEL_ID.to_string());
            (mid, validate_model_sha(trimmed)?)
        } else {
            let client = build_rlvr_http_client()?;
            let status_url = format!("{api_base}/v1/rlvr/status");
            let status = get_rlvr_json::<RlvrStatusResponse>(&client, &status_url, None, None)
                .await
                .with_context(|| {
                    format!(
                        "could not auto-resolve pinned checkpoint from {status_url}; pass `--model-sha <64-hex>`"
                    )
                })?;
            select_pinned_model_sha(&status, opts.model_id.as_deref())?
        }
    } else {
        let client = build_rlvr_http_client()?;
        let status_url = format!("{api_base}/v1/rlvr/status");
        let status = get_rlvr_json::<RlvrStatusResponse>(&client, &status_url, None, None)
            .await
            .with_context(|| {
                format!(
                    "could not auto-resolve pinned checkpoint from {status_url}; pass `--model-sha <64-hex>`"
                )
            })?;
        select_pinned_model_sha(&status, opts.model_id.as_deref())?
    };

    let spec = build_hanzod_mine_spec(&opts, model_id, model_sha, Some(&api_base), token)?;

    // 5. Locate `hanzod` or print a safe dry-run/install summary with `hanzo upgrade node` hint.
    let Some(bin) = find_hanzod_binary() else {
        println!("{}", format_missing_hanzod_summary(&spec));
        return Ok(());
    };

    let mut cmd = build_hanzod_command(&bin, &spec);
    let status = cmd
        .status()
        .with_context(|| format!("launching `{} public-rlvr`", bin.display()))?;
    if !status.success() {
        bail!(
            "`hanzod public-rlvr` exited with status {}",
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "terminated by signal".to_string())
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, CloudCommands, Commands, ContributeCommands};
    use clap::Parser;
    use ml_dsa::{MlDsa65, Seed, SigningKey};
    use std::ffi::OsStr;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const VALID_WALLET: &str = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
    const VALID_WALLET_LOWER: &str = "0xabcdef0123456789abcdef0123456789abcdef01";
    const VALID_SHA: &str = "8a4f2c91d7e0b53a6c19f4d8e2b7a05c3f1d8e9a4b6c2d7e5f0a1b3c4d5e6f70";

    fn sign_credits_mldsa65_with_seed(credits: &mut RlvrCreditsResponse, seed_mul: u8, seed_add: u8) -> String {
        let mut seed_bytes = [0u8; 32];
        for (i, b) in seed_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(seed_mul).wrapping_add(seed_add);
        }
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed_bytes));
        credits.signature_alg = SIGNATURE_ALG_MLDSA65.to_string();
        credits.signature_domain = CREDIT_ATTESTATION_DOMAIN.to_string();
        let payload = canonical_credit_payload(credits);
        let sig = sk
            .expanded_key()
            .sign_deterministic(&payload, CREDIT_ATTESTATION_DOMAIN.as_bytes())
            .expect("deterministic ML-DSA-65 sign");
        let pk_b64 = B64.encode(sk.expanded_key().verifying_key().encode());
        credits.ledger_public_key_b64 = pk_b64.clone();
        credits.ledger_signature_b64 = B64.encode(sig.encode());
        pk_b64
    }

    fn sign_credits_mldsa65(credits: &mut RlvrCreditsResponse) -> String {
        sign_credits_mldsa65_with_seed(credits, 17, 5)
    }

    #[derive(Debug, Clone)]
    struct CapturedReq {
        path_and_query: String,
        auth_header: Option<String>,
        org_header: Option<String>,
    }

    async fn spawn_mock_rlvr_server(
        status_json: String,
        credits_json: String,
        proof_json: String,
    ) -> (String, Arc<Mutex<Vec<CapturedReq>>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock rlvr server");
        let addr = listener.local_addr().expect("local addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let status_body = status_json.clone();
                let credits_body = credits_json.clone();
                let proof_body = proof_json.clone();
                let log = Arc::clone(&captured_bg);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = raw.lines();
                    let first = lines.next().unwrap_or("");
                    let path_and_query = first
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .to_string();
                    let mut auth_header = None;
                    let mut org_header = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization") {
                                auth_header = Some(v.trim().to_string());
                            } else if k.eq_ignore_ascii_case("x-org-id") {
                                org_header = Some(v.trim().to_string());
                            }
                        }
                    }
                    log.lock().unwrap().push(CapturedReq {
                        path_and_query: path_and_query.clone(),
                        auth_header,
                        org_header,
                    });

                    let (code, body) = if path_and_query == "/v1/rlvr/status" {
                        ("200 OK", status_body)
                    } else if path_and_query == "/v1/rlvr/credits" {
                        ("200 OK", credits_body)
                    } else if path_and_query.starts_with("/v1/rlvr/epochs/1/proof") {
                        ("200 OK", proof_body)
                    } else {
                        ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                    };

                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (format!("http://127.0.0.1:{}", addr.port()), captured)
    }

    #[test]
    fn contribute_cli_parsing_credits_and_mine_subcommands() {
        let cli_credits = Cli::try_parse_from([
            "hanzo",
            "contribute",
            "credits",
            "--epoch",
            "1",
            "--recipient",
            VALID_WALLET,
            "--ledger-pubkey",
            "dGVzdC1wdWJrZXk=",
            "--proof",
            "--json",
        ])
        .expect("parse `hanzo contribute credits`");

        match cli_credits.command {
            Some(Commands::Contribute {
                command:
                    Some(ContributeCommands::Credits {
                        epoch,
                        recipient,
                        ledger_pubkey,
                        proof,
                        json,
                    }),
                ..
            }) => {
                assert_eq!(epoch, Some(1));
                assert_eq!(recipient.as_deref(), Some(VALID_WALLET));
                assert_eq!(ledger_pubkey.as_deref(), Some("dGVzdC1wdWJrZXk="));
                assert!(proof);
                assert!(json);
            }
            _ => panic!("expected ContributeCommands::Credits"),
        }

        let cli_mine = Cli::try_parse_from([
            "hanzo",
            "contribute",
            "mine",
            "--model-id",
            "zenlm/zen8",
            "--model-sha",
            VALID_SHA,
            "--engine-url",
            "http://127.0.0.1:8080",
            "--wallet",
            VALID_WALLET,
            "--domain",
            "math",
            "--once",
        ])
        .expect("parse `hanzo contribute mine`");

        match cli_mine.command {
            Some(Commands::Contribute {
                command:
                    Some(ContributeCommands::Mine {
                        model_id,
                        model_sha,
                        engine_url,
                        wallet,
                        domain,
                        once,
                    }),
                ..
            }) => {
                assert_eq!(model_id.as_deref(), Some("zenlm/zen8"));
                assert_eq!(model_sha.as_deref(), Some(VALID_SHA));
                assert_eq!(engine_url.as_deref(), Some("http://127.0.0.1:8080"));
                assert_eq!(wallet.as_deref(), Some(VALID_WALLET));
                assert_eq!(domain.as_deref(), Some("math"));
                assert!(once);
            }
            _ => panic!("expected ContributeCommands::Mine"),
        }

        // Compat alias `hanzo cloud contribute credits --proof` also parses cleanly.
        let cli_cloud = Cli::try_parse_from(["hanzo", "cloud", "contribute", "credits", "--proof"])
            .expect("parse `hanzo cloud contribute credits`");
        match cli_cloud.command {
            Some(Commands::Cloud {
                command:
                    Some(CloudCommands::Contribute {
                        command: Some(ContributeCommands::Credits { proof, .. }),
                        ..
                    }),
            }) => assert!(proof),
            _ => panic!("expected CloudCommands::Contribute -> Credits"),
        }
    }

    #[test]
    fn contribute_validates_evm_addresses_strictly() {
        assert_eq!(
            validate_evm_address(VALID_WALLET, "--wallet").unwrap(),
            VALID_WALLET_LOWER
        );
        assert!(validate_evm_address(
            "0x0000000000000000000000000000000000000000",
            "--wallet"
        )
        .is_err());
        assert!(validate_evm_address("abcdef0123456789abcdef0123456789abcdef01", "--wallet")
            .is_err());
        assert!(validate_evm_address("0x1234", "--recipient").is_err());
        assert!(validate_evm_address(
            "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "--recipient"
        )
        .is_err());
    }

    #[test]
    fn contribute_validates_loopback_engine_url_strictly() {
        // Allowed: strictly 127.0.0.1 and [::1]
        assert_eq!(
            validate_loopback_engine_url("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_loopback_engine_url("http://127.0.0.1:1234/").unwrap(),
            "http://127.0.0.1:1234"
        );
        assert_eq!(
            validate_loopback_engine_url("https://[::1]:8443").unwrap(),
            "https://[::1]:8443"
        );
        assert_eq!(
            validate_loopback_engine_url("http://[::1]").unwrap(),
            "http://[::1]"
        );

        // Rejected: non-loopback, localhost DNS, alternate loopback, userinfo, path, scheme, percent
        for bad in [
            "http://localhost:8080",
            "http://127.0.0.2:8080",
            "http://0.0.0.0:8080",
            "http://10.0.0.1:8080",
            "https://api.hanzo.ai",
            "http://127.0.0.1:8080/v1",
            "http://127.0.0.1@evil.com:8080",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "ftp://127.0.0.1:8080",
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080#frag",
            "http://127.0.0.1%2e0:8080",
            "http://[::ffff:127.0.0.1]:8080",
        ] {
            assert!(
                validate_loopback_engine_url(bad).is_err(),
                "expected loopback validator to reject {bad:?}"
            );
        }
    }

    #[test]
    fn contribute_validates_domains_strictly() {
        for ok in ["math", "code", "tool", "reasoning", "MATH", " Reasoning "] {
            assert!(validate_domain(ok).is_ok());
        }
        for bad in ["", "shell", "exec", "web", "all", "math,code"] {
            assert!(validate_domain(bad).is_err(), "expected reject for {bad:?}");
        }
    }

    #[test]
    fn contribute_policy_precheck_fails_fast_with_enable_hint() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Missing file
        let missing = dir.path().join("policy.json");
        let err = check_contribute_policy(&missing).unwrap_err().to_string();
        assert!(err.contains(ENABLE_HINT), "missing hint in: {err}");

        // Disabled policy
        let disabled = dir.path().join("disabled.json");
        std::fs::write(
            &disabled,
            r#"{"enabled":false,"consent_granted":true,"share_scope":"network"}"#,
        )
        .unwrap();
        let err = check_contribute_policy(&disabled).unwrap_err().to_string();
        assert!(err.contains(ENABLE_HINT), "missing hint in: {err}");

        // Unconsented policy
        let unconsented = dir.path().join("unconsented.json");
        std::fs::write(
            &unconsented,
            r#"{"enabled":true,"consent_granted":false,"share_scope":"network"}"#,
        )
        .unwrap();
        let err = check_contribute_policy(&unconsented).unwrap_err().to_string();
        assert!(err.contains(ENABLE_HINT), "missing hint in: {err}");

        // Non-network share_scope
        let org_scope = dir.path().join("org_scope.json");
        std::fs::write(
            &org_scope,
            r#"{"enabled":true,"consent_granted":true,"share_scope":"org"}"#,
        )
        .unwrap();
        let err = check_contribute_policy(&org_scope).unwrap_err().to_string();
        assert!(err.contains(ENABLE_HINT), "missing hint in: {err}");

        // Missing share_scope must fail closed (public RLVR requires share_scope="network")
        let missing_scope = dir.path().join("missing_scope.json");
        std::fs::write(
            &missing_scope,
            r#"{"enabled":true,"consent_granted":true}"#,
        )
        .unwrap();
        let err = check_contribute_policy(&missing_scope)
            .unwrap_err()
            .to_string();
        assert!(err.contains(ENABLE_HINT), "missing hint in: {err}");

        // Valid policy passes
        let valid = dir.path().join("valid.json");
        std::fs::write(
            &valid,
            r#"{"enabled":true,"consent_granted":true,"share_scope":"network","zen8_beta_opt_in":true}"#,
        )
        .unwrap();
        let loaded = check_contribute_policy(&valid).expect("valid policy must pass");
        assert!(loaded.enabled);
        assert!(loaded.consent_granted);
    }

    #[test]
    fn contribute_mine_passes_token_strictly_via_env_never_argv() {
        let secret_token = "hk-super-secret-rlvr-token-do-not-leak-in-argv";
        let opts = MineOptions {
            model_id: Some("zenlm/zen8".to_string()),
            model_sha: Some(VALID_SHA.to_string()),
            engine_url: Some("http://127.0.0.1:8080".to_string()),
            wallet: Some(VALID_WALLET.to_string()),
            domain: Some("code".to_string()),
            once: true,
        };
        let spec = build_hanzod_mine_spec(
            &opts,
            "zenlm/zen8".to_string(),
            VALID_SHA.to_string(),
            Some("https://api.hanzo.ai"),
            secret_token.to_string(),
        )
        .expect("build mine spec");

        // Zero token leakage in argv, Debug output, or missing-hanzod summary!
        assert!(
            !spec.args.iter().any(|a| a.contains(secret_token)),
            "bearer token must NEVER appear in CLI argv"
        );
        assert!(
            !format!("{spec:?}").contains(secret_token),
            "bearer token must NEVER appear in Debug output"
        );
        let summary = format_missing_hanzod_summary(&spec);
        assert!(
            !summary.contains(secret_token),
            "bearer token must NEVER appear in dry-run summary"
        );
        assert!(
            summary.contains("hanzo upgrade node"),
            "dry-run summary must include `hanzo upgrade node` hint"
        );

        let cmd = build_hanzod_command(Path::new("/usr/local/bin/hanzod"), &spec);
        let argv: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(argv[0], OsStr::new("public-rlvr"));
        for a in &argv {
            let s = a.to_string_lossy();
            assert!(
                !s.contains(secret_token) && !s.contains("token"),
                "unexpected secret/token arg in child argv: {s}"
            );
        }

        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        assert!(
            envs.iter().any(|(k, v)| {
                *k == OsStr::new(HANZO_RLVR_TOKEN_ENV) && *v == Some(OsStr::new(secret_token))
            }),
            "child command must inject token strictly via {HANZO_RLVR_TOKEN_ENV}"
        );
    }

    #[tokio::test]
    async fn contribute_credits_mock_server_verifies_attestation_and_proof_calldata() {
        let status = RlvrStatusResponse {
            ok: true,
            status: "ok".to_string(),
            subsystem: "rlvr".to_string(),
            active_epoch_id: 2,
            pinned_checkpoints: vec![PinnedCheckpoint {
                model_id: "zenlm/zen8".to_string(),
                model_sha: VALID_SHA.to_string(),
                format: "bf16".to_string(),
            }],
            verifier_policy: VerifierPolicy {
                signature_alg: SIGNATURE_ALG_MLDSA65.to_string(),
                signature_domain: "hanzo-rlvr-submit-v2".to_string(),
                promotion_state: "quarantined_for_gate".to_string(),
                auto_merge_enabled: false,
                pull_only: true,
                spot_check_rate_bps: 1000,
                merkle_chain_id: 36963,
                settlement_contract: "0xc591b82e48bfecc1c649925fcd11ae90018fd66f".to_string(),
            },
            active_contributors: 42,
            verified_rollouts: 1337,
            active_leases: 7,
            sealed_epochs: 1,
            task_pool_size: 256,
        };

        let mut credits = RlvrCreditsResponse {
            contributor_id: "alice".to_string(),
            org_id: "hanzo".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            total_credit_wei: "3500000000000000000".to_string(),
            pending_credit_wei: "1000000000000000000".to_string(),
            finalized_credit_wei: "2500000000000000000".to_string(),
            verified_rollout_count: 3,
            spot_checked_count: 1,
            epochs: vec![
                EpochCreditBreakdown {
                    epoch_id: 1,
                    status: "sealed".to_string(),
                    recipient_address: VALID_WALLET_LOWER.to_string(),
                    verified_rollouts: 2,
                    credit_wei: "2500000000000000000".to_string(),
                    merkle_root: format!("0x{}", "aa".repeat(32)),
                },
                EpochCreditBreakdown {
                    epoch_id: 2,
                    status: "open".to_string(),
                    recipient_address: VALID_WALLET_LOWER.to_string(),
                    verified_rollouts: 1,
                    credit_wei: "1000000000000000000".to_string(),
                    merkle_root: String::new(),
                },
            ],
            signed_at: "2026-12-30T09:00:00Z".to_string(),
            ..Default::default()
        };
        let trusted_pk = sign_credits_mldsa65(&mut credits);

        let sibling_a = format!("0x{}", "11".repeat(32));
        let sibling_b = format!("0x{}", "22".repeat(32));
        let proof = RlvrEpochProofResponse {
            epoch_id: 1,
            chain_id: 36963,
            contract_placeholder: "0xc591b82e48bfecc1c649925fcd11ae90018fd66f".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            amount_wei: "2500000000000000000".to_string(),
            leaf_index: 0,
            leaf: format!("0x{}", "bb".repeat(32)),
            proof: vec![sibling_a.clone(), sibling_b.clone()],
            root: format!("0x{}", "aa".repeat(32)),
        };

        let (base_url, captured) = spawn_mock_rlvr_server(
            serde_json::to_string(&status).unwrap(),
            serde_json::to_string(&credits).unwrap(),
            serde_json::to_string(&proof).unwrap(),
        )
        .await;

        let report = fetch_credits_report(
            &base_url,
            "test-bearer-123",
            Some("hanzo"),
            &CreditsOptions {
                epoch: Some(1),
                recipient: Some(VALID_WALLET.to_string()),
                ledger_pubkey: Some(trusted_pk.clone()),
                proof: true,
                json: false,
            },
        )
        .await
        .expect("fetch_credits_report");

        // Verify cryptographic ML-DSA-65 ledger attestation succeeded!
        assert!(
            report.attestation.verified,
            "expected verified ML-DSA-65 attestation, got {:?}",
            report.attestation
        );
        assert_eq!(report.status.as_ref().unwrap().active_epoch_id, 2);
        assert_eq!(report.credits.verified_rollout_count, 3);

        // Verify PoAIMerkleDistributorV1.claim calldata structure
        let claim = report.claim_calldata.as_ref().expect("claim calldata");
        assert_eq!(claim.epoch_id, 1);
        assert_eq!(claim.recipient, VALID_WALLET_LOWER);
        assert_eq!(claim.amount_wei, "2500000000000000000");
        assert_eq!(claim.amount_ai, "2.5 AI");
        assert_eq!(claim.proof, vec![sibling_a.clone(), sibling_b.clone()]);
        // Selector + 5 header words + 2 proof words = 4 + 7*32 = 228 bytes = 456 hex chars + "0x"
        assert_eq!(claim.calldata.len(), 2 + (4 + 7 * 32) * 2);
        let expected_selector = hex_encode_lower(&Keccak256::digest(POAI_CLAIM_FUNCTION.as_bytes())[..4]);
        assert!(
            claim.calldata.starts_with(&format!("0x{expected_selector}")),
            "calldata must start with exact Keccak256 claim(...) selector"
        );

        // Verify table rendering includes all expected fields
        let table = format_credits_table(&report);
        assert!(table.contains("active_epoch"));
        assert!(table.contains("2.5 AI"));
        assert!(table.contains("1 AI"));
        assert!(table.contains("verified (FIPS 204 ML-DSA-65)"));
        assert!(table.contains("PoAIMerkleDistributorV1.claim"));
        assert!(table.contains(&sibling_a));

        // Verify exact HTTP calls & auth boundaries (status unauthenticated, credits & proof authenticated)
        let reqs = captured.lock().unwrap().clone();
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs[0].path_and_query, "/v1/rlvr/status");
        assert!(reqs[0].auth_header.is_none());
        assert_eq!(reqs[1].path_and_query, "/v1/rlvr/credits");
        assert_eq!(
            reqs[1].auth_header.as_deref(),
            Some("Bearer test-bearer-123")
        );
        assert_eq!(reqs[1].org_header.as_deref(), Some("hanzo"));
        assert_eq!(
            reqs[2].path_and_query,
            format!("/v1/rlvr/epochs/1/proof?recipient={VALID_WALLET_LOWER}")
        );
        assert_eq!(
            reqs[2].auth_header.as_deref(),
            Some("Bearer test-bearer-123")
        );

        // Tampering with credit balance invalidates ML-DSA-65 attestation!
        let mut tampered = credits.clone();
        tampered.finalized_credit_wei = "999999999999999999999".to_string();
        let bad_att = verify_credit_attestation(&tampered, Some(&trusted_pk));
        assert!(
            !bad_att.verified,
            "tampered credit payload must fail ML-DSA-65 attestation"
        );
    }

    #[test]
    fn contribute_formats_wei_without_precision_loss() {
        assert_eq!(format_wei_as_ai("0"), "0 AI");
        assert_eq!(format_wei_as_ai("1000000000000000000"), "1 AI");
        assert_eq!(format_wei_as_ai("2500000000000000000"), "2.5 AI");
        assert_eq!(format_wei_as_ai("1"), "0.000000000000000001 AI");
        assert_eq!(
            format_wei_as_ai("123456789012345678901234567890"),
            "123456789012.34567890123456789 AI"
        );
    }

    #[test]
    fn contribute_selects_pinned_model_sha_from_status() {
        let mlx_sha = "3e7b1d4a9c2f8056e1a3b7c9d2f4e6a8b0c1d3e5f7a9b2c4d6e8f0a1b3c5d7e9";
        let status = RlvrStatusResponse {
            pinned_checkpoints: vec![
                PinnedCheckpoint {
                    model_id: "zenlm/zen8".to_string(),
                    model_sha: VALID_SHA.to_string(),
                    format: "bf16".to_string(),
                },
                PinnedCheckpoint {
                    model_id: "zenlm/zen8-mlx-4bit".to_string(),
                    model_sha: mlx_sha.to_string(),
                    format: "mlx-4bit".to_string(),
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            select_pinned_model_sha(&status, None).unwrap(),
            ("zenlm/zen8".to_string(), VALID_SHA.to_string())
        );
        assert_eq!(
            select_pinned_model_sha(&status, Some("zenlm/zen8-mlx-4bit")).unwrap(),
            ("zenlm/zen8-mlx-4bit".to_string(), mlx_sha.to_string())
        );
        assert!(select_pinned_model_sha(&status, Some("zenlm/unknown")).is_err());
    }

    #[tokio::test]
    async fn contribute_credits_rejects_bad_recipient_before_network_call() {
        let err = fetch_credits_report(
            "http://127.0.0.1:1",
            "tok",
            None,
            &CreditsOptions {
                epoch: Some(1),
                recipient: Some("0x0000000000000000000000000000000000000000".to_string()),
                ledger_pubkey: None,
                proof: true,
                json: false,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("zero address"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn contribute_rejects_non_https_and_zt_api_base_before_sending_bearer() {
        // Production strict validator rejects even loopback HTTP.
        assert_eq!(
            validate_rlvr_api_base_strict("https://api.hanzo.ai/").unwrap(),
            "https://api.hanzo.ai"
        );
        for bad in [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://api.hanzo.ai",
            "http://10.0.0.1:8000",
            "https://api.hanzo.zt",
            "https://rlvr.internal.local",
            "https://api.hanzo.ai/v1",
            "https://user:pass@api.hanzo.ai",
            "ftp://api.hanzo.ai",
        ] {
            assert!(
                validate_rlvr_api_base_strict(bad).is_err(),
                "strict api_base validator must reject {bad:?}"
            );
        }

        // Runtime validator in tests also rejects non-loopback HTTP and `.zt` before network call.
        for bad in ["http://api.hanzo.ai", "https://api.hanzo.zt", "http://10.0.0.5"] {
            let err = fetch_credits_report(bad, "secret-token", None, &CreditsOptions::default())
                .await
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("https://") || err.contains("forbidden"),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn contribute_streaming_chunk_cap_blocks_chunked_oversized_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(header.as_bytes()).await;
                let chunk = vec![b'a'; 64 * 1024];
                let chunk_hdr = format!("{:x}\r\n", chunk.len());
                // Send 10 chunks (640 KiB > 512 KiB MAX_RESPONSE_BYTES) without Content-Length.
                for _ in 0..10 {
                    if stream.write_all(chunk_hdr.as_bytes()).await.is_err() {
                        break;
                    }
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                    if stream.write_all(b"\r\n").await.is_err() {
                        break;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.shutdown().await;
            }
        });

        let client = build_rlvr_http_client().expect("client");
        let url = format!("http://127.0.0.1:{}/v1/rlvr/credits", addr.port());
        let err = get_rlvr_json::<RlvrCreditsResponse>(&client, &url, Some("tok"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("exceeded") && err.contains("byte cap"),
            "expected streaming byte-cap error, got: {err}"
        );
    }

    #[tokio::test]
    async fn contribute_utf8_error_truncation_never_panics_mid_codepoint() {
        // 238 ASCII bytes + 4-byte emoji straddling byte index 240.
        let mut s = "x".repeat(238);
        s.push('🚀');
        s.push_str("tail");
        let truncated = truncate_utf8_snippet(&s, 240);
        assert_eq!(truncated.len(), 238);
        assert!(truncated.is_char_boundary(truncated.len()));

        // End-to-end HTTP 500 returning multi-byte UTF-8 body > 240 bytes.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let body = format!("{}🚀✨🔥end", "e".repeat(239));
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let client = build_rlvr_http_client().expect("client");
        let url = format!("http://127.0.0.1:{}/v1/rlvr/credits", addr.port());
        let err = get_rlvr_json::<RlvrCreditsResponse>(&client, &url, Some("tok"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("HTTP 500"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn contribute_invalid_attestation_fails_closed_and_suppresses_proof_calldata() {
        let status = RlvrStatusResponse {
            ok: true,
            active_epoch_id: 2,
            sealed_epochs: 1,
            ..Default::default()
        };
        let mut credits = RlvrCreditsResponse {
            contributor_id: "alice".to_string(),
            org_id: "hanzo".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            total_credit_wei: "2500000000000000000".to_string(),
            pending_credit_wei: "0".to_string(),
            finalized_credit_wei: "2500000000000000000".to_string(),
            verified_rollout_count: 2,
            epochs: vec![EpochCreditBreakdown {
                epoch_id: 1,
                status: "sealed".to_string(),
                recipient_address: VALID_WALLET_LOWER.to_string(),
                verified_rollouts: 2,
                credit_wei: "2500000000000000000".to_string(),
                merkle_root: format!("0x{}", "aa".repeat(32)),
            }],
            signed_at: "2026-12-30T09:00:00Z".to_string(),
            ..Default::default()
        };
        let trusted_pk = sign_credits_mldsa65(&mut credits);
        // Tamper balance after signing so ML-DSA-65 verification MUST fail.
        credits.finalized_credit_wei = "999999999999999999999".to_string();

        let proof = RlvrEpochProofResponse {
            epoch_id: 1,
            chain_id: 36963,
            contract_placeholder: "0xc591b82e48bfecc1c649925fcd11ae90018fd66f".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            amount_wei: "2500000000000000000".to_string(),
            leaf_index: 0,
            leaf: format!("0x{}", "bb".repeat(32)),
            proof: vec![format!("0x{}", "11".repeat(32))],
            root: format!("0x{}", "aa".repeat(32)),
        };

        let (base_url, captured) = spawn_mock_rlvr_server(
            serde_json::to_string(&status).unwrap(),
            serde_json::to_string(&credits).unwrap(),
            serde_json::to_string(&proof).unwrap(),
        )
        .await;

        let report = fetch_credits_report(
            &base_url,
            "tok",
            None,
            &CreditsOptions {
                epoch: Some(1),
                recipient: Some(VALID_WALLET.to_string()),
                ledger_pubkey: Some(trusted_pk),
                proof: true,
                json: false,
            },
        )
        .await
        .expect("fetch report for diagnostics");

        assert!(!report.attestation.verified);
        assert!(
            report.proof.is_none() && report.claim_calldata.is_none(),
            "must refuse emitting --proof claim calldata when attestation is invalid"
        );
        // Proof endpoint must not even be queried when attestation fails.
        let reqs = captured.lock().unwrap().clone();
        assert!(
            reqs.iter().all(|r| !r.path_and_query.contains("/proof")),
            "must not fetch /proof when ledger attestation is invalid"
        );
        // Fail-closed exit check.
        let err = enforce_credits_attestation(&report).unwrap_err().to_string();
        assert!(
            err.contains("credit ledger ML-DSA-65 attestation failed"),
            "unexpected fail-closed error: {err}"
        );
    }

    #[test]
    fn contribute_p2_rejects_zero_claim_amount_and_wrong_signature_domain() {
        let zero_proof = RlvrEpochProofResponse {
            epoch_id: 1,
            chain_id: 36963,
            contract_placeholder: "0xc591b82e48bfecc1c649925fcd11ae90018fd66f".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            amount_wei: "0".to_string(),
            leaf_index: 0,
            leaf: format!("0x{}", "bb".repeat(32)),
            proof: vec![format!("0x{}", "11".repeat(32))],
            root: format!("0x{}", "aa".repeat(32)),
        };
        assert!(
            build_claim_calldata(&zero_proof, None).is_err(),
            "amount_wei == 0 must be rejected"
        );

        let mut credits = RlvrCreditsResponse {
            contributor_id: "alice".to_string(),
            org_id: "hanzo".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            total_credit_wei: "1000000000000000000".to_string(),
            pending_credit_wei: "1000000000000000000".to_string(),
            finalized_credit_wei: "0".to_string(),
            verified_rollout_count: 1,
            signed_at: "2026-12-30T09:00:00Z".to_string(),
            ..Default::default()
        };
        let trusted_pk = sign_credits_mldsa65(&mut credits);
        credits.signature_domain = "hanzo:rlvr:wrong-domain:v9".to_string();
        let att = verify_credit_attestation(&credits, Some(&trusted_pk));
        assert!(!att.verified);
        assert!(att.detail.contains("unexpected signature_domain"));
    }

    #[tokio::test]
    async fn contribute_fail_closed_without_anchor_or_with_attacker_self_attested_keypair() {
        let mut credits = RlvrCreditsResponse {
            contributor_id: "alice".to_string(),
            org_id: "hanzo".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            total_credit_wei: "2500000000000000000".to_string(),
            pending_credit_wei: "0".to_string(),
            finalized_credit_wei: "2500000000000000000".to_string(),
            verified_rollout_count: 2,
            epochs: vec![EpochCreditBreakdown {
                epoch_id: 1,
                status: "sealed".to_string(),
                recipient_address: VALID_WALLET_LOWER.to_string(),
                verified_rollouts: 2,
                credit_wei: "2500000000000000000".to_string(),
                merkle_root: format!("0x{}", "aa".repeat(32)),
            }],
            signed_at: "2026-12-30T09:00:00Z".to_string(),
            ..Default::default()
        };
        let trusted_pk = sign_credits_mldsa65(&mut credits);

        // 1. Matching anchored key + valid ML-DSA-65 signature -> PASS.
        let ok_att = verify_credit_attestation(&credits, Some(&trusted_pk));
        assert!(ok_att.verified, "expected pass with matching anchor: {ok_att:?}");
        assert!(ok_att.detail.contains("verified (FIPS 204 ML-DSA-65)"));

        // 2. Valid signature with NO trusted anchor -> FAIL CLOSED (never verified).
        let no_anchor_att = verify_credit_attestation(&credits, None);
        assert!(!no_anchor_att.verified, "unanchored key must fail closed");
        assert!(
            no_anchor_att.detail.contains("UNANCHORED / UNVERIFIED"),
            "detail: {}",
            no_anchor_att.detail
        );
        assert!(
            !no_anchor_att.detail.contains("verified (FIPS 204 ML-DSA-65)"),
            "unanchored response must never claim verified"
        );

        // 3. Attacker self-attests with their own valid ML-DSA-65 keypair -> FAIL CLOSED
        //    against both the trusted anchor AND when no anchor is supplied.
        let mut attacker_credits = credits.clone();
        let attacker_pk = sign_credits_mldsa65_with_seed(&mut attacker_credits, 31, 99);
        assert_ne!(attacker_pk, trusted_pk);

        let mismatch_att = verify_credit_attestation(&attacker_credits, Some(&trusted_pk));
        assert!(!mismatch_att.verified, "attacker key must fail against anchor");
        assert!(
            mismatch_att.detail.contains("UNTRUSTED ledger public key"),
            "detail: {}",
            mismatch_att.detail
        );

        let unanchored_attacker = verify_credit_attestation(&attacker_credits, None);
        assert!(!unanchored_attacker.verified, "attacker key must fail without anchor");

        // 4. End-to-end mock server: --proof with NO anchor or mismatching anchor MUST
        //    suppress /proof fetch, suppress calldata, and fail enforce_credits_attestation.
        let status = RlvrStatusResponse {
            ok: true,
            active_epoch_id: 2,
            sealed_epochs: 1,
            verifier_policy: VerifierPolicy {
                settlement_contract: "0xc591b82e48bfecc1c649925fcd11ae90018fd66f".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let proof = RlvrEpochProofResponse {
            epoch_id: 1,
            chain_id: 36963,
            contract_placeholder: "0xc591b82e48bfecc1c649925fcd11ae90018fd66f".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            amount_wei: "2500000000000000000".to_string(),
            leaf_index: 0,
            leaf: format!("0x{}", "bb".repeat(32)),
            proof: vec![format!("0x{}", "11".repeat(32))],
            root: format!("0x{}", "aa".repeat(32)),
        };
        let (base_url, captured) = spawn_mock_rlvr_server(
            serde_json::to_string(&status).unwrap(),
            serde_json::to_string(&attacker_credits).unwrap(),
            serde_json::to_string(&proof).unwrap(),
        )
        .await;

        for anchor in [None, Some(trusted_pk)] {
            let report = fetch_credits_report(
                &base_url,
                "tok",
                None,
                &CreditsOptions {
                    epoch: Some(1),
                    recipient: Some(VALID_WALLET.to_string()),
                    ledger_pubkey: anchor,
                    proof: true,
                    json: false,
                },
            )
            .await
            .expect("fetch report");
            assert!(!report.attestation.verified);
            assert!(report.proof.is_none() && report.claim_calldata.is_none());
            assert!(enforce_credits_attestation(&report).is_err());
        }
        let reqs = captured.lock().unwrap().clone();
        assert!(
            reqs.iter().all(|r| !r.path_and_query.contains("/proof")),
            "must never query /proof when attestation is unanchored or untrusted"
        );
    }

    #[tokio::test]
    async fn contribute_validates_proof_contract_placeholder_and_policy_match_fail_closed() {
        let base_proof = RlvrEpochProofResponse {
            epoch_id: 1,
            chain_id: 36963,
            contract_placeholder: "0xC591B82E48BFECC1C649925FCD11AE90018FD66F".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            amount_wei: "2500000000000000000".to_string(),
            leaf_index: 0,
            leaf: format!("0x{}", "bb".repeat(32)),
            proof: vec![format!("0x{}", "11".repeat(32))],
            root: format!("0x{}", "aa".repeat(32)),
        };

        // Case-insensitive match against settlement_contract succeeds and normalizes lowercase.
        let ok = build_claim_calldata(
            &base_proof,
            Some("0xc591b82e48bfecc1c649925fcd11ae90018fd66f"),
        )
        .expect("case-insensitive EVM address match must succeed");
        assert_eq!(ok.contract, "0xc591b82e48bfecc1c649925fcd11ae90018fd66f");

        // Invalid / empty / zero proof.contract_placeholder -> FAIL CLOSED.
        for bad_contract in [
            "",
            "not-an-address",
            "0x1234",
            "0x0000000000000000000000000000000000000000",
        ] {
            let mut bad = base_proof.clone();
            bad.contract_placeholder = bad_contract.to_string();
            assert!(
                build_claim_calldata(&bad, None).is_err(),
                "expected reject for proof.contract_placeholder={bad_contract:?}"
            );
        }

        // Mismatch between proof.contract_placeholder and status.verifier_policy.settlement_contract -> FAIL CLOSED.
        let err = build_claim_calldata(
            &base_proof,
            Some("0x1111111111111111111111111111111111111111"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("does not match status.verifier_policy.settlement_contract"),
            "unexpected mismatch error: {err}"
        );

        // End-to-end fetch_credits_report fails closed when /proof returns a mismatched contract.
        let status = RlvrStatusResponse {
            ok: true,
            active_epoch_id: 2,
            sealed_epochs: 1,
            verifier_policy: VerifierPolicy {
                settlement_contract: "0x1111111111111111111111111111111111111111".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut credits = RlvrCreditsResponse {
            contributor_id: "alice".to_string(),
            org_id: "hanzo".to_string(),
            recipient_address: VALID_WALLET_LOWER.to_string(),
            total_credit_wei: "2500000000000000000".to_string(),
            pending_credit_wei: "0".to_string(),
            finalized_credit_wei: "2500000000000000000".to_string(),
            verified_rollout_count: 2,
            epochs: vec![EpochCreditBreakdown {
                epoch_id: 1,
                status: "sealed".to_string(),
                recipient_address: VALID_WALLET_LOWER.to_string(),
                verified_rollouts: 2,
                credit_wei: "2500000000000000000".to_string(),
                merkle_root: format!("0x{}", "aa".repeat(32)),
            }],
            signed_at: "2026-12-30T09:00:00Z".to_string(),
            ..Default::default()
        };
        let trusted_pk = sign_credits_mldsa65(&mut credits);
        let (base_url, _) = spawn_mock_rlvr_server(
            serde_json::to_string(&status).unwrap(),
            serde_json::to_string(&credits).unwrap(),
            serde_json::to_string(&base_proof).unwrap(),
        )
        .await;
        let fetch_err = fetch_credits_report(
            &base_url,
            "tok",
            None,
            &CreditsOptions {
                epoch: Some(1),
                recipient: Some(VALID_WALLET.to_string()),
                ledger_pubkey: Some(trusted_pk),
                proof: true,
                json: false,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            fetch_err.contains("does not match status.verifier_policy.settlement_contract"),
            "unexpected fetch error: {fetch_err}"
        );
    }

    #[test]
    fn contribute_validates_model_id_strictly_in_mine_spec() {
        for ok in ["zenlm/zen8", "zenlm/zen8-mlx-4bit_v1.2", "model_0.1/test"] {
            assert_eq!(validate_model_id(ok).unwrap(), ok);
            let spec = build_hanzod_mine_spec(
                &MineOptions::default(),
                ok.to_string(),
                VALID_SHA.to_string(),
                Some("https://api.hanzo.ai"),
                "tok".to_string(),
            )
            .expect("valid model_id must succeed");
            assert_eq!(spec.model_id, ok);
        }

        let too_long = "a".repeat(129);
        for bad in [
            "",
            "--evil-flag",
            "-v",
            "zenlm/zen8\n--inject",
            "zenlm/zen8\0null",
            "zenlm/zen8\r",
            "zenlm/zen8 --extra",
            "../etc/passwd",
            "zenlm/../evil",
            "zenlm/zen8;id",
            too_long.as_str(),
        ] {
            assert!(
                validate_model_id(bad).is_err(),
                "expected validate_model_id to reject {bad:?}"
            );
            assert!(
                build_hanzod_mine_spec(
                    &MineOptions::default(),
                    bad.to_string(),
                    VALID_SHA.to_string(),
                    Some("https://api.hanzo.ai"),
                    "tok".to_string(),
                )
                .is_err(),
                "expected build_hanzod_mine_spec to reject model_id={bad:?}"
            );
        }
    }

    #[test]
    fn contribute_is_standalone_top_level_and_decoupled_from_link() {
        // `hanzo link --contribute` is no longer accepted on `link`.
        assert!(
            Cli::try_parse_from(["hanzo", "link", "--contribute"]).is_err(),
            "`hanzo link --contribute` must be rejected"
        );
        assert!(
            Cli::try_parse_from(["hanzo", "link", "--contribute", "--stake", "1000"]).is_err(),
            "`hanzo link --contribute --stake` must be rejected"
        );

        // Standalone top-level `hanzo contribute` owns opt-in, status, enable/start, disable/stop, credits, mine.
        match Cli::try_parse_from(["hanzo", "contribute", "--consent", "--stake", "250"])
            .expect("parse `hanzo contribute --consent --stake 250`")
            .command
        {
            Some(Commands::Contribute {
                consent,
                stake,
                command,
                ..
            }) => {
                assert!(consent);
                assert_eq!(stake, Some(250.0));
                assert!(command.is_none());
            }
            _ => panic!("expected top-level Commands::Contribute"),
        }

        assert!(matches!(
            Cli::try_parse_from(["hanzo", "contribute", "start", "--consent"])
                .expect("parse `hanzo contribute start`")
                .command,
            Some(Commands::Contribute {
                command: Some(ContributeCommands::Enable { consent: true, .. }),
                ..
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["hanzo", "contribute", "stop"])
                .expect("parse `hanzo contribute stop`")
                .command,
            Some(Commands::Contribute {
                command: Some(ContributeCommands::Disable { .. }),
                ..
            })
        ));
    }
}
