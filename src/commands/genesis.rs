//! Unified Genesis participation, validator, earnings, declarative convergence,
//! and cryptographic provenance verification commands.
//!
//! Complements `commands::participation` with first-class top-level CLI workflows:
//! - `hanzo contribute <status|enable|disable>` — explicit opt-in resource limits & signed consent
//! - `hanzo validate <start|stop|status|stake>` — blockchain validator participation via `hanzod`
//! - `hanzo earnings` — metered workload receipts, per-model breakdown, and Cloud payout inspection
//! - `hanzo reconcile` — declarative 3-layer infra drift detection & convergence
//! - `hanzo rollback [--dry-run]` — blueprint rollback preview and execution
//! - `hanzo verify [FILE]` — cryptographic receipt, local provenance, cluster attestation, and release verification

use crate::commands::lifecycle::{self, client as lc_client, project, provision, resources};
use crate::commands::machines::host;
use crate::commands::{daemon, doctor, network, participation, up};
use crate::config::Config;
use crate::iam::{paths, store};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use colored::*;
use hanzo_client::Method;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

const PRODUCTION_VALIDATOR_NETWORKS: [&str; 3] = ["mainnet", "testnet", "devnet"];
const VALIDATOR_NETWORKS: [&str; 4] = ["mainnet", "testnet", "devnet", "local"];
const ADMIN_ORG: &str = "admin";
#[cfg(test)]
const TEST_ALLOW_LOCAL_VALIDATOR_ENV: &str = "HANZO_TEST_ALLOW_LOCAL_VALIDATOR";
pub const PRODUCTION_VALIDATOR_DENIED_MSG: &str = "production hanzod nodes for mainnet/testnet/devnet require admin org owner authority; join the 'hanzo' org to run an OSS/free-tier compute node";

pub fn is_production_validator_network(network_name: &str) -> bool {
    PRODUCTION_VALIDATOR_NETWORKS
        .iter()
        .any(|n| n.eq_ignore_ascii_case(network_name.trim()))
}

/// Non-test builds NEVER honor `HANZO_TEST_ALLOW_LOCAL_VALIDATOR`.
#[inline]
const fn release_local_validator_override() -> bool {
    false
}

#[cfg(test)]
fn local_validator_test_override() -> bool {
    std::env::var(TEST_ALLOW_LOCAL_VALIDATOR_ENV)
        .ok()
        .is_some_and(|v| v.trim() == "1")
}

#[cfg(not(test))]
#[inline]
const fn local_validator_test_override() -> bool {
    release_local_validator_override()
}

/// Inspect unverified JWT claims for explicit admin/owner role markers.
/// Strictly fail-closed local preflight guard (the server always verifies
/// signatures and authorization authoritatively):
/// - Rejects OAuth application tokens (`type == "application"` or `sub: "app:..."`).
/// - Rejects any explicit negative admin/owner boolean (`false`).
/// - Rejects empty `roles: []` or tokens without positive admin/owner claim evidence.
fn token_has_admin_owner_claims(access_token: &str) -> bool {
    if crate::iam::identity::is_application(access_token) {
        return false;
    }
    let mut parts = access_token.split('.');
    let Some(payload_b64) = (match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() && !s.is_empty() => {
            Some(p)
        }
        _ => None,
    }) else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
    else {
        return false;
    };
    let Ok(claims) = serde_json::from_slice::<Value>(&raw) else {
        return false;
    };

    if claims
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application"))
    {
        return false;
    }

    const BOOL_ADMIN_CLAIMS: [&str; 5] = [
        "isAdmin",
        "isGlobalAdmin",
        "isOwner",
        "is_admin",
        "is_owner",
    ];
    if BOOL_ADMIN_CLAIMS
        .iter()
        .any(|k| claims.get(*k).and_then(Value::as_bool) == Some(false))
    {
        return false;
    }

    if let Some(roles) = claims.get("roles").and_then(Value::as_array) {
        if roles.is_empty() {
            return false;
        }
    }

    let is_owner_role_name = |name: &str| {
        let lower = name.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "owner"
                | "admin"
                | "superadmin"
                | "super_admin"
                | "super-admin"
                | "global-admin"
                | "global_admin"
        ) || lower.ends_with("/owner")
            || lower.ends_with("/admin")
    };

    if BOOL_ADMIN_CLAIMS
        .iter()
        .any(|k| claims.get(*k).and_then(Value::as_bool) == Some(true))
    {
        return true;
    }

    if let Some(role) = claims.get("role").and_then(Value::as_str) {
        if is_owner_role_name(role) {
            return true;
        }
        if !role.trim().is_empty() {
            return false;
        }
    }

    if let Some(roles) = claims.get("roles").and_then(Value::as_array) {
        return roles.iter().any(|entry| {
            entry
                .as_str()
                .or_else(|| entry.get("name").and_then(Value::as_str))
                .is_some_and(is_owner_role_name)
        });
    }

    false
}

/// Fail-closed preflight RBAC check for production `hanzod` validator operations
/// (`mainnet`, `testnet`, `devnet`): requires an `admin` org owner session unless
/// `--dry-run`, a local/non-production sandbox network, or the hermetic test
/// override (`HANZO_TEST_ALLOW_LOCAL_VALIDATOR=1`) is explicitly active.
pub fn check_production_validator_authority(
    network_name: &str,
    dry_run: bool,
    allow_local_override: bool,
    cfg_org: Option<&str>,
    session: Option<(&crate::iam::identity::Identity, &str)>,
) -> Result<()> {
    if !is_production_validator_network(network_name) || dry_run || allow_local_override {
        return Ok(());
    }
    if let Some(org) = cfg_org.map(str::trim).filter(|s| !s.is_empty()) {
        if !org.eq_ignore_ascii_case(ADMIN_ORG) {
            bail!("{PRODUCTION_VALIDATOR_DENIED_MSG}");
        }
    }
    let Some((id, access_token)) = session else {
        bail!("{PRODUCTION_VALIDATOR_DENIED_MSG}");
    };
    if !id.owner.eq_ignore_ascii_case(ADMIN_ORG) {
        bail!("{PRODUCTION_VALIDATOR_DENIED_MSG}");
    }
    if !token_has_admin_owner_claims(access_token) {
        bail!("{PRODUCTION_VALIDATOR_DENIED_MSG}");
    }
    Ok(())
}

async fn require_production_validator_admin_owner(
    cfg: &mut Config,
    network_name: &str,
    dry_run: bool,
) -> Result<()> {
    if !is_production_validator_network(network_name) || dry_run || local_validator_test_override()
    {
        return Ok(());
    }
    let session = store::active_token(cfg, paths::DEFAULT_BRAND)
        .await
        .map_err(|err| anyhow!("{PRODUCTION_VALIDATOR_DENIED_MSG} ({err})"))?;
    check_production_validator_authority(
        network_name,
        dry_run,
        false,
        cfg.org.as_deref(),
        session
            .as_ref()
            .map(|(id, tok)| (id, tok.access_token.as_str())),
    )
}

// ---------------------------------------------------------------------------
// Zen 8 Open Network (48h / >99% availability / Next-Day D+1 / Stake-for-SI)
// ---------------------------------------------------------------------------

pub const ZEN8_MIN_AVAILABILITY_PCT: f64 = 99.0;
#[allow(dead_code)]
pub const ZEN8_MIN_AVAILABILITY_RATIO: f64 = 0.99;
pub const ZEN8_QUALIFICATION_HOURS: u32 = 24;
pub const ZEN8_COMMITTED_EPOCH_HOURS: u32 = 24;
pub const ZEN8_EXECUTION_CLASS: &str = "zen8-evo";

// Sub-linear Stake-for-SI curve parameters (exact parity with hanzo/cloud & cohort_scheduler.py).
pub const ZEN8_STAKE_SCALE_UNITS: f64 = 1000.0;
pub const ZEN8_STAKE_LOG_ALPHA: f64 = 0.25;
pub const ZEN8_MAX_STAKE_MULTIPLIER: f64 = 1.50;

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

/// Strictly concave, capped sub-linear Stake-for-SI boost (`0.0 ..= 1.50`, i.e., up to `+150%`).
pub fn zen8_stake_multiplier(stake_amount: f64) -> f64 {
    if !stake_amount.is_finite() || stake_amount <= 0.0 {
        return 0.0;
    }
    let raw = ZEN8_STAKE_LOG_ALPHA * (stake_amount / ZEN8_STAKE_SCALE_UNITS).ln_1p();
    round6(raw.min(ZEN8_MAX_STAKE_MULTIPLIER))
}

/// Compute SI weight with exact parity to `hanzo/cloud/apps/entitlement::ComputeSIWeight`.
///
/// Returns `0.0` whenever `base_compute <= 0.0` or `availability_ratio <= 0.99`
/// (whales without real `> 99%` verified compute receive `0.0` SI).
#[allow(dead_code)]
pub fn compute_zen8_si_weight(
    base_compute: f64,
    availability_ratio: f64,
    stake_amount: f64,
) -> f64 {
    if !base_compute.is_finite()
        || base_compute <= 0.0
        || !availability_ratio.is_finite()
        || availability_ratio <= ZEN8_MIN_AVAILABILITY_RATIO
    {
        return 0.0;
    }
    let avail_delta = (availability_ratio - ZEN8_MIN_AVAILABILITY_RATIO).min(0.01);
    let avail_bonus = round6(1.0 + 10.0 * avail_delta);
    let stake_mult = zen8_stake_multiplier(stake_amount);
    round6(base_compute * avail_bonus * (1.0 + stake_mult))
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Zen8ContributionOptions {
    pub zen8_beta_opt_in: bool,
    pub min_availability_pct: Option<f64>,
    pub qualification_hours: Option<u32>,
    pub committed_epoch_hours: Option<u32>,
    pub when_idle_only: bool,
    pub stake_amount: Option<f64>,
}

impl Zen8ContributionOptions {
    pub fn zen8_beta(stake_amount: Option<f64>) -> Self {
        Self {
            zen8_beta_opt_in: true,
            min_availability_pct: Some(ZEN8_MIN_AVAILABILITY_PCT),
            qualification_hours: Some(ZEN8_QUALIFICATION_HOURS),
            committed_epoch_hours: Some(ZEN8_COMMITTED_EPOCH_HOURS),
            when_idle_only: true,
            stake_amount,
        }
    }

    fn is_legacy_default(&self) -> bool {
        !self.zen8_beta_opt_in
            && self.min_availability_pct.is_none()
            && self.qualification_hours.is_none()
            && self.committed_epoch_hours.is_none()
            && !self.when_idle_only
            && self.stake_amount.is_none()
    }
}

pub fn format_zen8_beta_summary(stake_amount: Option<f64>) -> String {
    let mut lines = vec![
        "Zen 8 Open Network (48h Unlock / >99% Availability / Next-Day D+1 Cohort):".to_string(),
        "  • Stage 1 (0h -> 24h):  24h continuous signed heartbeats at >99% availability (<=864s downtime/24h, max gap 180s)".to_string(),
        "                          -> Queued strictly for UTC D+1 cohort (0 credit, Zen 8 Beta still LOCKED)".to_string(),
        "  • Stage 2 (24h -> 48h): 1 full 24h UTC D+1 committed epoch at >99% availability + verified signed work receipts".to_string(),
        "                          -> Earns compute credit + unlocks zen8-beta entitlement & scoped agent delegation".to_string(),
        "  • Safety:               when_idle_only=true; dropping <=99% forfeits epoch credit; Byzantine/forged proof slashes 10%–25%".to_string(),
    ];
    if let Some(stake) = stake_amount {
        let mult = zen8_stake_multiplier(stake);
        let boost_pct = mult * 100.0;
        let factor = 1.0 + mult;
        lines.push(format!(
            "  • Stake-for-SI preview: stake={stake:.2} -> +{boost_pct:.2}% ({factor:.3}x SI weight, log1p cap +150%; 0 compute or <=99% avail => 0 SI)"
        ));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Opt-in resource contribution limits & signed consent (`hanzo contribute`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContributionPolicy {
    pub version: u32,
    pub node_id: String,
    pub public_key_b64: String,
    #[serde(default = "participation::default_legacy_signature_alg")]
    pub signature_alg: String,
    pub network: String,
    pub enabled: bool,
    pub consent_granted: bool,
    pub execution_classes: Vec<String>,
    pub max_cpu_cores: Option<usize>,
    pub max_memory_gb: Option<u32>,
    pub max_gpu_percent: Option<u8>,
    pub hours_per_day: Option<f64>,
    pub schedule: Option<String>,
    #[serde(default)]
    pub zen8_beta_opt_in: bool,
    #[serde(default)]
    pub min_availability_pct: Option<f64>,
    #[serde(default)]
    pub qualification_hours: Option<u32>,
    #[serde(default)]
    pub committed_epoch_hours: Option<u32>,
    #[serde(default)]
    pub when_idle_only: bool,
    #[serde(default)]
    pub stake_amount: Option<f64>,
    pub issued_at_unix: i64,
    pub nonce: String,
    pub payload_sha256: String,
    pub signature_b64: String,
}

fn contribution_path() -> Result<PathBuf> {
    Ok(participation::data_dir()?.join("contribution.json"))
}

/// Mirror path watched by `hanzod::network_worker` (`~/.hanzo/contribute/policy.json`).
fn hanzod_contribute_policy_path() -> Result<PathBuf> {
    let home = dirs::home_dir().context("cannot determine home directory")?;
    Ok(home.join(".hanzo").join("contribute").join("policy.json"))
}

fn mirror_hanzod_contribute_policy(policy: &ContributionPolicy, share_scope: &str) -> Result<()> {
    let dst = hanzod_contribute_policy_path()?;
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut val = serde_json::to_value(policy)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("share_scope".to_string(), json!(share_scope));
    }
    let bytes = serde_json::to_vec_pretty(&val)?;
    let tmp = dst.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &dst).with_context(|| format!("installing {}", dst.display()))?;
    Ok(())
}

pub(crate) fn load_contribution_policy() -> Result<Option<ContributionPolicy>> {
    let path = contribution_path()?;
    if !path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("reading contribution policy {}", path.display()))?;
    let policy: ContributionPolicy = serde_json::from_str(&raw)
        .with_context(|| format!("parsing contribution policy {}", path.display()))?;
    Ok(Some(policy))
}

#[allow(clippy::too_many_arguments)]
fn contribution_preimage(
    version: u32,
    node_id: &str,
    network: &str,
    enabled: bool,
    consent_granted: bool,
    execution_classes: &[String],
    max_cpu_cores: Option<usize>,
    max_memory_gb: Option<u32>,
    max_gpu_percent: Option<u8>,
    hours_per_day: Option<f64>,
    schedule: Option<&str>,
    zen8: &Zen8ContributionOptions,
    issued_at_unix: i64,
    nonce: &str,
) -> String {
    let base = format!(
        "hanzo-contribution-v{version}\n{node_id}\n{network}\n{enabled}\n{consent_granted}\n{}\n{}\n{}\n{}\n{}\n{}\n{issued_at_unix}\n{nonce}",
        execution_classes.join(","),
        max_cpu_cores.map(|v| v.to_string()).unwrap_or_default(),
        max_memory_gb.map(|v| v.to_string()).unwrap_or_default(),
        max_gpu_percent.map(|v| v.to_string()).unwrap_or_default(),
        hours_per_day.map(|h| format!("{h:.2}")).unwrap_or_default(),
        schedule.unwrap_or(""),
    );
    if zen8.is_legacy_default() {
        return base;
    }
    format!(
        "{base}\nzen8={};min_avail={};qual_h={};epoch_h={};idle_only={};stake={}",
        zen8.zen8_beta_opt_in,
        zen8.min_availability_pct
            .map(|v| format!("{v:.2}"))
            .unwrap_or_default(),
        zen8.qualification_hours
            .map(|v| v.to_string())
            .unwrap_or_default(),
        zen8.committed_epoch_hours
            .map(|v| v.to_string())
            .unwrap_or_default(),
        zen8.when_idle_only,
        zen8.stake_amount
            .map(|v| format!("{v:.6}"))
            .unwrap_or_default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_contribution_policy_mldsa65_with_zen8(
    kp: &host::MlDsa65KeyPair,
    network_name: &str,
    enabled: bool,
    consent_granted: bool,
    execution_classes: Vec<String>,
    max_cpu_cores: Option<usize>,
    max_memory_gb: Option<u32>,
    max_gpu_percent: Option<u8>,
    hours_per_day: Option<f64>,
    schedule: Option<String>,
    zen8: Zen8ContributionOptions,
    issued_at_unix: i64,
    nonce: String,
) -> Result<ContributionPolicy> {
    let pub_bytes = kp.public_key_bytes();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let preimage = contribution_preimage(
        1,
        &node_id,
        network_name,
        enabled,
        consent_granted,
        &execution_classes,
        max_cpu_cores,
        max_memory_gb,
        max_gpu_percent,
        hours_per_day,
        schedule.as_deref(),
        &zen8,
        issued_at_unix,
        &nonce,
    );
    let payload_sha256 = participation::hex_lower(&Sha256::digest(preimage.as_bytes()));
    let sig = kp.sign(payload_sha256.as_bytes())?;
    Ok(ContributionPolicy {
        version: 1,
        node_id,
        public_key_b64,
        signature_alg: host::DEFAULT_SIGNATURE_ALGORITHM.to_string(),
        network: network_name.to_string(),
        enabled,
        consent_granted,
        execution_classes,
        max_cpu_cores,
        max_memory_gb,
        max_gpu_percent,
        hours_per_day,
        schedule,
        zen8_beta_opt_in: zen8.zen8_beta_opt_in,
        min_availability_pct: zen8.min_availability_pct,
        qualification_hours: zen8.qualification_hours,
        committed_epoch_hours: zen8.committed_epoch_hours,
        when_idle_only: zen8.when_idle_only,
        stake_amount: zen8.stake_amount,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig),
    })
}

#[allow(clippy::too_many_arguments, dead_code)]
pub fn sign_contribution_policy(
    kp: &Ed25519KeyPair,
    network_name: &str,
    enabled: bool,
    consent_granted: bool,
    execution_classes: Vec<String>,
    max_cpu_cores: Option<usize>,
    max_memory_gb: Option<u32>,
    max_gpu_percent: Option<u8>,
    hours_per_day: Option<f64>,
    schedule: Option<String>,
    issued_at_unix: i64,
    nonce: String,
) -> ContributionPolicy {
    sign_contribution_policy_with_zen8(
        kp,
        network_name,
        enabled,
        consent_granted,
        execution_classes,
        max_cpu_cores,
        max_memory_gb,
        max_gpu_percent,
        hours_per_day,
        schedule,
        Zen8ContributionOptions::default(),
        issued_at_unix,
        nonce,
    )
}

#[allow(clippy::too_many_arguments, dead_code)]
pub fn sign_contribution_policy_with_zen8(
    kp: &Ed25519KeyPair,
    network_name: &str,
    enabled: bool,
    consent_granted: bool,
    execution_classes: Vec<String>,
    max_cpu_cores: Option<usize>,
    max_memory_gb: Option<u32>,
    max_gpu_percent: Option<u8>,
    hours_per_day: Option<f64>,
    schedule: Option<String>,
    zen8: Zen8ContributionOptions,
    issued_at_unix: i64,
    nonce: String,
) -> ContributionPolicy {
    let pub_bytes = kp.public_key().as_ref();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let preimage = contribution_preimage(
        1,
        &node_id,
        network_name,
        enabled,
        consent_granted,
        &execution_classes,
        max_cpu_cores,
        max_memory_gb,
        max_gpu_percent,
        hours_per_day,
        schedule.as_deref(),
        &zen8,
        issued_at_unix,
        &nonce,
    );
    let payload_sha256 = participation::hex_lower(&Sha256::digest(preimage.as_bytes()));
    let sig = kp.sign(payload_sha256.as_bytes());
    ContributionPolicy {
        version: 1,
        node_id,
        public_key_b64,
        signature_alg: host::LEGACY_SIGNATURE_ALGORITHM.to_string(),
        network: network_name.to_string(),
        enabled,
        consent_granted,
        execution_classes,
        max_cpu_cores,
        max_memory_gb,
        max_gpu_percent,
        hours_per_day,
        schedule,
        zen8_beta_opt_in: zen8.zen8_beta_opt_in,
        min_availability_pct: zen8.min_availability_pct,
        qualification_hours: zen8.qualification_hours,
        committed_epoch_hours: zen8.committed_epoch_hours,
        when_idle_only: zen8.when_idle_only,
        stake_amount: zen8.stake_amount,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig.as_ref()),
    }
}

pub fn verify_contribution_policy(policy: &ContributionPolicy) -> Result<()> {
    if policy.version != 1 {
        bail!("unsupported contribution policy version {}", policy.version);
    }
    let pub_bytes = B64
        .decode(&policy.public_key_b64)
        .context("invalid base64 public_key_b64")?;
    let expected_node_id = host::node_id_for_public_key(&pub_bytes);
    if expected_node_id != policy.node_id {
        bail!(
            "contribution policy node_id mismatch: claims {}, pubkey hashes to {}",
            policy.node_id,
            expected_node_id
        );
    }
    let zen8 = Zen8ContributionOptions {
        zen8_beta_opt_in: policy.zen8_beta_opt_in,
        min_availability_pct: policy.min_availability_pct,
        qualification_hours: policy.qualification_hours,
        committed_epoch_hours: policy.committed_epoch_hours,
        when_idle_only: policy.when_idle_only,
        stake_amount: policy.stake_amount,
    };
    let preimage = contribution_preimage(
        policy.version,
        &policy.node_id,
        &policy.network,
        policy.enabled,
        policy.consent_granted,
        &policy.execution_classes,
        policy.max_cpu_cores,
        policy.max_memory_gb,
        policy.max_gpu_percent,
        policy.hours_per_day,
        policy.schedule.as_deref(),
        &zen8,
        policy.issued_at_unix,
        &policy.nonce,
    );
    let expected_sha = participation::hex_lower(&Sha256::digest(preimage.as_bytes()));
    if expected_sha != policy.payload_sha256 {
        bail!("contribution policy payload_sha256 mismatch (tampered policy)");
    }
    let sig_bytes = B64
        .decode(&policy.signature_b64)
        .context("invalid base64 signature_b64")?;
    host::verify_signature_by_alg(
        &policy.signature_alg,
        &pub_bytes,
        policy.payload_sha256.as_bytes(),
        &sig_bytes,
    )
    .with_context(|| {
        format!(
            "invalid {} signature on contribution policy",
            policy.signature_alg
        )
    })
}

fn validate_contribution_bounds(
    max_cpu_cores: Option<usize>,
    max_memory_gb: Option<u32>,
    max_gpu_percent: Option<u8>,
    hours_per_day: Option<f64>,
) -> Result<()> {
    if let Some(cores) = max_cpu_cores {
        if cores == 0 {
            bail!("--max-cpu-cores must be at least 1");
        }
    }
    if let Some(mem) = max_memory_gb {
        if mem == 0 {
            bail!("--max-memory-gb must be at least 1");
        }
    }
    if let Some(pct) = max_gpu_percent {
        if pct == 0 || pct > 100 {
            bail!("--max-gpu-percent must be between 1 and 100");
        }
    }
    if let Some(hours) = hours_per_day {
        if !hours.is_finite() || hours <= 0.0 || hours > 24.0 {
            bail!("--hours-per-day must be greater than 0 and at most 24");
        }
    }
    Ok(())
}

pub fn contribute_status_with_options(
    show_zen8_beta: bool,
    stake_preview: Option<f64>,
    json_out: bool,
) -> Result<()> {
    if let Some(s) = stake_preview {
        if !s.is_finite() || s < 0.0 {
            bail!("--stake must be a finite non-negative number (got {s})");
        }
    }
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let caps = participation::discover_capabilities_with_mldsa65(&kp, &[]);
    let policy = load_contribution_policy()?;

    if let Some(ref p) = policy {
        verify_contribution_policy(p)?;
    }

    let policy_zen8 = policy.as_ref().is_some_and(|p| p.zen8_beta_opt_in);
    let effective_stake = stake_preview.or_else(|| policy.as_ref().and_then(|p| p.stake_amount));
    let stake_mult = effective_stake.map(zen8_stake_multiplier);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "node_id": caps.node_id,
                "configured": policy.is_some(),
                "enabled": policy.as_ref().is_some_and(|p| p.enabled),
                "consent_granted": policy.as_ref().is_some_and(|p| p.consent_granted),
                "zen8_beta": {
                    "opt_in": policy_zen8,
                    "min_availability_pct": policy.as_ref().and_then(|p| p.min_availability_pct).unwrap_or(ZEN8_MIN_AVAILABILITY_PCT),
                    "qualification_hours": policy.as_ref().and_then(|p| p.qualification_hours).unwrap_or(ZEN8_QUALIFICATION_HOURS),
                    "committed_epoch_hours": policy.as_ref().and_then(|p| p.committed_epoch_hours).unwrap_or(ZEN8_COMMITTED_EPOCH_HOURS),
                    "when_idle_only": policy.as_ref().map(|p| p.when_idle_only).unwrap_or(true),
                    "stake_amount": effective_stake,
                    "stake_multiplier": stake_mult,
                    "stake_multiplier_cap": ZEN8_MAX_STAKE_MULTIPLIER,
                },
                "policy": policy,
                "capabilities": caps,
            }))?
        );
        return Ok(());
    }

    println!("{}", "Resource Contribution Policy".bold());
    println!("  node_id   {}", caps.node_id.cyan().bold());
    match policy {
        None => {
            println!("  status    {}", "disabled (opt-in required)".dimmed());
            println!(
                "  hint      run `hanzo contribute --consent` or `hanzo contribute enable --zen8-beta --consent`"
            );
        }
        Some(p) => {
            let state_str = if p.enabled {
                "enabled".green().to_string()
            } else {
                "disabled".dimmed().to_string()
            };
            println!("  status    {} (consent={})", state_str, p.consent_granted);
            println!("  network   {}", p.network);
            println!("  classes   {}", p.execution_classes.join(", "));
            if let Some(c) = p.max_cpu_cores {
                println!("  max_cpu   {c} cores");
            }
            if let Some(m) = p.max_memory_gb {
                println!("  max_mem   {m} GiB");
            }
            if let Some(g) = p.max_gpu_percent {
                println!("  max_gpu   {g}%");
            }
            if let Some(h) = p.hours_per_day {
                println!("  hours/day {h:.2}");
            }
            if let Some(ref s) = p.schedule {
                println!("  schedule  {s}");
            }
            if p.zen8_beta_opt_in {
                println!(
                    "  zen8_beta {} (min_avail>{:.1}%, stage1={}h, stage2={}h, idle_only={})",
                    "opted-in".green().bold(),
                    p.min_availability_pct.unwrap_or(ZEN8_MIN_AVAILABILITY_PCT),
                    p.qualification_hours.unwrap_or(ZEN8_QUALIFICATION_HOURS),
                    p.committed_epoch_hours
                        .unwrap_or(ZEN8_COMMITTED_EPOCH_HOURS),
                    p.when_idle_only,
                );
            }
        }
    }
    if show_zen8_beta || policy_zen8 || effective_stake.is_some() {
        println!("\n{}", format_zen8_beta_summary(effective_stake));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn contribute_enable_with_zen8(
    cfg: &Config,
    mut classes: Vec<String>,
    max_cpu_cores: Option<usize>,
    max_memory_gb: Option<u32>,
    max_gpu_percent: Option<u8>,
    hours_per_day: Option<f64>,
    schedule: Option<String>,
    network_name: Option<String>,
    consent: bool,
    sync_remote: bool,
    zen8_beta: bool,
    stake_amount: Option<f64>,
    json_out: bool,
) -> Result<()> {
    if !consent {
        bail!(
            "resource contribution requires explicit opt-in consent: re-run with `--consent` (or `--yes`) to authorize sharing local compute limits"
        );
    }
    validate_contribution_bounds(max_cpu_cores, max_memory_gb, max_gpu_percent, hours_per_day)?;
    if let Some(s) = stake_amount {
        if !s.is_finite() || s < 0.0 {
            bail!("--stake must be a finite non-negative number (got {s})");
        }
    }

    if zen8_beta
        && !classes
            .iter()
            .any(|c| c.eq_ignore_ascii_case(ZEN8_EXECUTION_CLASS))
    {
        classes.push(ZEN8_EXECUTION_CLASS.to_string());
    }

    let net = match network_name {
        Some(name) => network::resolve(cfg, &name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let caps = participation::discover_capabilities_with_mldsa65(&kp, &classes);

    let zen8_opts = if zen8_beta {
        Zen8ContributionOptions::zen8_beta(stake_amount)
    } else if stake_amount.is_some() {
        Zen8ContributionOptions {
            stake_amount,
            ..Zen8ContributionOptions::default()
        }
    } else {
        Zen8ContributionOptions::default()
    };

    let policy = sign_contribution_policy_mldsa65_with_zen8(
        &kp,
        &net.name,
        true,
        true,
        caps.execution_classes.clone(),
        max_cpu_cores,
        max_memory_gb,
        max_gpu_percent,
        hours_per_day,
        schedule,
        zen8_opts,
        Utc::now().timestamp(),
        participation::random_nonce(),
    )?;
    verify_contribution_policy(&policy)?;

    let path = contribution_path()?;
    std::fs::write(&path, serde_json::to_vec_pretty(&policy)?)
        .with_context(|| format!("writing contribution policy {}", path.display()))?;
    let effective_scope = if zen8_beta { "network" } else { "org" };
    mirror_hanzod_contribute_policy(&policy, effective_scope)?;

    let mut hanzod_synced = false;
    if let Ok(val) = serde_json::to_value(&policy) {
        if daemon::node(Method::PUT, daemon::NODE_CONTRIBUTE, Some(&val))
            .await
            .is_ok()
        {
            hanzod_synced = true;
        }
    }
    if zen8_beta {
        let share_body = json!({ "share_scope": "network" });
        if daemon::node(Method::PUT, daemon::NODE_SHARE_POLICY, Some(&share_body))
            .await
            .is_ok()
        {
            hanzod_synced = true;
        }
    }
    if sync_remote && !hanzod_synced {
        bail!("--sync requested, but local hanzod refused or is not running (`hanzo host start`)");
    }
    let device_share_synced = host::sync_device_share_scope(cfg, effective_scope).await;

    let stake_mult = stake_amount.map(zen8_stake_multiplier);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "policy": policy,
                "hanzod_synced": hanzod_synced,
                "device_share_synced": device_share_synced,
                "zen8_beta": {
                    "opt_in": policy.zen8_beta_opt_in,
                    "min_availability_pct": policy.min_availability_pct,
                    "qualification_hours": policy.qualification_hours,
                    "committed_epoch_hours": policy.committed_epoch_hours,
                    "when_idle_only": policy.when_idle_only,
                    "stake_amount": policy.stake_amount,
                    "stake_multiplier": stake_mult,
                },
            }))?
        );
    } else {
        println!(
            "{} contribution enabled on {} (node_id={}, classes={}, synced={})",
            "✓".green(),
            net.name.cyan().bold(),
            policy.node_id.cyan(),
            policy.execution_classes.join(","),
            hanzod_synced
        );
        if zen8_beta {
            println!("\n{}", format_zen8_beta_summary(stake_amount));
        }
    }
    Ok(())
}

pub async fn contribute_disable(cfg: &Config, json_out: bool) -> Result<()> {
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let existing = load_contribution_policy()?;
    let net_name = existing
        .as_ref()
        .map(|p| p.network.clone())
        .unwrap_or_else(|| network::active(cfg).name);
    let classes = existing
        .as_ref()
        .map(|p| p.execution_classes.clone())
        .unwrap_or_else(|| vec!["cpu".to_string()]);

    let policy = sign_contribution_policy_mldsa65_with_zen8(
        &kp,
        &net_name,
        false,
        false,
        classes,
        None,
        None,
        None,
        None,
        None,
        Zen8ContributionOptions::default(),
        Utc::now().timestamp(),
        participation::random_nonce(),
    )?;
    let path = contribution_path()?;
    std::fs::write(&path, serde_json::to_vec_pretty(&policy)?)
        .with_context(|| format!("writing contribution policy {}", path.display()))?;
    let _ = mirror_hanzod_contribute_policy(&policy, "personal");

    let drained = participation::mine_call(Method::DELETE, None).await.is_ok();
    let hanzod_synced = daemon::node(Method::DELETE, daemon::NODE_CONTRIBUTE, None)
        .await
        .is_ok()
        || daemon::node(
            Method::PUT,
            daemon::NODE_SHARE_POLICY,
            Some(&json!({ "share_scope": "personal" })),
        )
        .await
        .is_ok();
    let device_share_synced = host::sync_device_share_scope(cfg, "personal").await;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "policy": policy,
                "drained_mining": drained,
                "hanzod_synced": hanzod_synced,
                "device_share_synced": device_share_synced,
            }))?
        );
    } else {
        println!(
            "{} contribution disabled & consent revoked (node_id={})",
            "-".dimmed(),
            policy.node_id.cyan()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Local `hanzod` ZAP/HTTP helper
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Blockchain validator participation (`hanzo validate start|stop|status|stake`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidatorStakeEnvelope {
    pub version: u32,
    pub action: String,
    pub node_id: String,
    pub public_key_b64: String,
    #[serde(default = "participation::default_legacy_signature_alg")]
    pub signature_alg: String,
    pub network: String,
    pub chain_id: u64,
    pub amount: String,
    pub commission_bps: u16,
    pub issued_at_unix: i64,
    pub nonce: String,
    pub payload_sha256: String,
    pub signature_b64: String,
}

#[allow(clippy::too_many_arguments)]
fn validator_stake_preimage(
    version: u32,
    action: &str,
    node_id: &str,
    network: &str,
    chain_id: u64,
    amount: &str,
    commission_bps: u16,
    issued_at_unix: i64,
    nonce: &str,
) -> String {
    format!(
        "hanzo-validator-stake-v{version}\n{action}\n{node_id}\n{network}\n{chain_id}\n{amount}\n{commission_bps}\n{issued_at_unix}\n{nonce}"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_validator_stake_mldsa65(
    kp: &host::MlDsa65KeyPair,
    network_name: &str,
    chain_id: u64,
    amount: &str,
    commission_bps: u16,
    issued_at_unix: i64,
    nonce: String,
) -> Result<ValidatorStakeEnvelope> {
    let parsed: f64 = amount.trim().parse().map_err(|_| {
        anyhow!("invalid stake amount {amount:?}: expected positive decimal number")
    })?;
    if !parsed.is_finite() || parsed <= 0.0 {
        bail!("stake amount must be positive (got {amount:?})");
    }
    if commission_bps > 10_000 {
        bail!("commission_bps must be <= 10000 (100%), got {commission_bps}");
    }
    let pub_bytes = kp.public_key_bytes();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let norm_amount = amount.trim().to_string();
    let preimage = validator_stake_preimage(
        1,
        "stake",
        &node_id,
        network_name,
        chain_id,
        &norm_amount,
        commission_bps,
        issued_at_unix,
        &nonce,
    );
    let payload_sha256 = participation::hex_lower(&Sha256::digest(preimage.as_bytes()));
    let sig = kp.sign(payload_sha256.as_bytes())?;
    Ok(ValidatorStakeEnvelope {
        version: 1,
        action: "stake".to_string(),
        node_id,
        public_key_b64,
        signature_alg: host::DEFAULT_SIGNATURE_ALGORITHM.to_string(),
        network: network_name.to_string(),
        chain_id,
        amount: norm_amount,
        commission_bps,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig),
    })
}

#[allow(clippy::too_many_arguments, dead_code)]
pub fn sign_validator_stake(
    kp: &Ed25519KeyPair,
    network_name: &str,
    chain_id: u64,
    amount: &str,
    commission_bps: u16,
    issued_at_unix: i64,
    nonce: String,
) -> Result<ValidatorStakeEnvelope> {
    let parsed: f64 = amount.trim().parse().map_err(|_| {
        anyhow!("invalid stake amount {amount:?}: expected positive decimal number")
    })?;
    if !parsed.is_finite() || parsed <= 0.0 {
        bail!("stake amount must be positive (got {amount:?})");
    }
    if commission_bps > 10_000 {
        bail!("commission_bps must be <= 10000 (100%), got {commission_bps}");
    }
    let pub_bytes = kp.public_key().as_ref();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let norm_amount = amount.trim().to_string();
    let preimage = validator_stake_preimage(
        1,
        "stake",
        &node_id,
        network_name,
        chain_id,
        &norm_amount,
        commission_bps,
        issued_at_unix,
        &nonce,
    );
    let payload_sha256 = participation::hex_lower(&Sha256::digest(preimage.as_bytes()));
    let sig = kp.sign(payload_sha256.as_bytes());
    Ok(ValidatorStakeEnvelope {
        version: 1,
        action: "stake".to_string(),
        node_id,
        public_key_b64,
        signature_alg: host::LEGACY_SIGNATURE_ALGORITHM.to_string(),
        network: network_name.to_string(),
        chain_id,
        amount: norm_amount,
        commission_bps,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig.as_ref()),
    })
}

pub fn verify_validator_stake(env: &ValidatorStakeEnvelope) -> Result<()> {
    if env.version != 1 {
        bail!(
            "unsupported validator stake envelope version {}",
            env.version
        );
    }
    let pub_bytes = B64
        .decode(&env.public_key_b64)
        .context("invalid base64 public_key_b64")?;
    let expected_node_id = host::node_id_for_public_key(&pub_bytes);
    if expected_node_id != env.node_id {
        bail!(
            "validator stake node_id mismatch: claims {}, pubkey hashes to {}",
            env.node_id,
            expected_node_id
        );
    }
    let preimage = validator_stake_preimage(
        env.version,
        &env.action,
        &env.node_id,
        &env.network,
        env.chain_id,
        &env.amount,
        env.commission_bps,
        env.issued_at_unix,
        &env.nonce,
    );
    let expected_sha = participation::hex_lower(&Sha256::digest(preimage.as_bytes()));
    if expected_sha != env.payload_sha256 {
        bail!("validator stake payload_sha256 mismatch (tampered envelope)");
    }
    let sig_bytes = B64
        .decode(&env.signature_b64)
        .context("invalid base64 signature_b64")?;
    host::verify_signature_by_alg(
        &env.signature_alg,
        &pub_bytes,
        env.payload_sha256.as_bytes(),
        &sig_bytes,
    )
    .with_context(|| {
        format!(
            "invalid {} signature on validator stake envelope",
            env.signature_alg
        )
    })
}

pub async fn validate_start(
    cfg: &mut Config,
    network_name: Option<String>,
    commission_bps: u16,
    json_out: bool,
) -> Result<()> {
    if commission_bps > 10_000 {
        bail!("--commission-bps must be <= 10000 (100%)");
    }
    let net = match network_name {
        Some(name) => network::resolve(cfg, &name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };
    if !VALIDATOR_NETWORKS.contains(&net.name.as_str()) {
        bail!(
            "validator participation requires one of: {} (active network is {:?})",
            VALIDATOR_NETWORKS.join(", "),
            net.name
        );
    }
    require_production_validator_admin_owner(cfg, &net.name, false).await?;
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let node_id = kp.node_id();

    let chain_resp = daemon::node(
        Method::PUT,
        "/v1/chain",
        Some(&json!({
            "network": net.name,
            "validator": true,
            "node_id": node_id,
            "signature_alg": host::DEFAULT_SIGNATURE_ALGORITHM,
            "commission_bps": commission_bps,
        })),
    )
    .await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "node_id": node_id,
                "network": net.name,
                "chain_id": net.chain_id,
                "commission_bps": commission_bps,
                "chain": chain_resp,
            }))?
        );
    } else {
        println!(
            "{} validator active on {} (node_id={}, commission={:.2}%)",
            "✓".green(),
            net.name.cyan().bold(),
            node_id.cyan(),
            f64::from(commission_bps) / 100.0
        );
    }
    Ok(())
}

pub async fn validate_stop(json_out: bool) -> Result<()> {
    let resp = daemon::node(Method::DELETE, "/v1/chain", None).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("{} validator stopped", "-".dimmed());
    }
    Ok(())
}

pub async fn validate_status(cfg: &Config, json_out: bool) -> Result<()> {
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let node_id = kp.node_id();
    let net = network::active(cfg);
    let resp = daemon::node(Method::GET, "/v1/chain", None).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "node_id": node_id,
                "active_network": net.name,
                "chain": resp,
            }))?
        );
        return Ok(());
    }

    let enabled = resp["enabled"].as_bool().unwrap_or(false);
    let running = resp["running"].as_bool().unwrap_or(false);
    let mark = if enabled && running {
        "validating".green()
    } else if enabled {
        "stopped".red()
    } else {
        "off".dimmed()
    };
    println!(
        "{} validator node={} network={}",
        mark,
        node_id.cyan(),
        resp["network"].as_str().unwrap_or(&net.name)
    );
    if let Some(h) = resp["height"].as_u64() {
        println!("  height {h}");
    }
    if let Some(p) = resp["peers"].as_u64() {
        println!("  peers  {p}");
    }
    Ok(())
}

pub async fn validate_stake(
    cfg: &mut Config,
    amount: String,
    network_name: Option<String>,
    commission_bps: u16,
    dry_run: bool,
    json_out: bool,
) -> Result<()> {
    let net = match network_name {
        Some(name) => network::resolve(cfg, &name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };
    require_production_validator_admin_owner(cfg, &net.name, dry_run).await?;
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let envelope = sign_validator_stake_mldsa65(
        &kp,
        &net.name,
        net.chain_id,
        &amount,
        commission_bps,
        Utc::now().timestamp(),
        participation::random_nonce(),
    )?;
    verify_validator_stake(&envelope)?;

    if dry_run {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "dry_run": true,
                    "stake": envelope,
                }))?
            );
        } else {
            println!(
                "{} dry-run stake {} on {} (node_id={}, alg={}, commission={:.2}%)",
                "✓".green(),
                envelope.amount.cyan().bold(),
                net.name.cyan(),
                envelope.node_id.cyan(),
                envelope.signature_alg,
                f64::from(envelope.commission_bps) / 100.0
            );
        }
        return Ok(());
    }

    // Prefer local hanzod `/v1/chain/stake`, then configured Pure-PQ ZAP endpoint, then Cloud HTTP API.
    if let Ok(val) = serde_json::to_value(&envelope) {
        if let Ok(resp) = daemon::node(Method::POST, "/v1/chain/stake", Some(&val)).await {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "{} submitted stake {} to local hanzod (node_id={})",
                    "✓".green(),
                    envelope.amount.cyan().bold(),
                    envelope.node_id.cyan()
                );
            }
            return Ok(());
        }
    }

    let (_id, tok) = store::active_token(cfg, paths::DEFAULT_BRAND)
        .await?
        .ok_or_else(|| {
            anyhow!("not signed in and local hanzod is unavailable — run `hanzo auth login` or pass `--dry-run`")
        })?;
    let route = format!("/v1/network/validators/{}/stake", envelope.node_id);
    let out: Value = if let Some(zap_ep) = crate::zap::configured_endpoint_for_network(&net)? {
        let env_val = serde_json::to_value(&envelope)?;
        let reply = crate::zap::send_endpoint_with_org(
            &zap_ep,
            &Method::POST,
            &route,
            &tok.access_token,
            cfg.org.as_deref(),
            Some(&env_val),
        )
        .await
        .with_context(|| format!("ZAP POST {} {route} failed", zap_ep.display_uri()))?;
        if !(200..300).contains(&reply.status) {
            bail!(
                "validator stake refused via ZAP ({}): {}",
                reply.status,
                reply.body
            );
        }
        if reply.body.is_null() {
            json!({ "stake": envelope })
        } else {
            reply.body
        }
    } else {
        let api = net.api.trim_end_matches('/');
        if api.is_empty() {
            bail!(
                "active network {} has no API endpoint and local hanzod is not running",
                net.name
            );
        }
        let url = format!("{api}{route}");
        let client = hanzo_client::shared_http_client();
        let mut req = client
            .post(&url)
            .bearer_auth(&tok.access_token)
            .json(&envelope);
        if let Some(org) = cfg.org.as_deref() {
            req = req.header("X-Org-Id", org);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("validator stake refused ({status}): {text}");
        }
        serde_json::from_str(&text).unwrap_or_else(|_| json!({ "stake": envelope }))
    };
    if json_out {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "{} staked {} on {} (node_id={})",
            "✓".green(),
            envelope.amount.cyan().bold(),
            net.name.cyan(),
            envelope.node_id.cyan()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Metered workload receipts, rewards & payout inspection (`hanzo earnings`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEarningsSummary {
    pub model: String,
    pub receipts: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub compute_ms: u64,
}

pub async fn earnings(
    cfg: &mut Config,
    network_filter: Option<String>,
    limit: usize,
    local_only: bool,
    json_out: bool,
) -> Result<()> {
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let node_id = kp.node_id();
    let net = match network_filter.as_deref() {
        Some(name) => network::resolve(cfg, name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };

    let mut receipts = participation::load_receipts().unwrap_or_default();
    if let Some(ref filter) = network_filter {
        receipts.retain(|r| r.network == *filter);
    }

    let total_receipts = receipts.len();
    let total_input_tokens: u64 = receipts.iter().map(|r| r.input_tokens).sum();
    let total_output_tokens: u64 = receipts.iter().map(|r| r.output_tokens).sum();
    let total_compute_ms: u64 = receipts.iter().map(|r| r.compute_ms).sum();

    let mut by_model_map: BTreeMap<String, ModelEarningsSummary> = BTreeMap::new();
    for r in &receipts {
        let entry = by_model_map
            .entry(r.model.clone())
            .or_insert_with(|| ModelEarningsSummary {
                model: r.model.clone(),
                receipts: 0,
                input_tokens: 0,
                output_tokens: 0,
                compute_ms: 0,
            });
        entry.receipts += 1;
        entry.input_tokens += r.input_tokens;
        entry.output_tokens += r.output_tokens;
        entry.compute_ms += r.compute_ms;
    }
    let by_model: Vec<ModelEarningsSummary> = by_model_map.into_values().collect();
    let recent: Vec<_> = receipts.into_iter().rev().take(limit).collect();

    let mut remote_earnings: Option<Value> = None;
    let mut source = "local";
    if !local_only {
        if let Ok(Some((_id, tok))) = store::active_token(cfg, paths::DEFAULT_BRAND).await {
            let route = format!("/v1/network/mesh/nodes/{node_id}/earnings");
            if let Ok(Some(zap_ep)) = crate::zap::configured_endpoint_for_network(&net) {
                if let Ok(reply) = crate::zap::send_endpoint_with_org(
                    &zap_ep,
                    &Method::GET,
                    &route,
                    &tok.access_token,
                    cfg.org.as_deref(),
                    None,
                )
                .await
                {
                    if (200..300).contains(&reply.status) && !reply.body.is_null() {
                        remote_earnings = Some(reply.body);
                        source = "zap+local";
                    }
                }
            } else {
                let api = net.api.trim_end_matches('/');
                if !api.is_empty() {
                    let url = format!("{api}{route}");
                    let client = reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(5))
                        .build()
                        .unwrap_or_default();
                    let mut req = client.get(&url).bearer_auth(&tok.access_token);
                    if let Some(org) = cfg.org.as_deref() {
                        req = req.header("X-Org-Id", org);
                    }
                    if let Ok(resp) = req.send().await {
                        if resp.status().is_success() {
                            if let Ok(val) = resp.json::<Value>().await {
                                remote_earnings = Some(val);
                                source = "cloud+local";
                            }
                        }
                    }
                }
            }
        }
    }

    let out = json!({
        "node_id": node_id,
        "network": net.name,
        "source": source,
        "local": {
            "total_receipts": total_receipts,
            "total_input_tokens": total_input_tokens,
            "total_output_tokens": total_output_tokens,
            "total_compute_ms": total_compute_ms,
            "by_model": by_model,
            "recent_receipts": recent,
        },
        "cloud": remote_earnings,
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!(
        "{} ({} · source={})",
        "Node Earnings & Metered Workloads".bold(),
        net.name.cyan(),
        source.dimmed()
    );
    println!("  node_id        {}", node_id.cyan().bold());
    println!("  receipts       {}", total_receipts);
    println!(
        "  tokens         {} in / {} out",
        total_input_tokens, total_output_tokens
    );
    println!("  compute_ms     {}", total_compute_ms);
    if let Some(ref cloud) = remote_earnings {
        if let Some(bal) = cloud.get("pending_payout").or_else(|| cloud.get("balance")) {
            println!("  cloud_balance  {}", bal);
        }
        if let Some(paid) = cloud.get("total_paid") {
            println!("  total_paid     {}", paid);
        }
    }
    if !by_model.is_empty() {
        println!("\n  {}", "Per-Model Breakdown".bold());
        for m in &by_model {
            println!(
                "    {:<24} {:>4} receipts  {:>8} in / {:>8} out  {}ms",
                m.model, m.receipts, m.input_tokens, m.output_tokens, m.compute_ms
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Declarative infra convergence (`hanzo reconcile`) & rollback preview
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftItem {
    pub layer: String,
    pub component: String,
    pub desired: String,
    pub actual: String,
    pub action: String,
}

pub fn compute_reconcile_drift(
    state: &project::DesiredState,
    rows: &[lc_client::PsRow],
) -> Vec<DriftItem> {
    let mut drift = Vec::new();
    let find_running = |layer: &str, name_contains: &str| -> bool {
        rows.iter().any(|r| {
            r.layer.eq_ignore_ascii_case(layer)
                && r.component.to_ascii_lowercase().contains(name_contains)
                && r.status.eq_ignore_ascii_case("running")
        })
    };

    let runtime_running = find_running("infrastructure", "vm")
        || find_running("infrastructure", "k3s")
        || find_running("infrastructure", "runtime");
    if state.runtime.desired_running && !runtime_running {
        drift.push(DriftItem {
            layer: "infrastructure".into(),
            component: "runtime".into(),
            desired: "running".into(),
            actual: "stopped".into(),
            action: "start-runtime".into(),
        });
    }

    let cloud_running = find_running("platform", "cloud");
    if state.platform.cloud_enabled && !cloud_running {
        drift.push(DriftItem {
            layer: "platform".into(),
            component: "cloud".into(),
            desired: "running".into(),
            actual: "stopped".into(),
            action: "apply-cloud-blueprint".into(),
        });
    }

    let engine_running = find_running("platform", "engine");
    if state.platform.engine_enabled && !engine_running {
        drift.push(DriftItem {
            layer: "platform".into(),
            component: "engine".into(),
            desired: "running".into(),
            actual: "stopped".into(),
            action: "start-engine".into(),
        });
    }

    for app in state.apps.values() {
        let app_running = rows.iter().any(|r| {
            r.layer.eq_ignore_ascii_case("application")
                && r.component.eq_ignore_ascii_case(&app.name)
                && r.status.eq_ignore_ascii_case("running")
        });
        if app.desired_running && !app_running {
            drift.push(DriftItem {
                layer: "application".into(),
                component: app.name.clone(),
                desired: "running".into(),
                actual: "stopped".into(),
                action: format!("start-app:{}", app.slug),
            });
        }
    }

    drift
}

pub async fn reconcile(
    cfg: &mut Config,
    dry_run: bool,
    native: bool,
    allow_runc: bool,
    json_out: bool,
) -> Result<()> {
    let state = project::load_state().unwrap_or_default();
    let rows = lifecycle::status::build_local_ps_rows()
        .await
        .unwrap_or_default();
    let drift = compute_reconcile_drift(&state, &rows);
    let converged = drift.is_empty();

    let runtime = lifecycle::RuntimeChoice::from_flags(
        native || state.runtime.backend == "native-linux",
        allow_runc,
    );
    if dry_run || converged {
        if runtime.native {
            eprintln!("{}", lifecycle::runtime::RUNC_WARNING);
        }
        let out = json!({
            "dry_run": dry_run,
            "converged": converged,
            "drift_count": drift.len(),
            "drift": drift,
            "desired": {
                "runtime_running": state.runtime.desired_running,
                "cloud_enabled": state.platform.cloud_enabled,
                "engine_enabled": state.platform.engine_enabled,
                "apps": state.apps.len(),
            },
        });
        if json_out {
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else if converged {
            println!(
                "{} infrastructure converged (0 drift items across runtime, platform, and {} app(s))",
                "✓".green(),
                state.apps.len()
            );
        } else {
            println!(
                "{} {} drift item(s) detected (dry-run; re-run without `--dry-run` to converge):",
                "!".yellow().bold(),
                drift.len()
            );
            for d in &drift {
                println!(
                    "  [{}] {}: desired={} actual={} -> {}",
                    d.layer.dimmed(),
                    d.component.cyan(),
                    d.desired.green(),
                    d.actual.red(),
                    d.action
                );
            }
        }
        return Ok(());
    }

    // A cold daemon may choose its own default Linux backend. Let the
    // checked local apply own startup, including native and saved requests.
    let handled_by_hanzod = if !runtime.native && crate::commands::up::managed_vm_active() {
        runtime.authorize(lifecycle::UpMode::CloudOnly)?;
        crate::commands::vm::check_installed_isolation()?;
        matches!(
            lc_client::call_lifecycle(
                Some(cfg),
                Method::POST,
                "reconcile",
                Some(json!({ "native": false })),
                false,
            )
            .await,
            Ok(lc_client::HanzodOutcome::Handled(_))
        )
    } else {
        false
    };
    if !handled_by_hanzod {
        let boot = resources::boot_from_state(&state);
        let mode = if state.platform.engine_enabled && !state.platform.cloud_enabled {
            lifecycle::UpMode::AiOnly
        } else if !state.apps.is_empty() {
            lifecycle::UpMode::Full
        } else {
            lifecycle::UpMode::CloudOnly
        };
        lifecycle::env_up(cfg, boot, mode, None, false, true, runtime, None).await?;
    }

    let post_rows = lifecycle::status::build_local_ps_rows()
        .await
        .unwrap_or_default();
    let remaining = compute_reconcile_drift(&state, &post_rows);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "dry_run": false,
                "handled_by_hanzod": handled_by_hanzod,
                "initial_drift_count": drift.len(),
                "remaining_drift_count": remaining.len(),
                "converged": remaining.is_empty(),
                "remaining_drift": remaining,
            }))?
        );
    } else {
        println!(
            "{} reconciled {} drift item(s) (remaining: {})",
            "✓".green(),
            drift.len(),
            remaining.len()
        );
    }
    Ok(())
}

pub async fn rollback(
    cfg: &mut Config,
    dry_run: bool,
    json_out: bool,
    allow_runc: bool,
) -> Result<()> {
    if !dry_run {
        return lifecycle::env_rollback(cfg, allow_runc).await;
    }
    let path = provision::journal_path()?;
    match provision::rollback_target(&path) {
        Ok(target) => {
            if target.native {
                eprintln!("{}", lifecycle::runtime::RUNC_WARNING);
            }
            let out = json!({
                "dry_run": true,
                "available": true,
                "digest": target.digest(),
                "cloud": target.cloud,
                "mode": target.mode,
                "native": target.native,
                "app": target.app,
            });
            if json_out {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "{} rollback target available: Cloud {} in {} mode ({})",
                    "↺".cyan(),
                    target.cloud,
                    target.mode,
                    target.digest().dimmed()
                );
            }
            Ok(())
        }
        Err(err) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "dry_run": true,
                        "available": false,
                        "reason": err.to_string(),
                    }))?
                );
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unified provenance & gate verification (`hanzo verify`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[allow(clippy::too_many_arguments)]
pub async fn verify(
    cfg: &mut Config,
    file: Option<PathBuf>,
    releases: bool,
    attest: bool,
    offline: bool,
    max_age_secs: i64,
    check_replay: bool,
    json_out: bool,
) -> Result<()> {
    if let Some(receipt_file) = file {
        return participation::proof_verify(receipt_file, max_age_secs, check_replay, json_out);
    }
    if releases {
        if offline {
            bail!("--releases cannot be combined with --offline");
        }
        return doctor::run(cfg, true, false, false, false, json_out).await;
    }
    if attest {
        return up::attest();
    }

    let mut checks: Vec<VerifyCheck> = Vec::new();

    // 1. Machine FIPS 204 ML-DSA-65 identity binding
    match host::machine_mldsa65_key_path().and_then(|p| host::load_or_create_mldsa65_keypair(&p)) {
        Ok(kp) => {
            let pub_bytes = kp.public_key_bytes();
            let nid = kp.node_id();
            let ok = nid.starts_with("node-") && pub_bytes.len() == host::MLDSA65_PUBLIC_KEY_BYTES;
            checks.push(VerifyCheck {
                name: "node_identity".into(),
                passed: ok,
                detail: format!("ML-DSA-65 keypair valid ({nid})"),
            });
        }
        Err(err) => checks.push(VerifyCheck {
            name: "node_identity".into(),
            passed: false,
            detail: format!("identity error: {err}"),
        }),
    }

    // 2. Cryptographic verification of every locally recorded compute receipt
    match participation::load_receipts() {
        Ok(receipts) => {
            let now = Utc::now().timestamp();
            let mut invalid = Vec::new();
            for r in &receipts {
                if let Err(err) = participation::verify_receipt_at(r, now, 0, None) {
                    invalid.push(format!("{}: {err}", r.receipt_id));
                }
            }
            if invalid.is_empty() {
                checks.push(VerifyCheck {
                    name: "receipts_ledger".into(),
                    passed: true,
                    detail: format!("{} receipt(s) cryptographically verified", receipts.len()),
                });
            } else {
                checks.push(VerifyCheck {
                    name: "receipts_ledger".into(),
                    passed: false,
                    detail: format!(
                        "{} invalid receipt(s): {}",
                        invalid.len(),
                        invalid.join("; ")
                    ),
                });
            }
        }
        Err(err) => checks.push(VerifyCheck {
            name: "receipts_ledger".into(),
            passed: false,
            detail: format!("corrupt receipts ledger: {err}"),
        }),
    }

    // 3. Contribution consent policy signature (if configured)
    match load_contribution_policy() {
        Ok(Some(policy)) => match verify_contribution_policy(&policy) {
            Ok(()) => checks.push(VerifyCheck {
                name: "contribution_policy".into(),
                passed: true,
                detail: format!(
                    "signed consent valid (enabled={}, network={})",
                    policy.enabled, policy.network
                ),
            }),
            Err(err) => checks.push(VerifyCheck {
                name: "contribution_policy".into(),
                passed: false,
                detail: err.to_string(),
            }),
        },
        Ok(None) => checks.push(VerifyCheck {
            name: "contribution_policy".into(),
            passed: true,
            detail: "no contribution policy configured (default opt-out)".into(),
        }),
        Err(err) => checks.push(VerifyCheck {
            name: "contribution_policy".into(),
            passed: false,
            detail: err.to_string(),
        }),
    }

    // 4. Lifecycle desired-state schema integrity
    match project::load_state() {
        Ok(state) => checks.push(VerifyCheck {
            name: "lifecycle_state".into(),
            passed: true,
            detail: format!(
                "desired state valid (runtime_desired={}, cloud={}, apps={})",
                state.runtime.desired_running,
                state.platform.cloud_enabled,
                state.apps.len()
            ),
        }),
        Err(err) => checks.push(VerifyCheck {
            name: "lifecycle_state".into(),
            passed: false,
            detail: format!("invalid lifecycle desired state: {err}"),
        }),
    }

    let all_passed = checks.iter().all(|c| c.passed);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": all_passed,
                "offline": offline,
                "checks": checks,
            }))?
        );
    } else {
        println!("{}", "Hanzo Provenance & Integrity Verification".bold());
        for c in &checks {
            let badge = if c.passed {
                "PASS".green().bold()
            } else {
                "FAIL".red().bold()
            };
            println!("  {} {:<22} {}", badge, c.name, c.detail);
        }
    }

    if !all_passed {
        bail!("one or more verification checks failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_keypair(dir: &std::path::Path) -> Ed25519KeyPair {
        host::load_or_create_keypair(&dir.join("source-key.ed25519")).unwrap()
    }

    #[test]
    fn contribution_policy_signs_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let kp = temp_keypair(dir.path());
        let mut policy = sign_contribution_policy(
            &kp,
            "mainnet",
            true,
            true,
            vec!["cpu".into(), "inference".into()],
            Some(4),
            Some(16),
            Some(60),
            Some(8.0),
            Some("off-peak".into()),
            1_700_000_000,
            "nonce-contrib-1".into(),
        );
        verify_contribution_policy(&policy).expect("valid policy verifies");

        policy.max_gpu_percent = Some(100);
        assert!(
            verify_contribution_policy(&policy).is_err(),
            "tampered GPU limit must fail verification"
        );
    }

    #[test]
    fn contribution_bounds_validation_rejects_out_of_range() {
        assert!(validate_contribution_bounds(Some(0), None, None, None).is_err());
        assert!(validate_contribution_bounds(None, Some(0), None, None).is_err());
        assert!(validate_contribution_bounds(None, None, Some(0), None).is_err());
        assert!(validate_contribution_bounds(None, None, Some(101), None).is_err());
        assert!(validate_contribution_bounds(None, None, None, Some(0.0)).is_err());
        assert!(validate_contribution_bounds(None, None, None, Some(24.5)).is_err());
        assert!(validate_contribution_bounds(Some(4), Some(16), Some(80), Some(12.0)).is_ok());
    }

    #[test]
    fn validator_stake_envelope_signs_validates_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let kp = temp_keypair(dir.path());

        assert!(
            sign_validator_stake(&kp, "mainnet", 36963, "0", 500, 1_700_000_000, "n1".into())
                .is_err()
        );
        assert!(
            sign_validator_stake(&kp, "mainnet", 36963, "-5", 500, 1_700_000_000, "n2".into())
                .is_err()
        );
        assert!(sign_validator_stake(
            &kp,
            "mainnet",
            36963,
            "100",
            10_001,
            1_700_000_000,
            "n3".into()
        )
        .is_err());

        let mut env = sign_validator_stake(
            &kp,
            "mainnet",
            36963,
            "2500.5",
            500,
            1_700_000_000,
            "nonce-stake-1".into(),
        )
        .expect("valid stake signs");
        verify_validator_stake(&env).expect("fresh stake verifies");

        env.amount = "999999".into();
        assert!(
            verify_validator_stake(&env).is_err(),
            "tampered stake amount must fail verification"
        );
    }

    #[test]
    fn compute_reconcile_drift_detects_missing_runtime_and_cloud() {
        let mut state = project::DesiredState::default();
        state.runtime.desired_running = true;
        state.platform.cloud_enabled = true;
        state.platform.engine_enabled = false;

        let drift = compute_reconcile_drift(&state, &[]);
        assert_eq!(drift.len(), 2);
        assert_eq!(drift[0].component, "runtime");
        assert_eq!(drift[1].component, "cloud");

        let running_rows = vec![
            lc_client::PsRow {
                component: "hanzo-vm".into(),
                layer: "infrastructure".into(),
                status: "Running".into(),
                detail: String::new(),
                namespace: None,
                endpoint: None,
            },
            lc_client::PsRow {
                component: "cloud".into(),
                layer: "platform".into(),
                status: "Running".into(),
                detail: String::new(),
                namespace: Some("hanzo".into()),
                endpoint: Some("http://127.0.0.1:36930".into()),
            },
        ];
        assert!(compute_reconcile_drift(&state, &running_rows).is_empty());
    }

    #[test]
    fn zen8_beta_cli_parsing_supports_direct_and_subcommand_forms() {
        use crate::{Cli, CloudCommands, Commands, ContributeCommands};
        use clap::Parser;

        // 1. Direct `hanzo cloud contribute --zen8-beta --stake 1000 --consent`
        let cli = Cli::try_parse_from([
            "hanzo",
            "cloud",
            "contribute",
            "--zen8-beta",
            "--stake",
            "1000",
            "--consent",
        ])
        .expect("parse direct --zen8-beta");
        match cli.command {
            Some(Commands::Cloud {
                command:
                    Some(CloudCommands::Contribute {
                        zen8_beta,
                        stake,
                        status,
                        consent,
                        command,
                        ..
                    }),
            }) => {
                assert!(zen8_beta);
                assert_eq!(stake, Some(1000.0));
                assert!(!status);
                assert!(consent);
                assert!(command.is_none());
            }
            _ => panic!("unexpected parsed command for direct --zen8-beta"),
        }

        // 2. Direct status `hanzo cloud contribute --status --zen8-beta --stake 5000`
        let cli_status = Cli::try_parse_from([
            "hanzo",
            "cloud",
            "contribute",
            "--status",
            "--zen8-beta",
            "--stake",
            "5000",
        ])
        .expect("parse --status --zen8-beta");
        match cli_status.command {
            Some(Commands::Cloud {
                command:
                    Some(CloudCommands::Contribute {
                        zen8_beta,
                        stake,
                        status,
                        command,
                        ..
                    }),
            }) => {
                assert!(zen8_beta);
                assert!(status);
                assert_eq!(stake, Some(5000.0));
                assert!(command.is_none());
            }
            _ => panic!("unexpected parsed command for --status --zen8-beta"),
        }

        // 3. Subcommand `hanzo cloud contribute enable --consent --zen8-beta --stake 2500`
        let cli_enable = Cli::try_parse_from([
            "hanzo",
            "cloud",
            "contribute",
            "enable",
            "--consent",
            "--zen8-beta",
            "--stake",
            "2500",
        ])
        .expect("parse enable --zen8-beta");
        match cli_enable.command {
            Some(Commands::Cloud {
                command:
                    Some(CloudCommands::Contribute {
                        command:
                            Some(ContributeCommands::Enable {
                                zen8_beta,
                                stake,
                                consent,
                                ..
                            }),
                        ..
                    }),
            }) => {
                assert!(zen8_beta);
                assert!(consent);
                assert_eq!(stake, Some(2500.0));
            }
            _ => panic!("unexpected parsed command for enable --zen8-beta"),
        }

        // 4. Flat top-level `hanzo contribute status`
        let cli_flat_status = Cli::try_parse_from(["hanzo", "contribute", "status", "--json"])
            .expect("parse flat status");
        match cli_flat_status.command {
            Some(Commands::Contribute {
                command: Some(ContributeCommands::Status { json, .. }),
                ..
            }) => {
                assert!(json);
            }
            _ => panic!("unexpected parsed command for flat `hanzo contribute status`"),
        }

        // 5. Flat top-level `hanzo contribute --zen8-beta --stake 1000 --consent`
        let cli_flat_enable = Cli::try_parse_from([
            "hanzo",
            "contribute",
            "--zen8-beta",
            "--stake",
            "1000",
            "--consent",
        ])
        .expect("parse flat contribute");
        match cli_flat_enable.command {
            Some(Commands::Contribute {
                zen8_beta,
                stake,
                consent,
                command,
                ..
            }) => {
                assert!(zen8_beta);
                assert_eq!(stake, Some(1000.0));
                assert!(consent);
                assert!(command.is_none());
            }
            _ => panic!("unexpected parsed command for flat `hanzo contribute`"),
        }

        // 6. Direct top-level `hanzo contribute --consent --stake 1000` (without explicit --zen8-beta)
        let cli_flat_consent =
            Cli::try_parse_from(["hanzo", "contribute", "--consent", "--stake", "1000"])
                .expect("parse flat contribute --consent --stake");
        match cli_flat_consent.command {
            Some(Commands::Contribute {
                zen8_beta,
                stake,
                consent,
                command,
                ..
            }) => {
                assert!(!zen8_beta);
                assert_eq!(stake, Some(1000.0));
                assert!(consent);
                assert!(command.is_none());
            }
            _ => panic!("unexpected parsed command for `hanzo contribute --consent --stake`"),
        }

        // 7. Top-level `hanzo contribute start` / `hanzo contribute stop` aliases parse cleanly
        match Cli::try_parse_from([
            "hanzo",
            "contribute",
            "start",
            "--zen8-beta",
            "--consent",
            "--stake",
            "500",
        ])
        .expect("parse `hanzo contribute start`")
        .command
        {
            Some(Commands::Contribute {
                command:
                    Some(ContributeCommands::Enable {
                        zen8_beta,
                        consent,
                        stake,
                        ..
                    }),
                ..
            }) => {
                assert!(zen8_beta);
                assert!(consent);
                assert_eq!(stake, Some(500.0));
            }
            _ => panic!("expected ContributeCommands::Enable for `hanzo contribute start`"),
        }
        match Cli::try_parse_from(["hanzo", "contribute", "stop", "--json"])
            .expect("parse `hanzo contribute stop`")
            .command
        {
            Some(Commands::Contribute {
                command: Some(ContributeCommands::Disable { json }),
                ..
            }) => assert!(json),
            _ => panic!("expected ContributeCommands::Disable for `hanzo contribute stop`"),
        }

        // 8. `hanzo link --contribute` and `hanzo link --stake` are no longer accepted on `link`
        assert!(
            Cli::try_parse_from(["hanzo", "link", "--contribute"]).is_err(),
            "`hanzo link --contribute` must be rejected; contribute is its own top-level command"
        );
        assert!(
            Cli::try_parse_from(["hanzo", "link", "--name", "dgx", "--contribute", "--stake", "1000"])
                .is_err(),
            "`hanzo link --contribute --stake` must be rejected"
        );
        assert!(
            Cli::try_parse_from(["hanzo", "link", "--stake", "1000"]).is_err(),
            "`hanzo link --stake` must be rejected"
        );
    }

    #[test]
    fn contribution_policy_backwards_compatible_deserialization_and_verification() {
        let dir = tempfile::tempdir().unwrap();
        let kp = temp_keypair(dir.path());
        let legacy_signed = sign_contribution_policy(
            &kp,
            "mainnet",
            true,
            true,
            vec!["cpu".into(), "metal".into()],
            Some(8),
            Some(32),
            Some(80),
            Some(12.0),
            Some("nightly".into()),
            1_760_000_000,
            "legacy-nonce-1".into(),
        );

        // Simulate an older `contribution.json` on disk without ANY Zen 8 fields.
        let legacy_json = serde_json::json!({
            "version": legacy_signed.version,
            "node_id": legacy_signed.node_id,
            "public_key_b64": legacy_signed.public_key_b64,
            "network": legacy_signed.network,
            "enabled": legacy_signed.enabled,
            "consent_granted": legacy_signed.consent_granted,
            "execution_classes": legacy_signed.execution_classes,
            "max_cpu_cores": legacy_signed.max_cpu_cores,
            "max_memory_gb": legacy_signed.max_memory_gb,
            "max_gpu_percent": legacy_signed.max_gpu_percent,
            "hours_per_day": legacy_signed.hours_per_day,
            "schedule": legacy_signed.schedule,
            "issued_at_unix": legacy_signed.issued_at_unix,
            "nonce": legacy_signed.nonce,
            "payload_sha256": legacy_signed.payload_sha256,
            "signature_b64": legacy_signed.signature_b64,
        });

        let parsed: ContributionPolicy =
            serde_json::from_value(legacy_json).expect("legacy contribution.json deserializes");
        assert!(!parsed.zen8_beta_opt_in);
        assert_eq!(parsed.min_availability_pct, None);
        assert_eq!(parsed.qualification_hours, None);
        assert_eq!(parsed.committed_epoch_hours, None);
        assert!(!parsed.when_idle_only);
        assert_eq!(parsed.stake_amount, None);
        verify_contribution_policy(&parsed)
            .expect("legacy signed policy must still verify cleanly");
    }

    #[test]
    fn zen8_beta_signed_policy_roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let kp = temp_keypair(dir.path());
        let policy = sign_contribution_policy_with_zen8(
            &kp,
            "mainnet",
            true,
            true,
            vec!["cpu".into(), "metal".into(), ZEN8_EXECUTION_CLASS.into()],
            None,
            None,
            None,
            None,
            None,
            Zen8ContributionOptions::zen8_beta(Some(1000.0)),
            1_798_000_000,
            "zen8-nonce-1".into(),
        );

        assert!(policy.zen8_beta_opt_in);
        assert_eq!(policy.min_availability_pct, Some(99.0));
        assert_eq!(policy.qualification_hours, Some(24));
        assert_eq!(policy.committed_epoch_hours, Some(24));
        assert!(policy.when_idle_only);
        assert_eq!(policy.stake_amount, Some(1000.0));

        // JSON roundtrip + cryptographic signature verification.
        let encoded = serde_json::to_string(&policy).expect("serialize policy");
        let mut decoded: ContributionPolicy =
            serde_json::from_str(&encoded).expect("deserialize policy");
        assert_eq!(decoded, policy);
        verify_contribution_policy(&decoded).expect("zen8 policy verifies after JSON roundtrip");

        // Tampering with Zen 8 fields must break verification.
        decoded.min_availability_pct = Some(95.0);
        assert!(
            verify_contribution_policy(&decoded).is_err(),
            "tampered min_availability_pct must fail verification"
        );
        decoded.min_availability_pct = Some(99.0);
        decoded.when_idle_only = false;
        assert!(
            verify_contribution_policy(&decoded).is_err(),
            "tampered when_idle_only must fail verification"
        );

        let summary = format_zen8_beta_summary(Some(1000.0));
        assert!(summary.contains("Stage 1 (0h -> 24h)"));
        assert!(summary.contains("Stage 2 (24h -> 48h)"));
        assert!(summary.contains("Stake-for-SI preview"));
    }

    #[test]
    fn zen8_stake_for_si_formula_parity_with_cloud() {
        // Whale with 0 compute => 0 SI.
        assert_eq!(compute_zen8_si_weight(0.0, 1.0, 10_000_000.0), 0.0);
        assert_eq!(compute_zen8_si_weight(-1.0, 1.0, 10_000_000.0), 0.0);

        // Availability <= 0.99 => 0 SI even with real compute + huge stake.
        assert_eq!(compute_zen8_si_weight(50.0, 0.99, 1_000_000.0), 0.0);
        assert_eq!(compute_zen8_si_weight(50.0, 0.985, 1_000_000.0), 0.0);

        // Exact 6-decimal parity with hanzo/cloud ComputeSIWeight & cohort_scheduler.py:
        assert!((compute_zen8_si_weight(10.0, 1.0, 0.0) - 11.0).abs() < 1e-6);
        let m1k = zen8_stake_multiplier(1000.0);
        assert!((m1k - 0.173287).abs() < 1e-6);
        assert!((compute_zen8_si_weight(10.0, 1.0, 1000.0) - 12.906157).abs() < 1e-5);

        // Concave sub-linearity: m(10_000) < 10 * m(1_000)
        let m10k = zen8_stake_multiplier(10_000.0);
        assert!(m10k > m1k && m10k < 10.0 * m1k);

        // Hard cap at +150% (2.5x): 10 * 1.10 * 2.50 = 27.5
        assert_eq!(zen8_stake_multiplier(1e12), ZEN8_MAX_STAKE_MULTIPLIER);
        assert!((compute_zen8_si_weight(10.0, 1.0, 1e12) - 27.5).abs() < 1e-6);
    }

    #[test]
    fn mldsa65_contribution_and_validator_stake_envelopes_verify_and_reject_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let kp = host::load_or_create_mldsa65_keypair(&dir.path().join("source-key.mldsa65"))
            .unwrap();

        let mut policy = sign_contribution_policy_mldsa65_with_zen8(
            &kp,
            "mainnet",
            true,
            true,
            vec!["cpu".into(), ZEN8_EXECUTION_CLASS.into()],
            Some(8),
            Some(32),
            Some(80),
            Some(24.0),
            Some("always".into()),
            Zen8ContributionOptions::zen8_beta(Some(1000.0)),
            1_798_000_000,
            "pq-contrib-1".into(),
        )
        .unwrap();
        assert_eq!(policy.signature_alg, host::DEFAULT_SIGNATURE_ALGORITHM);
        verify_contribution_policy(&policy).expect("ML-DSA-65 contribution policy verifies");
        policy.max_gpu_percent = Some(99);
        assert!(verify_contribution_policy(&policy).is_err());

        let mut stake = sign_validator_stake_mldsa65(
            &kp,
            "mainnet",
            36963,
            "5000.0",
            250,
            1_798_000_000,
            "pq-stake-1".into(),
        )
        .unwrap();
        assert_eq!(stake.signature_alg, host::DEFAULT_SIGNATURE_ALGORITHM);
        verify_validator_stake(&stake).expect("ML-DSA-65 validator stake verifies");
        stake.signature_alg = host::LEGACY_SIGNATURE_ALGORITHM.to_string();
        assert!(verify_validator_stake(&stake).is_err());
        stake.signature_alg = host::DEFAULT_SIGNATURE_ALGORITHM.to_string();
        stake.commission_bps = 100;
        assert!(verify_validator_stake(&stake).is_err());
    }

    static VALIDATOR_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn production_validator_guard_enforces_admin_owner_and_preserves_local_mode() {
        use crate::iam::identity::{
            testjwt::{claims_jwt, jwt},
            Identity,
        };

        let admin_owner_tok = claims_jwt(r#"{"owner":"admin","name":"z","sub":"u-1","isAdmin":true}"#);
        let admin_owner_id = Identity::from_access_token(&admin_owner_tok).unwrap();

        let admin_global_tok =
            claims_jwt(r#"{"owner":"admin","name":"z","sub":"u-1","isGlobalAdmin":true}"#);
        let admin_global_id = Identity::from_access_token(&admin_global_tok).unwrap();

        let admin_roles_owner_tok =
            claims_jwt(r#"{"owner":"admin","name":"z","sub":"u-1","roles":["owner"]}"#);
        let admin_roles_owner_id = Identity::from_access_token(&admin_roles_owner_tok).unwrap();

        let admin_snake_owner_tok =
            claims_jwt(r#"{"owner":"admin","name":"z","sub":"u-1","is_owner":true}"#);
        let admin_snake_owner_id = Identity::from_access_token(&admin_snake_owner_tok).unwrap();

        let admin_role_super_tok =
            claims_jwt(r#"{"owner":"admin","name":"z","sub":"u-1","role":"super_admin"}"#);
        let admin_role_super_id = Identity::from_access_token(&admin_role_super_tok).unwrap();

        // Fail-closed cases inside `admin` org:
        let admin_minimal_tok = jwt("admin", "z");
        let admin_minimal_id = Identity::from_access_token(&admin_minimal_tok).unwrap();

        let admin_empty_roles_tok =
            claims_jwt(r#"{"owner":"admin","name":"member","sub":"u-2","roles":[]}"#);
        let admin_empty_roles_id = Identity::from_access_token(&admin_empty_roles_tok).unwrap();

        let admin_app_tok = claims_jwt(
            r#"{"owner":"admin","name":"bot","type":"application","sub":"app:admin/bot","isAdmin":true}"#,
        );
        let admin_app_id = Identity::from_access_token(&admin_app_tok).unwrap();

        let admin_app_type_only_tok =
            claims_jwt(r#"{"owner":"admin","name":"bot","type":"application","sub":"u-bot","roles":["owner"]}"#);
        let admin_app_type_only_id = Identity::from_access_token(&admin_app_type_only_tok).unwrap();

        let admin_member_tok = claims_jwt(
            r#"{"owner":"admin","name":"viewer","sub":"u-2","isAdmin":false,"roles":["member"]}"#,
        );
        let admin_member_id = Identity::from_access_token(&admin_member_tok).unwrap();

        let admin_negative_bool_tok = claims_jwt(
            r#"{"owner":"admin","name":"viewer","sub":"u-2","is_admin":false,"roles":["owner"]}"#,
        );
        let admin_negative_bool_id = Identity::from_access_token(&admin_negative_bool_tok).unwrap();

        let hanzo_member_tok = claims_jwt(r#"{"owner":"hanzo","name":"alice","sub":"u-3","isAdmin":false}"#);
        let hanzo_member_id = Identity::from_access_token(&hanzo_member_tok).unwrap();

        let hanzo_admin_tok = claims_jwt(r#"{"owner":"hanzo","name":"lead","sub":"u-4","isAdmin":true}"#);
        let hanzo_admin_id = Identity::from_access_token(&hanzo_admin_tok).unwrap();

        for net in ["mainnet", "testnet", "devnet"] {
            // Unauthenticated callers fail closed.
            let err = check_production_validator_authority(net, false, false, None, None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "{net} unauth: {err}"
            );

            // Non-admin org callers (even org admins in `hanzo`) fail closed.
            let err = check_production_validator_authority(
                net,
                false,
                false,
                Some("hanzo"),
                Some((&hanzo_member_id, &hanzo_member_tok)),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "{net} hanzo member: {err}"
            );

            let err = check_production_validator_authority(
                net,
                false,
                false,
                None,
                Some((&hanzo_admin_id, &hanzo_admin_tok)),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "{net} hanzo admin: {err}"
            );

            // `admin`-org OAuth application tokens (even with isAdmin/roles) fail closed.
            for (label, id, tok) in [
                ("admin app", &admin_app_id, &admin_app_tok),
                ("admin app type only", &admin_app_type_only_id, &admin_app_type_only_tok),
                ("admin empty roles", &admin_empty_roles_id, &admin_empty_roles_tok),
                ("admin no role/admin claims", &admin_minimal_id, &admin_minimal_tok),
                ("admin member", &admin_member_id, &admin_member_tok),
                ("admin negative bool", &admin_negative_bool_id, &admin_negative_bool_tok),
            ] {
                let err = check_production_validator_authority(
                    net,
                    false,
                    false,
                    Some("admin"),
                    Some((id, tok)),
                )
                .unwrap_err()
                .to_string();
                assert!(
                    err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                    "{net} {label}: {err}"
                );
            }

            // Admin owner targeting a non-admin org via `--as hanzo` fails closed.
            let err = check_production_validator_authority(
                net,
                false,
                false,
                Some("hanzo"),
                Some((&admin_owner_id, &admin_owner_tok)),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "{net} --as hanzo: {err}"
            );

            // `admin` org owners with positive admin/owner claim evidence are admitted.
            for (label, org, id, tok) in [
                ("isAdmin", None, &admin_owner_id, &admin_owner_tok),
                ("isGlobalAdmin", Some("admin"), &admin_global_id, &admin_global_tok),
                ("roles:[owner]", Some("admin"), &admin_roles_owner_id, &admin_roles_owner_tok),
                ("is_owner", Some("admin"), &admin_snake_owner_id, &admin_snake_owner_tok),
                ("role:super_admin", Some("admin"), &admin_role_super_id, &admin_role_super_tok),
            ] {
                check_production_validator_authority(net, false, false, org, Some((id, tok)))
                    .unwrap_or_else(|e| panic!("{net} admin owner ({label}) should be allowed: {e}"));
            }

            // `--dry-run` and hermetic local test override remain allowed.
            check_production_validator_authority(net, true, false, None, None)
                .expect("dry_run bypasses production validator gate");
            check_production_validator_authority(net, false, true, None, None)
                .expect("local test override bypasses production validator gate");
        }

        // Local/dev sandbox validation remains unaffected when explicitly using local-only mode.
        assert!(!is_production_validator_network("local"));
        check_production_validator_authority("local", false, false, None, None)
            .expect("local sandbox validation works without admin session");
        check_production_validator_authority(
            "local",
            false,
            false,
            Some("hanzo"),
            Some((&hanzo_member_id, &hanzo_member_tok)),
        )
        .expect("local sandbox validation works for non-admin member");
    }

    #[tokio::test]
    async fn release_validator_guard_ignores_env_override_even_when_set() {
        use crate::iam::identity::{testjwt::claims_jwt, Identity};

        struct RestoreEnv(Option<String>);
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                match &self.0 {
                    Some(v) => std::env::set_var(TEST_ALLOW_LOCAL_VALIDATOR_ENV, v),
                    None => std::env::remove_var(TEST_ALLOW_LOCAL_VALIDATOR_ENV),
                }
            }
        }

        let _lock = VALIDATOR_ENV_LOCK.lock().await;
        let _restore = RestoreEnv(std::env::var(TEST_ALLOW_LOCAL_VALIDATOR_ENV).ok());
        std::env::set_var(TEST_ALLOW_LOCAL_VALIDATOR_ENV, "1");

        // Under #[cfg(test)], the test-only helper observes the env var,
        // while the release-build helper unconditionally evaluates to `false`.
        assert!(local_validator_test_override());
        assert!(!release_local_validator_override());

        let hanzo_admin_tok =
            claims_jwt(r#"{"owner":"hanzo","name":"lead","sub":"u-4","isAdmin":true}"#);
        let hanzo_admin_id = Identity::from_access_token(&hanzo_admin_tok).unwrap();

        for net in ["mainnet", "testnet", "devnet"] {
            let err = check_production_validator_authority(
                net,
                false,
                release_local_validator_override(),
                None,
                None,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "{net} release override unauth must fail closed even with env=1: {err}"
            );

            let err = check_production_validator_authority(
                net,
                false,
                release_local_validator_override(),
                Some("hanzo"),
                Some((&hanzo_admin_id, &hanzo_admin_tok)),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "{net} release override hanzo admin must fail closed even with env=1: {err}"
            );
        }
    }

    #[tokio::test]
    async fn validate_start_and_stake_fail_closed_for_unauthenticated_production_networks() {
        let _lock = VALIDATOR_ENV_LOCK.lock().await;
        for net in ["mainnet", "testnet", "devnet"] {
            let mut cfg = Config::default();
            cfg.org = Some("hanzo".to_string());

            let start_err = validate_start(&mut cfg, Some(net.to_string()), 500, true)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                start_err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "validate_start({net}) must fail closed: {start_err}"
            );

            let stake_err = validate_stake(
                &mut cfg,
                "100".to_string(),
                Some(net.to_string()),
                500,
                false,
                true,
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(
                stake_err.contains(PRODUCTION_VALIDATOR_DENIED_MSG),
                "validate_stake({net}) must fail closed: {stake_err}"
            );
        }

        // Dry-run stake on mainnet still succeeds without admin session.
        let mut cfg = Config::default();
        validate_stake(
            &mut cfg,
            "100".to_string(),
            Some("mainnet".to_string()),
            500,
            true,
            true,
        )
        .await
        .expect("dry-run validate_stake succeeds without admin credentials");

        // Local sandbox dry-run stake succeeds without admin credentials.
        validate_stake(
            &mut cfg,
            "100".to_string(),
            Some("local".to_string()),
            500,
            true,
            true,
        )
        .await
        .expect("local validate_stake succeeds without admin credentials");
    }
}
