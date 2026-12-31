//! Decentralized cloud participation, mining, and cryptographic receipts.
//!
//! Unifies the Genesis CLI participation lifecycle around the machine's single
//! persistent ML-DSA-65 machine key (`commands::machines::host::machine_mldsa65_key_path`):
//! - `hanzo network discover` — local hardware/accelerator/runtime capability probe
//! - `hanzo network join` / `hanzo network leave` — signed ML-DSA-65 admission & revocation
//!   against `/v1/network/mesh/nodes/{nodeId}` (defaulting to the `hanzo` org OSS/free-tier
//!   community mesh: `trustTier=community`, `workloadTier=oss-free`)
//! - `hanzo mine <start|stop|status>` — AI workload mining via `hanzod` `/v1/node/mine`
//! - `hanzo proof <generate|verify|receipts>` — ML-DSA-65-signed metered compute
//!   receipts with canonical SHA-256 preimage, freshness window, and replay ledger.

use crate::commands::machines::host;
use crate::commands::network;
use crate::config::Config;
use crate::iam::{paths, store};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use colored::*;
use hanzo_client::Method;
use rand::RngCore;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

const RECEIPT_VERSION: u32 = 1;
const MAX_FUTURE_SKEW_SECS: i64 = 60;
const MAX_FAILURE_DOMAIN_LEN: usize = 128;

pub const COMMUNITY_MESH_ORG: &str = "hanzo";
pub const COMMUNITY_TRUST_TIER: &str = "community";
pub const OSS_FREE_WORKLOAD_TIER: &str = "oss-free";

const HIP1473_EXECUTION_CLASSES: [&str; 6] = [
    "browser-wasm-webgpu",
    "mobile",
    "desktop",
    "server",
    "gpu",
    "trusted-enterprise",
];

pub(crate) fn default_legacy_signature_alg() -> String {
    host::LEGACY_SIGNATURE_ALGORITHM.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeCapabilities {
    pub node_id: String,
    pub public_key_b64: String,
    #[serde(default = "default_legacy_signature_alg")]
    pub signature_alg: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub execution_classes: Vec<String>,
    pub hanzod_socket_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionEnvelope {
    pub action: String,
    pub node_id: String,
    pub public_key_b64: String,
    #[serde(default = "default_legacy_signature_alg")]
    pub signature_alg: String,
    pub network: String,
    pub network_id: u64,
    pub chain_id: u64,
    pub execution_classes: Vec<String>,
    pub available_hours_per_day: Option<f64>,
    pub issued_at_unix: i64,
    pub nonce: String,
    pub payload_sha256: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParticipationRecord {
    pub node_id: String,
    pub network: String,
    pub network_id: u64,
    pub chain_id: u64,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub workload_tier: String,
    pub execution_classes: Vec<String>,
    pub joined_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComputeReceipt {
    pub version: u32,
    pub receipt_id: String,
    pub node_id: String,
    pub public_key_b64: String,
    #[serde(default = "default_legacy_signature_alg")]
    pub signature_alg: String,
    pub network: String,
    pub workload_id: String,
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub compute_ms: u64,
    pub issued_at_unix: i64,
    pub nonce: String,
    pub payload_sha256: String,
    pub signature_b64: String,
}

pub(crate) fn data_dir() -> Result<PathBuf> {
    crate::commands::host::data_dir()
}

pub(crate) fn participation_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("participation.json"))
}

pub(crate) fn receipts_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("receipts.jsonl"))
}

pub(crate) fn replay_ledger_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("receipt-nonces.json"))
}

pub(crate) fn load_receipts() -> Result<Vec<ComputeReceipt>> {
    let log_path = receipts_path()?;
    let mut items = Vec::new();
    if log_path.is_file() {
        let content = std::fs::read_to_string(&log_path)
            .with_context(|| format!("reading receipts ledger {}", log_path.display()))?;
        for line in content.lines().filter(|l| !l.trim().is_empty()) {
            let r: ComputeReceipt = serde_json::from_str(line)
                .with_context(|| format!("parsing receipt line in {}", log_path.display()))?;
            items.push(r);
        }
    }
    Ok(items)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn random_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex_lower(&bytes)
}

fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "localhost".to_string())
}

fn has_hardware_vulkan_summary(summary: &str) -> bool {
    summary.lines().any(|line| {
        line.contains("PHYSICAL_DEVICE_TYPE_DISCRETE_GPU")
            || line.contains("PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU")
    })
}

fn has_rocm() -> bool {
    std::path::Path::new("/dev/kfd").exists()
        && (which::which("rocm-smi").is_ok()
            || which::which("rocminfo").is_ok()
            || std::path::Path::new("/opt/rocm").exists())
}

fn has_vulkan() -> bool {
    if which::which("vulkaninfo").is_err() {
        return false;
    }
    std::process::Command::new("vulkaninfo")
        .arg("--summary")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| has_hardware_vulkan_summary(&String::from_utf8_lossy(&o.stdout)))
}

fn detect_execution_classes_with(
    has_metal: bool,
    has_cuda: bool,
    has_rocm_gpu: bool,
    has_vulkan_gpu: bool,
    extra: &[String],
) -> Vec<String> {
    let mut classes = vec!["cpu".to_string()];
    for (present, name) in [
        (has_metal, "metal"),
        (has_cuda, "cuda"),
        (has_rocm_gpu, "rocm"),
        (has_vulkan_gpu, "vulkan"),
    ] {
        if present {
            classes.push(name.to_string());
        }
    }
    for c in extra {
        let norm = c.trim().to_ascii_lowercase();
        if !norm.is_empty() && !classes.contains(&norm) {
            classes.push(norm);
        }
    }
    classes
}

fn detect_execution_classes(extra: &[String]) -> Vec<String> {
    let has_metal = cfg!(all(target_os = "macos", target_arch = "aarch64"));
    let has_cuda = which::which("nvidia-smi").is_ok();
    detect_execution_classes_with(has_metal, has_cuda, has_rocm(), has_vulkan(), extra)
}

fn discover_capabilities_from_pubkey(
    pub_bytes: &[u8],
    signature_alg: &str,
    extra_classes: &[String],
) -> NodeCapabilities {
    let node_id = host::node_id_for_public_key(pub_bytes);
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    #[cfg(unix)]
    let hanzod_socket_present = crate::commands::host::zap_socket()
        .map(|s| std::os::unix::net::UnixStream::connect(&s).is_ok())
        .unwrap_or(false);
    #[cfg(not(unix))]
    let hanzod_socket_present = false;

    NodeCapabilities {
        node_id,
        public_key_b64: B64.encode(pub_bytes),
        signature_alg: signature_alg.to_string(),
        hostname: local_hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_cores,
        execution_classes: detect_execution_classes(extra_classes),
        hanzod_socket_present,
    }
}

pub fn discover_capabilities_with_mldsa65(
    kp: &host::MlDsa65KeyPair,
    extra_classes: &[String],
) -> NodeCapabilities {
    discover_capabilities_from_pubkey(
        kp.public_key_bytes(),
        host::DEFAULT_SIGNATURE_ALGORITHM,
        extra_classes,
    )
}

#[allow(dead_code)]
pub fn discover_capabilities_with_key(
    kp: &Ed25519KeyPair,
    extra_classes: &[String],
) -> NodeCapabilities {
    discover_capabilities_from_pubkey(
        kp.public_key().as_ref(),
        host::LEGACY_SIGNATURE_ALGORITHM,
        extra_classes,
    )
}

pub fn discover(json_out: bool) -> Result<()> {
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let caps = discover_capabilities_with_mldsa65(&kp, &[]);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&caps)?);
        return Ok(());
    }
    println!("{}", "Node Identity & Capabilities".bold());
    println!("  node_id   {}", caps.node_id.cyan().bold());
    println!("  sig_alg   {}", caps.signature_alg.green());
    println!("  pubkey    {}", caps.public_key_b64.dimmed());
    println!("  host      {} ({}/{})", caps.hostname, caps.os, caps.arch);
    println!("  cpu_cores {}", caps.cpu_cores);
    println!("  classes   {}", caps.execution_classes.join(", "));
    println!(
        "  hanzod    {}",
        if caps.hanzod_socket_present {
            "socket present".green().to_string()
        } else {
            "not running".dimmed().to_string()
        }
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn sign_admission_mldsa65(
    kp: &host::MlDsa65KeyPair,
    action: &str,
    network_name: &str,
    network_id: u64,
    chain_id: u64,
    execution_classes: Vec<String>,
    available_hours_per_day: Option<f64>,
    issued_at_unix: i64,
    nonce: String,
) -> Result<AdmissionEnvelope> {
    let pub_bytes = kp.public_key_bytes();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let preimage = format!(
        "hanzo-admission-v1\n{action}\n{node_id}\n{network_name}\n{network_id}\n{chain_id}\n{}\n{}\n{issued_at_unix}\n{nonce}",
        execution_classes.join(","),
        available_hours_per_day
            .map(|h| format!("{h:.2}"))
            .unwrap_or_default()
    );
    let digest = Sha256::digest(preimage.as_bytes());
    let payload_sha256 = hex_lower(&digest);
    let sig = kp.sign(payload_sha256.as_bytes())?;
    Ok(AdmissionEnvelope {
        action: action.to_string(),
        node_id,
        public_key_b64,
        signature_alg: host::DEFAULT_SIGNATURE_ALGORITHM.to_string(),
        network: network_name.to_string(),
        network_id,
        chain_id,
        execution_classes,
        available_hours_per_day,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig),
    })
}

#[allow(clippy::too_many_arguments, dead_code)]
pub fn sign_admission(
    kp: &Ed25519KeyPair,
    action: &str,
    network_name: &str,
    network_id: u64,
    chain_id: u64,
    execution_classes: Vec<String>,
    available_hours_per_day: Option<f64>,
    issued_at_unix: i64,
    nonce: String,
) -> AdmissionEnvelope {
    let pub_bytes = kp.public_key().as_ref();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let preimage = format!(
        "hanzo-admission-v1\n{action}\n{node_id}\n{network_name}\n{network_id}\n{chain_id}\n{}\n{}\n{issued_at_unix}\n{nonce}",
        execution_classes.join(","),
        available_hours_per_day
            .map(|h| format!("{h:.2}"))
            .unwrap_or_default()
    );
    let digest = Sha256::digest(preimage.as_bytes());
    let payload_sha256 = hex_lower(&digest);
    let sig = kp.sign(payload_sha256.as_bytes());
    AdmissionEnvelope {
        action: action.to_string(),
        node_id,
        public_key_b64,
        signature_alg: host::LEGACY_SIGNATURE_ALGORITHM.to_string(),
        network: network_name.to_string(),
        network_id,
        chain_id,
        execution_classes,
        available_hours_per_day,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig.as_ref()),
    }
}

pub fn verify_admission(env: &AdmissionEnvelope) -> Result<()> {
    let pub_bytes = B64
        .decode(&env.public_key_b64)
        .context("invalid base64 public_key_b64")?;
    let expected_node_id = host::node_id_for_public_key(&pub_bytes);
    if expected_node_id != env.node_id {
        bail!(
            "node_id mismatch: envelope claims {}, public key hashes to {}",
            env.node_id,
            expected_node_id
        );
    }
    let preimage = format!(
        "hanzo-admission-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        env.action,
        env.node_id,
        env.network,
        env.network_id,
        env.chain_id,
        env.execution_classes.join(","),
        env.available_hours_per_day
            .map(|h| format!("{h:.2}"))
            .unwrap_or_default(),
        env.issued_at_unix,
        env.nonce
    );
    let expected_sha = hex_lower(&Sha256::digest(preimage.as_bytes()));
    if expected_sha != env.payload_sha256 {
        bail!("admission payload_sha256 mismatch (tampered envelope)");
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
            "invalid {} signature on admission envelope",
            env.signature_alg
        )
    })
}

/// Normalize hardware/user-supplied classes to canonical HIP-1473 execution classes
/// (`desktop`, `server`, `gpu`, etc.) accepted by `PUT /v1/network/mesh/nodes/:nodeId`.
pub fn normalize_mesh_execution_classes(raw_classes: &[String], os: &str) -> Vec<String> {
    let default_host_class = if matches!(os, "macos" | "windows") {
        "desktop"
    } else {
        "server"
    };
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |cls: &str| {
        if !out.iter().any(|existing| existing == cls) {
            out.push(cls.to_string());
        }
    };
    for raw in raw_classes {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        if HIP1473_EXECUTION_CLASSES.contains(&norm.as_str()) {
            push_unique(&norm);
        } else if norm == "cpu" {
            push_unique(default_host_class);
        } else if matches!(
            norm.as_str(),
            "cuda" | "metal" | "rocm" | "vulkan" | "inference" | "zen8-evo"
        ) {
            push_unique("gpu");
        }
    }
    if out.is_empty() {
        out.push(default_host_class.to_string());
    }
    out
}

fn sanitize_domain_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/') {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches(['-', '/']).to_string()
}

/// Derive a non-empty HIP-1473 `failureDomain` (1..=128 chars) from an optional
/// explicit domain, region, and hostname so `PUT /v1/network/mesh/nodes/:nodeId`
/// succeeds out of the box.
pub fn derive_failure_domain(
    hostname: &str,
    explicit_domain: Option<&str>,
    region: Option<&str>,
) -> String {
    let truncate = |s: String| -> String {
        if s.len() <= MAX_FAILURE_DOMAIN_LEN {
            s
        } else {
            s[..MAX_FAILURE_DOMAIN_LEN]
                .trim_end_matches(['-', '/'])
                .to_string()
        }
    };
    if let Some(domain) = explicit_domain
        .map(sanitize_domain_segment)
        .filter(|s| !s.is_empty())
    {
        return truncate(domain);
    }
    let host_slug = {
        let cleaned = sanitize_domain_segment(hostname).replace('/', "-");
        if cleaned.is_empty() {
            "localhost".to_string()
        } else {
            cleaned
        }
    };
    if let Some(reg) = region
        .map(sanitize_domain_segment)
        .filter(|s| !s.is_empty())
    {
        return truncate(format!("{reg}/{host_slug}"));
    }
    truncate(format!("host/{host_slug}"))
}

fn local_failure_domain(hostname: &str) -> String {
    let explicit = std::env::var("HANZO_FAILURE_DOMAIN").ok();
    let region = std::env::var("HANZO_REGION")
        .ok()
        .or_else(|| std::env::var("CLOUD_REGION").ok());
    derive_failure_domain(hostname, explicit.as_deref(), region.as_deref())
}

/// Resolve the target organization for `hanzo cloud join`, defaulting to the
/// `hanzo` community OSS/free-tier org when `--as` / `cfg.org` is unset.
pub fn resolve_join_org(cfg_org: Option<&str>) -> String {
    cfg_org
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(COMMUNITY_MESH_ORG)
        .to_string()
}

/// Resolve the target organization for `hanzo cloud leave`:
/// explicit `--as` / `cfg.org` takes precedence, then the org recorded in local
/// `participation.json` from `join`, falling back to [`resolve_join_org`] (`"hanzo"`).
pub fn resolve_leave_org(cfg_org: Option<&str>, recorded_org: Option<&str>) -> String {
    if let Some(org) = cfg_org.map(str::trim).filter(|s| !s.is_empty()) {
        return org.to_string();
    }
    resolve_join_org(recorded_org)
}

fn read_recorded_join_org(path: &Path) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let rec: ParticipationRecord = serde_json::from_str(&raw).ok()?;
    let org = rec.org.trim();
    (!org.is_empty()).then(|| org.to_string())
}

/// Build the `PUT /v1/network/mesh/nodes/:nodeId` payload with normalized HIP-1473
/// execution classes, derived `failureDomain`, OSS/free-tier community defaults,
/// and the signed ML-DSA-65 admission envelope.
pub fn build_join_payload(
    caps: &NodeCapabilities,
    envelope: &AdmissionEnvelope,
    failure_domain: &str,
    hours_per_day: Option<f64>,
) -> Value {
    let mut body = json!({
        "displayName": caps.hostname,
        "platform": format!("{}/{}", caps.os, caps.arch),
        "failureDomain": failure_domain,
        "executionClasses": envelope.execution_classes,
        "trustTier": COMMUNITY_TRUST_TIER,
        "workloadTier": OSS_FREE_WORKLOAD_TIER,
        "status": "online",
        "publicKey": envelope.public_key_b64,
        "signatureAlg": envelope.signature_alg,
        "admission": envelope,
    });
    if let Some(h) = hours_per_day {
        body["availableHoursPerDay"] = json!(h);
    }
    body
}

fn format_join_refusal(via: &str, status: u16, target_org: &str, detail: &str) -> anyhow::Error {
    if status == 403 {
        anyhow!(
            "network admission refused{via} (403) for org '{target_org}' (tier={OSS_FREE_WORKLOAD_TIER}): {detail}\n\
             hint: join the '{COMMUNITY_MESH_ORG}' org at https://hanzo.ai and sign in with `hanzo --as {COMMUNITY_MESH_ORG} auth login` to run an OSS/free-tier compute node (production `hanzod` nodes require `admin` org owner authority)"
        )
    } else {
        anyhow!("network admission refused{via} ({status}): {detail}")
    }
}

pub async fn join(
    cfg: &mut Config,
    network_name: Option<String>,
    classes: Vec<String>,
    hours_per_day: Option<f64>,
    dry_run: bool,
    json_out: bool,
) -> Result<()> {
    let net = match network_name {
        Some(name) => network::resolve(cfg, &name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };
    let target_org = resolve_join_org(cfg.org.as_deref());
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let caps = discover_capabilities_with_mldsa65(&kp, &classes);
    let mesh_classes = normalize_mesh_execution_classes(&caps.execution_classes, &caps.os);
    let failure_domain = local_failure_domain(&caps.hostname);
    let envelope = sign_admission_mldsa65(
        &kp,
        "join",
        &net.name,
        net.network_id,
        net.chain_id,
        mesh_classes.clone(),
        hours_per_day,
        Utc::now().timestamp(),
        random_nonce(),
    )?;
    verify_admission(&envelope)?;
    let body = build_join_payload(&caps, &envelope, &failure_domain, hours_per_day);

    if dry_run {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "dry_run": true,
                    "org": target_org,
                    "trustTier": COMMUNITY_TRUST_TIER,
                    "workloadTier": OSS_FREE_WORKLOAD_TIER,
                    "failureDomain": failure_domain,
                    "capabilities": caps,
                    "admission": envelope,
                    "payload": body,
                }))?
            );
        } else {
            println!(
                "{} dry-run join for {} on {} (org={}, tier={}, domain={}, node_id={}, alg={}, classes={})",
                "✓".green(),
                caps.hostname,
                net.name.cyan().bold(),
                target_org.cyan(),
                OSS_FREE_WORKLOAD_TIER.green(),
                failure_domain,
                envelope.node_id.cyan(),
                envelope.signature_alg,
                envelope.execution_classes.join(",")
            );
        }
        return Ok(());
    }

    let (_id, tok) = store::active_token(cfg, paths::DEFAULT_BRAND)
        .await?
        .ok_or_else(|| {
            anyhow!("not signed in — run `hanzo auth login` first (or pass `--dry-run`)")
        })?;

    let route = format!("/v1/network/mesh/nodes/{}", envelope.node_id);

    if let Some(zap_ep) = crate::zap::configured_endpoint_for_network(&net)? {
        let reply = crate::zap::send_endpoint_with_org(
            &zap_ep,
            &Method::PUT,
            &route,
            &tok.access_token,
            Some(target_org.as_str()),
            Some(&body),
        )
        .await
        .with_context(|| format!("ZAP PUT {} {route} failed", zap_ep.display_uri()))?;
        if !(200..300).contains(&reply.status) {
            return Err(format_join_refusal(
                " via ZAP",
                reply.status,
                &target_org,
                &reply.body.to_string(),
            ));
        }
    } else {
        let api = net.api.trim_end_matches('/');
        if api.is_empty() {
            bail!("active network {} has no API endpoint", net.name);
        }
        let url = format!("{api}{route}");
        let client = reqwest::Client::new();
        let req = client
            .put(&url)
            .bearer_auth(&tok.access_token)
            .header("X-Org-Id", &target_org)
            .json(&body);
        let resp = req
            .send()
            .await
            .with_context(|| format!("PUT {url} failed"))?;
        let status = resp.status();
        let resp_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format_join_refusal(
                "",
                status.as_u16(),
                &target_org,
                &resp_text,
            ));
        }
    }

    let record = ParticipationRecord {
        node_id: envelope.node_id.clone(),
        network: net.name.clone(),
        network_id: net.network_id,
        chain_id: net.chain_id,
        org: target_org.clone(),
        workload_tier: OSS_FREE_WORKLOAD_TIER.to_string(),
        execution_classes: mesh_classes,
        joined_at: Utc::now().to_rfc3339(),
    };
    let rec_path = participation_path()?;
    std::fs::write(&rec_path, serde_json::to_vec_pretty(&record)?)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!(
            "{} joined {} as {} (org={}, tier={}, domain={}, classes: {})",
            "✓".green(),
            net.name.cyan().bold(),
            record.node_id.cyan(),
            target_org.cyan(),
            OSS_FREE_WORKLOAD_TIER.green(),
            failure_domain,
            record.execution_classes.join(", ")
        );
    }
    Ok(())
}

pub async fn leave(
    cfg: &mut Config,
    network_name: Option<String>,
    drain: bool,
    revoke_key: bool,
    json_out: bool,
) -> Result<()> {
    let net = match network_name {
        Some(name) => network::resolve(cfg, &name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let node_id = kp.node_id();

    let mut drained = false;
    if drain {
        // Gracefully drain active mining workloads on local hanzod if running.
        if mine_call(Method::DELETE, None).await.is_ok() {
            drained = true;
        }
    }

    let rec_path = participation_path()?;
    let recorded_org = read_recorded_join_org(&rec_path);
    let target_org = resolve_leave_org(cfg.org.as_deref(), recorded_org.as_deref());

    let mut remote_revoked = false;
    let route = format!("/v1/network/mesh/nodes/{node_id}");
    if let Some((_id, tok)) = store::active_token(cfg, paths::DEFAULT_BRAND).await? {
        if let Some(zap_ep) = crate::zap::configured_endpoint_for_network(&net)? {
            let reply = crate::zap::send_endpoint_with_org(
                &zap_ep,
                &Method::DELETE,
                &route,
                &tok.access_token,
                Some(target_org.as_str()),
                None,
            )
            .await
            .with_context(|| format!("ZAP DELETE {} {route} failed", zap_ep.display_uri()))?;
            if (200..300).contains(&reply.status) || reply.status == 404 {
                remote_revoked = true;
            } else {
                bail!(
                    "network leave refused via ZAP ({}): {}",
                    reply.status,
                    reply.body
                );
            }
        } else {
            let api = net.api.trim_end_matches('/');
            if !api.is_empty() {
                let url = format!("{api}{route}");
                let client = reqwest::Client::new();
                let resp = client
                    .delete(&url)
                    .bearer_auth(&tok.access_token)
                    .header("X-Org-Id", &target_org)
                    .send()
                    .await
                    .with_context(|| format!("DELETE {url} failed"))?;
                let status = resp.status();
                if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
                    remote_revoked = true;
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    bail!("network leave refused ({status}): {body}");
                }
            }
        }
    }

    if rec_path.exists() {
        let _ = std::fs::remove_file(&rec_path);
    }
    if revoke_key && key_path.exists() {
        std::fs::remove_file(&key_path)
            .with_context(|| format!("revoking device key {}", key_path.display()))?;
    }

    let out = json!({
        "node_id": node_id,
        "network": net.name,
        "org": target_org,
        "drained": drained,
        "remote_revoked": remote_revoked,
        "key_revoked": revoke_key,
    });
    if json_out {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "{} left {} (node_id={}, org={}, drained={}, key_revoked={})",
            "✓".green(),
            net.name.cyan().bold(),
            node_id.cyan(),
            target_org.cyan(),
            drained,
            revoke_key
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Mining client (`hanzo mine start|stop|status`) — client of `hanzod` /v1/node/mine
// ---------------------------------------------------------------------------

pub(crate) async fn mine_call(method: Method, body: Option<&Value>) -> Result<Value> {
    crate::commands::daemon::node(method, crate::commands::daemon::NODE_MINE, body).await
}

pub async fn mine_start(
    cfg: &Config,
    model: Option<String>,
    network_name: Option<String>,
    max_concurrency: u32,
    json_out: bool,
) -> Result<()> {
    let net = match network_name {
        Some(name) => network::resolve(cfg, &name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let caps = discover_capabilities_with_mldsa65(&kp, &["inference".to_string()]);
    let mut payload = json!({
        "node_id": caps.node_id,
        "public_key": caps.public_key_b64,
        "signature_alg": caps.signature_alg,
        "network": net.name,
        "model": model,
        "max_concurrency": max_concurrency,
        "execution_classes": caps.execution_classes,
    });
    if let Ok(Some(policy)) = crate::commands::genesis::load_contribution_policy() {
        if policy.enabled {
            payload["contribution_limits"] = json!({
                "max_cpu_cores": policy.max_cpu_cores,
                "max_memory_gb": policy.max_memory_gb,
                "max_gpu_percent": policy.max_gpu_percent,
                "hours_per_day": policy.hours_per_day,
                "schedule": policy.schedule,
            });
        }
    }
    let resp = mine_call(Method::PUT, Some(&payload)).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!(
            "{} mining active on {} (node_id={})",
            "✓".green(),
            net.name.cyan().bold(),
            caps.node_id.cyan()
        );
    }
    Ok(())
}

pub async fn mine_stop(json_out: bool) -> Result<()> {
    let resp = mine_call(Method::DELETE, None).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("{} mining stopped", "-".dimmed());
    }
    Ok(())
}

pub async fn mine_status(json_out: bool) -> Result<()> {
    let resp = mine_call(Method::GET, None).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }
    let active = resp["active"]
        .as_bool()
        .or_else(|| {
            resp.pointer("/sync/compute_mining")
                .and_then(Value::as_bool)
        })
        .unwrap_or(false);
    let mark = if active {
        "mining".green()
    } else {
        "idle".dimmed()
    };
    println!(
        "{} node={} network={}",
        mark,
        resp["node_id"].as_str().unwrap_or("?"),
        resp["network"].as_str().unwrap_or("?")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Cryptographic metered compute receipts & replay-protected verification
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn receipt_preimage(
    version: u32,
    node_id: &str,
    network: &str,
    workload_id: &str,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    compute_ms: u64,
    issued_at_unix: i64,
    nonce: &str,
) -> String {
    format!(
        "hanzo-receipt-v{version}\n{node_id}\n{network}\n{workload_id}\n{model}\n{input_tokens}\n{output_tokens}\n{compute_ms}\n{issued_at_unix}\n{nonce}"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn create_signed_receipt_mldsa65(
    kp: &host::MlDsa65KeyPair,
    network: &str,
    workload_id: &str,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    compute_ms: u64,
    issued_at_unix: i64,
    nonce: String,
) -> Result<ComputeReceipt> {
    let pub_bytes = kp.public_key_bytes();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let preimage = receipt_preimage(
        RECEIPT_VERSION,
        &node_id,
        network,
        workload_id,
        model,
        input_tokens,
        output_tokens,
        compute_ms,
        issued_at_unix,
        &nonce,
    );
    let payload_sha256 = hex_lower(&Sha256::digest(preimage.as_bytes()));
    let receipt_id = format!("rcpt-{}", &payload_sha256[..16]);
    let sig = kp.sign(payload_sha256.as_bytes())?;
    Ok(ComputeReceipt {
        version: RECEIPT_VERSION,
        receipt_id,
        node_id,
        public_key_b64,
        signature_alg: host::DEFAULT_SIGNATURE_ALGORITHM.to_string(),
        network: network.to_string(),
        workload_id: workload_id.to_string(),
        model: model.to_string(),
        input_tokens,
        output_tokens,
        compute_ms,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig),
    })
}

#[allow(clippy::too_many_arguments, dead_code)]
pub fn create_signed_receipt(
    kp: &Ed25519KeyPair,
    network: &str,
    workload_id: &str,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    compute_ms: u64,
    issued_at_unix: i64,
    nonce: String,
) -> ComputeReceipt {
    let pub_bytes = kp.public_key().as_ref();
    let node_id = host::node_id_for_public_key(pub_bytes);
    let public_key_b64 = B64.encode(pub_bytes);
    let preimage = receipt_preimage(
        RECEIPT_VERSION,
        &node_id,
        network,
        workload_id,
        model,
        input_tokens,
        output_tokens,
        compute_ms,
        issued_at_unix,
        &nonce,
    );
    let payload_sha256 = hex_lower(&Sha256::digest(preimage.as_bytes()));
    let receipt_id = format!("rcpt-{}", &payload_sha256[..16]);
    let sig = kp.sign(payload_sha256.as_bytes());
    ComputeReceipt {
        version: RECEIPT_VERSION,
        receipt_id,
        node_id,
        public_key_b64,
        signature_alg: host::LEGACY_SIGNATURE_ALGORITHM.to_string(),
        network: network.to_string(),
        workload_id: workload_id.to_string(),
        model: model.to_string(),
        input_tokens,
        output_tokens,
        compute_ms,
        issued_at_unix,
        nonce,
        payload_sha256,
        signature_b64: B64.encode(sig.as_ref()),
    }
}

/// A receipt that failed verification: forged, tampered, stale, or replayed.
///
/// It is the verifier's verdict on its input, not a fault in the CLI, so it is
/// never filed to Sentinel as a `CommandError` (telemetry::should_capture_error).
/// `hanzo prove verify` still exits non-zero with this message.
#[derive(Debug)]
pub struct ReceiptRejected(pub String);

impl std::fmt::Display for ReceiptRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ReceiptRejected {}

/// Fail verification with a [`ReceiptRejected`] verdict.
macro_rules! reject {
    ($($arg:tt)*) => {
        return Err(ReceiptRejected(format!($($arg)*)).into())
    };
}

pub fn verify_receipt_at(
    receipt: &ComputeReceipt,
    now_unix: i64,
    max_age_secs: i64,
    replay_ledger: Option<&Path>,
) -> Result<()> {
    if receipt.version != RECEIPT_VERSION {
        bail!("unsupported receipt version {}", receipt.version);
    }
    let pub_bytes = B64
        .decode(&receipt.public_key_b64)
        .context("invalid base64 public_key_b64")?;
    let expected_node_id = host::node_id_for_public_key(&pub_bytes);
    if expected_node_id != receipt.node_id {
        reject!(
            "fraud check failed: node_id {} does not match public key fingerprint {}",
            receipt.node_id,
            expected_node_id
        );
    }
    let preimage = receipt_preimage(
        receipt.version,
        &receipt.node_id,
        &receipt.network,
        &receipt.workload_id,
        &receipt.model,
        receipt.input_tokens,
        receipt.output_tokens,
        receipt.compute_ms,
        receipt.issued_at_unix,
        &receipt.nonce,
    );
    let expected_sha = hex_lower(&Sha256::digest(preimage.as_bytes()));
    if expected_sha != receipt.payload_sha256 {
        reject!("fraud check failed: payload_sha256 mismatch (receipt tampered)");
    }
    let expected_id = format!("rcpt-{}", &expected_sha[..16]);
    if expected_id != receipt.receipt_id {
        reject!("fraud check failed: receipt_id does not match payload digest");
    }
    let sig_bytes = B64
        .decode(&receipt.signature_b64)
        .context("invalid base64 signature_b64")?;
    host::verify_signature_by_alg(
        &receipt.signature_alg,
        &pub_bytes,
        receipt.payload_sha256.as_bytes(),
        &sig_bytes,
    )
    .map_err(|e| anyhow::Error::from(ReceiptRejected(format!("fraud check failed: {e}"))))?;

    if receipt.issued_at_unix > now_unix + MAX_FUTURE_SKEW_SECS {
        reject!(
            "freshness check failed: receipt timestamp {} is too far in the future (now={})",
            receipt.issued_at_unix,
            now_unix
        );
    }
    if max_age_secs > 0 && now_unix - receipt.issued_at_unix > max_age_secs {
        reject!(
            "freshness check failed: receipt expired ({}s old, max {}s)",
            now_unix - receipt.issued_at_unix,
            max_age_secs
        );
    }

    if let Some(ledger_path) = replay_ledger {
        let _guard = crate::config::Lock::acquire(ledger_path)?;
        let mut seen: HashSet<String> = if ledger_path.is_file() {
            let raw = std::fs::read_to_string(ledger_path)
                .with_context(|| format!("reading replay ledger {}", ledger_path.display()))?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            HashSet::new()
        };
        let replay_key = format!("{}:{}", receipt.node_id, receipt.nonce);
        if !seen.insert(replay_key) {
            reject!(
                "replay check failed: nonce {} already verified for node {}",
                receipt.nonce,
                receipt.node_id
            );
        }
        if let Some(parent) = ledger_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(ledger_path, serde_json::to_vec_pretty(&seen)?)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn proof_generate(
    cfg: &Config,
    workload_id: String,
    model: String,
    input_tokens: u64,
    output_tokens: u64,
    compute_ms: u64,
    network_name: Option<String>,
    out_file: Option<PathBuf>,
    json_out: bool,
) -> Result<()> {
    let net = match network_name {
        Some(name) => network::resolve(cfg, &name)
            .ok_or_else(|| anyhow!("unknown network {name:?}. Run `hanzo network list`."))?,
        None => network::active(cfg),
    };
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let receipt = create_signed_receipt_mldsa65(
        &kp,
        &net.name,
        &workload_id,
        &model,
        input_tokens,
        output_tokens,
        compute_ms,
        Utc::now().timestamp(),
        random_nonce(),
    )?;

    if let Some(path) = out_file {
        std::fs::write(&path, serde_json::to_vec_pretty(&receipt)?)
            .with_context(|| format!("writing receipt to {}", path.display()))?;
    }

    let log_path = receipts_path()?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    writeln!(f, "{}", serde_json::to_string(&receipt)?)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        println!(
            "{} receipt {} signed by {} ({} in / {} out tokens, {}ms)",
            "✓".green(),
            receipt.receipt_id.cyan().bold(),
            receipt.node_id.cyan(),
            receipt.input_tokens,
            receipt.output_tokens,
            receipt.compute_ms
        );
    }
    Ok(())
}

pub fn proof_verify(
    file: PathBuf,
    max_age_secs: i64,
    check_replay: bool,
    json_out: bool,
) -> Result<()> {
    let raw = std::fs::read_to_string(&file)
        .with_context(|| format!("reading receipt file {}", file.display()))?;
    let receipt: ComputeReceipt =
        serde_json::from_str(&raw).context("parsing compute receipt JSON")?;
    let ledger = if check_replay {
        Some(replay_ledger_path()?)
    } else {
        None
    };
    verify_receipt_at(
        &receipt,
        Utc::now().timestamp(),
        max_age_secs,
        ledger.as_deref(),
    )?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": true,
                "receipt_id": receipt.receipt_id,
                "node_id": receipt.node_id,
                "network": receipt.network,
                "replay_checked": check_replay,
            }))?
        );
    } else {
        println!(
            "{} verified receipt {} (node={}, model={}, tokens={}+{})",
            "✓".green(),
            receipt.receipt_id.cyan().bold(),
            receipt.node_id.cyan(),
            receipt.model,
            receipt.input_tokens,
            receipt.output_tokens
        );
    }
    Ok(())
}

pub fn proof_receipts(limit: usize, json_out: bool) -> Result<()> {
    let log_path = receipts_path()?;
    let mut items: Vec<ComputeReceipt> = Vec::new();
    if log_path.is_file() {
        let content = std::fs::read_to_string(&log_path)?;
        for line in content.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(r) = serde_json::from_str::<ComputeReceipt>(line) {
                items.push(r);
            }
        }
    }
    let total_input: u64 = items.iter().map(|r| r.input_tokens).sum();
    let total_output: u64 = items.iter().map(|r| r.output_tokens).sum();
    let total_ms: u64 = items.iter().map(|r| r.compute_ms).sum();
    let total_count = items.len();
    let shown: Vec<ComputeReceipt> = items.into_iter().rev().take(limit).collect();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "total_receipts": total_count,
                "total_input_tokens": total_input,
                "total_output_tokens": total_output,
                "total_compute_ms": total_ms,
                "receipts": shown,
            }))?
        );
        return Ok(());
    }

    println!(
        "{} ({} total | {} in / {} out tokens | {}ms compute)",
        "Metered Compute Receipts".bold(),
        total_count,
        total_input,
        total_output,
        total_ms
    );
    for r in shown {
        println!(
            "  {} {} model={} tokens={}+{} {}ms",
            r.receipt_id.cyan(),
            r.network.dimmed(),
            r.model,
            r.input_tokens,
            r.output_tokens,
            r.compute_ms
        );
    }
    Ok(())
}

pub fn proof_status(json_out: bool) -> Result<()> {
    let key_path = host::machine_mldsa65_key_path()?;
    let kp = host::load_or_create_mldsa65_keypair(&key_path)?;
    let caps = discover_capabilities_with_mldsa65(&kp, &[]);
    let items = load_receipts().unwrap_or_default();
    let total_input: u64 = items.iter().map(|r| r.input_tokens).sum();
    let total_output: u64 = items.iter().map(|r| r.output_tokens).sum();
    let total_ms: u64 = items.iter().map(|r| r.compute_ms).sum();
    let latest_receipt_id = items.last().map(|r| r.receipt_id.clone());
    let latest_issued_at = items.last().map(|r| r.issued_at_unix);

    let ledger_path = replay_ledger_path()?;
    let verified_nonces: usize = if ledger_path.is_file() {
        std::fs::read_to_string(&ledger_path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashSet<String>>(&s).ok())
            .map(|set| set.len())
            .unwrap_or(0)
    } else {
        0
    };

    let out = json!({
        "node_id": caps.node_id,
        "public_key_b64": caps.public_key_b64,
        "receipt_version": RECEIPT_VERSION,
        "total_receipts": items.len(),
        "verified_nonces": verified_nonces,
        "total_input_tokens": total_input,
        "total_output_tokens": total_output,
        "total_compute_ms": total_ms,
        "latest_receipt_id": latest_receipt_id,
        "latest_issued_at_unix": latest_issued_at,
        "hanzod_socket_present": caps.hanzod_socket_present,
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!("{}", "Verifiable Workload Proof Status".bold());
    println!("  node_id          {}", caps.node_id.cyan().bold());
    println!("  receipts         {}", items.len());
    println!("  verified_nonces  {}", verified_nonces);
    println!(
        "  tokens           {} in / {} out",
        total_input, total_output
    );
    println!("  compute_ms       {}", total_ms);
    if let Some(id) = latest_receipt_id {
        println!("  latest_receipt   {}", id.cyan());
    }
    println!(
        "  hanzod           {}",
        if caps.hanzod_socket_present {
            "socket present".green().to_string()
        } else {
            "not running".dimmed().to_string()
        }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_keypair(dir: &Path) -> Ed25519KeyPair {
        host::load_or_create_keypair(&dir.join("source-key.ed25519")).unwrap()
    }

    #[test]
    fn admission_envelope_signs_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let kp = temp_keypair(dir.path());
        let mut env = sign_admission(
            &kp,
            "join",
            "mainnet",
            36963,
            36963,
            vec!["cpu".into(), "inference".into()],
            Some(12.0),
            1_700_000_000,
            "nonce-1".into(),
        );
        verify_admission(&env).expect("fresh admission envelope verifies");

        env.network = "devnet".into();
        assert!(
            verify_admission(&env).is_err(),
            "tampered network must fail verification"
        );
    }

    #[test]
    fn compute_receipt_verifies_and_blocks_fraud_replay_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let kp = temp_keypair(dir.path());
        let ledger = dir.path().join("nonces.json");
        let now = 1_700_000_100;

        let receipt = create_signed_receipt(
            &kp,
            "mainnet",
            "wl-42",
            "zen-4",
            120,
            380,
            450,
            now - 10,
            "unique-nonce-abc".into(),
        );

        // 1. Valid verification records nonce in replay ledger
        verify_receipt_at(&receipt, now, 300, Some(&ledger)).expect("valid receipt passes");

        // 2. Replay of identical receipt is rejected
        let replay_err = verify_receipt_at(&receipt, now, 300, Some(&ledger)).unwrap_err();
        assert!(
            replay_err.to_string().contains("replay check failed"),
            "unexpected error: {replay_err}"
        );

        // 3. Tampered output_tokens is rejected
        let mut tampered = receipt.clone();
        tampered.output_tokens = 999_999;
        assert!(verify_receipt_at(&tampered, now, 300, None).is_err());

        // 4. Forged node_id mismatch is rejected
        let mut forged = receipt.clone();
        forged.node_id = "node-0000000000000000".into();
        assert!(verify_receipt_at(&forged, now, 300, None).is_err());

        // 5. Expired receipt is rejected
        assert!(verify_receipt_at(&receipt, now + 600, 300, None).is_err());

        // 6. Future-skewed receipt is rejected
        assert!(verify_receipt_at(&receipt, now - 200, 300, None).is_err());
    }

    #[test]
    fn capability_discovery_uses_stable_node_id() {
        let dir = tempfile::tempdir().unwrap();
        let kp = temp_keypair(dir.path());
        let caps1 = discover_capabilities_with_key(&kp, &["inference".into()]);
        let caps2 = discover_capabilities_with_key(&kp, &["inference".into()]);
        assert_eq!(caps1.node_id, caps2.node_id);
        assert!(caps1.node_id.starts_with("node-"));
        assert!(caps1.execution_classes.contains(&"cpu".to_string()));
        assert!(caps1.execution_classes.contains(&"inference".to_string()));
    }

    #[test]
    fn detect_execution_classes_canonical_names_and_order() {
        assert_eq!(
            detect_execution_classes_with(
                false,
                false,
                true,
                true,
                &["inference".into(), "rocm".into()]
            ),
            vec!["cpu", "rocm", "vulkan", "inference"]
        );
        assert_eq!(
            detect_execution_classes_with(true, true, false, false, &["metal".into()]),
            vec!["cpu", "metal", "cuda"]
        );
        assert!(detect_execution_classes_with(true, true, true, true, &[])
            .iter()
            .all(|c| !c.starts_with("gpu-")));
    }

    #[test]
    fn vulkan_summary_filters_llvmpipe_and_accepts_hardware_gpus() {
        let cpu_only = "\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU\n\tdeviceName = llvmpipe\n";
        assert!(!has_hardware_vulkan_summary(cpu_only));

        let evo_apu = "\tdeviceType = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU\n\tdeviceName = AMD Radeon 8060S Graphics (RADV STRIX_HALO)\n\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU\n";
        assert!(has_hardware_vulkan_summary(evo_apu));

        let discrete = "\tdeviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU\n\tdeviceName = RTX\n";
        assert!(has_hardware_vulkan_summary(discrete));
    }

    #[test]
    fn mldsa65_admission_and_receipt_roundtrip_and_reject_tamper_or_downgrade() {
        let dir = tempfile::tempdir().unwrap();
        let kp =
            host::load_or_create_mldsa65_keypair(&dir.path().join("source-key.mldsa65")).unwrap();
        assert_eq!(kp.public_key_bytes().len(), host::MLDSA65_PUBLIC_KEY_BYTES);

        let mut env = sign_admission_mldsa65(
            &kp,
            "join",
            "mainnet",
            36963,
            36963,
            vec!["cpu".into(), "inference".into()],
            Some(24.0),
            1_798_000_000,
            "pq-nonce-1".into(),
        )
        .unwrap();
        assert_eq!(env.signature_alg, host::DEFAULT_SIGNATURE_ALGORITHM);
        verify_admission(&env).expect("ML-DSA-65 admission verifies");

        // Algorithm downgrade attempt must fail closed.
        env.signature_alg = host::LEGACY_SIGNATURE_ALGORITHM.to_string();
        assert!(verify_admission(&env).is_err());
        env.signature_alg = host::DEFAULT_SIGNATURE_ALGORITHM.to_string();

        // Tampering payload fails closed.
        env.network = "testnet".into();
        assert!(verify_admission(&env).is_err());

        let ledger = dir.path().join("pq-nonces.json");
        let now = 1_798_000_100;
        let receipt = create_signed_receipt_mldsa65(
            &kp,
            "mainnet",
            "wl-pq-1",
            "zen7-35b",
            512,
            1024,
            320,
            now - 5,
            "pq-rcpt-nonce".into(),
        )
        .unwrap();
        assert_eq!(receipt.signature_alg, host::DEFAULT_SIGNATURE_ALGORITHM);
        verify_receipt_at(&receipt, now, 300, Some(&ledger)).expect("ML-DSA-65 receipt verifies");
        assert!(verify_receipt_at(&receipt, now, 300, Some(&ledger)).is_err());

        let mut bad_sig = receipt.clone();
        bad_sig.signature_b64 = B64.encode(vec![0u8; host::MLDSA65_SIGNATURE_BYTES]);
        assert!(verify_receipt_at(&bad_sig, now, 300, None).is_err());
    }

    #[test]
    fn join_payload_builds_oss_free_mldsa65_admission_with_hip1473_classes_and_failure_domain() {
        let dir = tempfile::tempdir().unwrap();
        let kp =
            host::load_or_create_mldsa65_keypair(&dir.path().join("join-key.mldsa65")).unwrap();
        let caps = NodeCapabilities {
            node_id: kp.node_id(),
            public_key_b64: B64.encode(kp.public_key_bytes()),
            signature_alg: host::DEFAULT_SIGNATURE_ALGORITHM.to_string(),
            hostname: "Dev Box 01.local".to_string(),
            os: "macos".to_string(),
            arch: "aarch64".to_string(),
            cpu_cores: 12,
            execution_classes: vec![
                "cpu".into(),
                "metal".into(),
                "inference".into(),
                "server".into(),
            ],
            hanzod_socket_present: false,
        };

        let mesh_classes = normalize_mesh_execution_classes(&caps.execution_classes, &caps.os);
        assert_eq!(mesh_classes, vec!["desktop", "gpu", "server"]);
        assert!(mesh_classes
            .iter()
            .all(|c| HIP1473_EXECUTION_CLASSES.contains(&c.as_str())));

        // Linux hardware classes normalize to server + gpu.
        assert_eq!(
            normalize_mesh_execution_classes(&["cpu".into(), "cuda".into()], "linux"),
            vec!["server", "gpu"]
        );
        assert_eq!(
            normalize_mesh_execution_classes(&["cpu".into()], "linux"),
            vec!["server"]
        );

        let domain = derive_failure_domain(&caps.hostname, None, None);
        assert_eq!(domain, "host/dev-box-01.local");
        assert!(!domain.is_empty() && domain.len() <= MAX_FAILURE_DOMAIN_LEN);
        assert_eq!(
            derive_failure_domain("gpu-node-1", None, Some("us-west-1")),
            "us-west-1/gpu-node-1"
        );
        assert_eq!(
            derive_failure_domain("gpu-node-1", Some("us-east-1/asn-15169"), Some("us-west-1")),
            "us-east-1/asn-15169"
        );

        let env = sign_admission_mldsa65(
            &kp,
            "join",
            "mainnet",
            36963,
            36963,
            mesh_classes.clone(),
            Some(12.0),
            1_798_000_000,
            "join-nonce-1".into(),
        )
        .unwrap();
        verify_admission(&env).expect("ML-DSA-65 join admission verifies");

        let payload = build_join_payload(&caps, &env, &domain, Some(12.0));
        assert_eq!(payload["trustTier"], json!("community"));
        assert_eq!(payload["workloadTier"], json!("oss-free"));
        assert_eq!(payload["failureDomain"], json!("host/dev-box-01.local"));
        assert_eq!(
            payload["executionClasses"],
            json!(["desktop", "gpu", "server"])
        );
        assert_eq!(
            payload["signatureAlg"],
            json!(host::DEFAULT_SIGNATURE_ALGORITHM)
        );
        assert_eq!(payload["availableHoursPerDay"], json!(12.0));
        assert_eq!(payload["admission"]["node_id"], json!(kp.node_id()));
        assert_eq!(
            payload["admission"]["signature_alg"],
            json!(host::DEFAULT_SIGNATURE_ALGORITHM)
        );
    }

    #[test]
    fn join_defaults_org_to_hanzo_and_formats_actionable_403() {
        assert_eq!(resolve_join_org(None), "hanzo");
        assert_eq!(resolve_join_org(Some("")), "hanzo");
        assert_eq!(resolve_join_org(Some("  ")), "hanzo");
        assert_eq!(resolve_join_org(Some("acme")), "acme");
        assert_eq!(resolve_join_org(Some("admin")), "admin");

        let err = format_join_refusal("", 403, "hanzo", r#"{"error":"forbidden"}"#);
        let msg = err.to_string();
        assert!(msg.contains("403"), "{msg}");
        assert!(msg.contains("hanzo"), "{msg}");
        assert!(msg.contains("oss-free"), "{msg}");
        assert!(msg.contains("hanzo --as hanzo auth login"), "{msg}");
    }

    #[test]
    fn leave_org_defaults_to_hanzo_and_respects_recorded_and_explicit_org() {
        // Unset cfg.org with no local record defaults to "hanzo" (matching join).
        assert_eq!(resolve_leave_org(None, None), "hanzo");
        assert_eq!(resolve_leave_org(Some(""), None), "hanzo");
        assert_eq!(resolve_leave_org(Some("  "), Some("")), "hanzo");

        // Unset cfg.org honors the recorded join org when present.
        assert_eq!(resolve_leave_org(None, Some("acme")), "acme");
        assert_eq!(resolve_leave_org(None, Some("hanzo")), "hanzo");

        // Explicit `--as <org>` overrides both default and recorded join org.
        assert_eq!(resolve_leave_org(Some("acme"), None), "acme");
        assert_eq!(resolve_leave_org(Some("admin"), Some("hanzo")), "admin");

        // Persisted participation.json round-trips recorded join org.
        let dir = tempfile::tempdir().unwrap();
        let rec_path = dir.path().join("participation.json");
        assert_eq!(read_recorded_join_org(&rec_path), None);
        let rec = ParticipationRecord {
            node_id: "node-1".to_string(),
            network: "mainnet".to_string(),
            network_id: 36963,
            chain_id: 36963,
            org: "partner-org".to_string(),
            workload_tier: OSS_FREE_WORKLOAD_TIER.to_string(),
            execution_classes: vec!["server".to_string()],
            joined_at: "2026-12-30T00:00:00Z".to_string(),
        };
        std::fs::write(&rec_path, serde_json::to_vec_pretty(&rec).unwrap()).unwrap();
        assert_eq!(
            read_recorded_join_org(&rec_path).as_deref(),
            Some("partner-org")
        );
        assert_eq!(
            resolve_leave_org(None, read_recorded_join_org(&rec_path).as_deref()),
            "partner-org"
        );
        assert_eq!(
            resolve_leave_org(
                Some("override-org"),
                read_recorded_join_org(&rec_path).as_deref()
            ),
            "override-org"
        );
    }
}
