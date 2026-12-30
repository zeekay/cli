//! `hanzo auth` — identities and credentials, signed in through Hanzo IAM.
//!
//! The resource-noun entry point for the identity model. Every verb delegates to
//! the ONE identity seam (`iam`): sign-in is Hanzo IAM's OIDC PKCE flow (or a
//! provider key), the session is stored in the portable credential vault, and the
//! active identity changes ONLY by explicit `login`/`switch`. There is exactly one
//! implementation of each behavior — this module re-parents it, never re-writes.
//!
//! | verb             | does                                             |
//! |------------------|--------------------------------------------------|
//! | `login`          | sign in through Hanzo IAM; store the session     |
//! | `logout`         | sign out one identity (or `--all`)               |
//! | `whoami`         | the active identity + its org (`--json`)         |
//! | `list`           | every identity, the active one marked (`--json`) |
//! | `switch`         | make an identity the active one, everywhere      |
//! | `token`          | print the active (or `--as`) short-lived token   |
//! | `ssh-cert`       | obtain a short-lived IAM SSH user certificate    |
//! | `git-credential` | git credential helper for the Factory over HTTPS |
//!
//! `hanzo-mcp`'s `auth` tool answers `whoami`, `list` and `switch` with the same
//! names; `login`, `logout`, `token`, `ssh-cert` and `git-credential` stay here,
//! because a credential never reaches an agent.

use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use clap::ValueEnum;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::iam::{context_switch, login as iam, onboarding, paths, store, ttl::Ttl};
use crate::zap::{self, pq_tls};

/// `hanzo auth login` — sign in through Hanzo IAM (OIDC) by default, or pass
/// `--provider <name>` to sign in with another provider (`claude`, `chatgpt`,
/// `agy`, `cursor`, `openai`, `anthropic`, or `pick` for the interactive menu).
/// `--token -` reads a token/key from stdin, and `--account` signs in to Hanzo
/// as that account (otherwise hanzo.ai asks which). `--ttl` ends the sign-in after
/// that long. The credential is filed in the portable vault.
pub async fn login(
    cfg: &mut Config,
    brand: &str,
    provider: Option<String>,
    token: Option<String>,
    account: Option<String>,
    ttl: Option<Ttl>,
) -> Result<()> {
    onboarding::run_login(cfg, brand, provider, token, account, ttl).await
}

/// `hanzo auth logout [IDENTITY] [--all]` — sign out one identity (default: the
/// active one) or all of them, removing the credential.
pub async fn logout(
    cfg: &mut Config,
    brand: &str,
    identity: Option<String>,
    all: bool,
) -> Result<()> {
    iam::logout(cfg, brand, identity, all).await
}

/// `hanzo auth whoami [--json]` — the active identity and org.
pub async fn whoami(cfg: &mut Config, brand: &str, json: bool) -> Result<()> {
    if json {
        let val = iam::whoami_json(cfg, brand).await?;
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }
    iam::whoami(cfg, brand, false).await
}

/// `hanzo auth list [--json]` — every identity, the active one marked (the ONE
/// listing). `--json` is the same list as data, for a tool that reads it.
pub async fn list(cfg: &mut Config, brand: &str, json: bool) -> Result<()> {
    if json {
        println!("{}", store::identities_json(cfg, brand)?);
        return Ok(());
    }
    iam::whoami(cfg, brand, true).await
}

/// `hanzo auth switch` — select the active identity and/or persist default
/// organization context (`Config::default_org`).
pub fn switch_context(
    cfg: &mut Config,
    brand: &str,
    target: Option<String>,
    org: Option<String>,
    clear_org: bool,
) -> Result<()> {
    context_switch::switch(cfg, brand, target, org, clear_org)
}

/// `hanzo auth token [--as owner|owner/name]` — print the active identity's
/// short-lived access token, so it can seed another tool (`Authorization: Bearer
/// …`). `--as` names another held identity (an org's active one, or exactly
/// `owner/name`) and speaks for it without making it active. Nothing else is
/// printed, so it pipes byte-exactly; it is never written to disk or the config.
/// `--ttl` prints one newly issued to last no longer than that.
pub async fn token(cfg: &mut Config, brand: &str, ttl: Option<Ttl>) -> Result<()> {
    store::pin(cfg, brand)?;
    if !context_switch::is_saved_org_override(cfg, brand) {
        store::within(cfg, brand)?;
    }
    let held = match ttl {
        Some(ttl) => store::brief_token(cfg, brand, ttl).await?,
        None => store::active_token(cfg, brand).await?,
    };
    let (id, tok) = held.ok_or_else(|| anyhow!("not signed in — run `hanzo auth login`"))?;
    // What prints here is forwarded by another program (Codex's `auth.command`,
    // Claude Code's `apiKeyHelper`, hanzo-mcp) to a server that refuses a spent
    // token with a 401 that program cannot explain. A session that could not be
    // refreshed ends here instead, saying how to sign in again.
    if store::spent(&tok.access_token) {
        bail!("{}", store::expired_token_message(cfg, brand, &id, &tok));
    }
    println!("{}", tok.access_token);
    Ok(())
}

/// Hosts whose HTTPS git `hanzo auth git-credential` answers for.
const GIT_HOSTS: &[&str] = &["factory.hanzo.ai", "git.hanzo.ai"];

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum GitCredentialOp {
    /// Emit credentials for factory.hanzo.ai or git.hanzo.ai
    Get,
    /// No-op (the token is never written to disk)
    Store,
    /// No-op (use `hanzo auth logout` to sign out)
    Erase,
}

/// Whether git is asking for a Factory host over HTTPS. Reads git's `key=value`
/// lines up to a blank line. Plain `http` is never answered: the answer is a
/// bearer token.
fn asks_for_factory<R: BufRead>(reader: R) -> Result<bool> {
    let (mut https, mut host) = (false, false);
    for line in reader.lines() {
        let line = line.context("reading git credential input")?;
        if line.is_empty() {
            break;
        }
        match line.split_once('=') {
            Some(("protocol", v)) => https = v == "https",
            Some(("host", v)) => host = GIT_HOSTS.contains(&v.to_ascii_lowercase().as_str()),
            _ => {}
        }
    }
    Ok(https && host)
}

/// `hanzo auth git-credential <get|store|erase>` — git credential helper for the
/// Factory, which takes the IAM access token as the password. Every other host is
/// ignored, and nothing is written to disk or git config.
pub async fn git_credential(cfg: &mut Config, brand: &str, op: GitCredentialOp) -> Result<()> {
    if op != GitCredentialOp::Get || !asks_for_factory(std::io::stdin().lock())? {
        return Ok(());
    }
    store::pin(cfg, brand)?;
    if !context_switch::is_saved_org_override(cfg, brand) {
        store::within(cfg, brand)?;
    }
    let (id, tok) = store::active_token(cfg, brand)
        .await?
        .ok_or_else(|| anyhow!("not signed in: run \"hanzo auth login\""))?;
    if store::spent(&tok.access_token) {
        bail!("{}", store::expired_token_message(cfg, brand, &id, &tok));
    }
    let mut out = std::io::stdout().lock();
    writeln!(out, "username={}", id.name)?;
    writeln!(out, "password={}", tok.access_token)?;
    Ok(())
}

/// Certificate lifetime asked for when none is named (IAM clamps to server max if lower).
pub const DEFAULT_SSH_CERT_TTL: &str = "8h";
/// Audience a certificate is issued for when none is named.
pub const DEFAULT_SSH_CERT_AUDIENCE: &str = "hanzo-git";

/// Options for `hanzo auth ssh-cert`.
#[derive(Debug, Clone)]
pub struct SshCertOptions {
    pub key_path: Option<PathBuf>,
    pub ttl: String,
    pub audience: String,
    pub source_address: Option<String>,
    pub issuer: Option<String>,
    pub configure_ssh: bool,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct SshCertRequest<'a> {
    public_key: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    ttl: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    audience: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_address: Option<&'a str>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SshCertResponse {
    pub certificate: String,
    pub expires: String,
    #[serde(default)]
    pub valid_after: String,
    #[serde(default)]
    pub serial: u64,
    #[serde(default)]
    pub principal: String,
    #[serde(default)]
    pub key_fingerprint: String,
    #[serde(default)]
    pub ca_fingerprint: String,
    #[serde(default)]
    pub audience: String,
}

const SSH_CONFIG_BEGIN: &str = "# BEGIN HANZO SSH CERT";
const SSH_CONFIG_END: &str = "# END HANZO SSH CERT";
const PQ_KEX_ALGORITHM: &str = "mlkem768x25519-sha256";
/// Default private `.zt` Pure-PQ ZAP IAM endpoints tried before any public HTTPS fallback.
const DEFAULT_IAM_ZAP_ADDRS: &[&str] = &["iam.zt:9653", "cloud.zt:9653"];
const DEFAULT_IAM_ZAP_PORT: u16 = 9653;
const IAM_ZAP_TIMEOUT: Duration = Duration::from_secs(10);
const CANONICAL_HANZO_API_ORIGIN: &str = "https://api.hanzo.ai";
const SSH_CA_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SSH_CA_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_CA_TOKEN_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_CA_MAX_RETRIES: usize = 1;
const SSH_CA_RETRY_BACKOFF: Duration = Duration::from_millis(500);
const SSH_CERT_WRITE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const ALLOWED_SSH_CERT_KEY_PREFIXES: &[&str] = &[
    "ssh-ed25519 ",
    "sk-ssh-ed25519@openssh.com ",
    "ssh-mldsa-87 ",
    "ssh-mldsa-65 ",
    "ssh-mldsa-44 ",
    "ssh-rsa ",
];

/// A certificate minted and written beside its key.
pub(crate) struct Minted {
    /// The identity it was minted for.
    id: crate::iam::identity::Identity,
    resp: SshCertResponse,
    key_path: PathBuf,
    cert_path: PathBuf,
}

/// Mint a short-lived OpenSSH user certificate from Hanzo IAM
/// (`/v1/iam/ssh/certificate`) and write `<key>-cert.pub`, refreshing the session
/// first when it is about to run out. Prints nothing.
pub(crate) async fn mint_ssh_cert(
    cfg: &mut Config,
    brand: &str,
    opts: &SshCertOptions,
) -> Result<Minted> {
    store::pin(cfg, brand)?;
    if !context_switch::is_saved_org_override(cfg, brand) {
        store::within(cfg, brand)?;
    }
    let (id, tok) = store::active_token(cfg, brand)
        .await?
        .ok_or_else(|| anyhow!("not signed in — run `hanzo auth login`"))?;
    if store::spent(&tok.access_token) {
        bail!("{}", store::expired_token_message(cfg, brand, &id, &tok));
    }

    let key_path = match &opts.key_path {
        Some(p) => p.clone(),
        None => default_ssh_key_path()?,
    };
    let cert_path = cert_path_for_key(&key_path);

    let pub_key = ensure_ssh_keypair(&key_path)?;
    let normalized_pub = validate_ssh_public_key(&pub_key)?;

    // Perform network I/O before acquiring the cert file lock so a slow or
    // timed-out SSH CA request never holds `~/.ssh/hanzo_ed25519-cert.pub.lock`.
    // Fabric-first: dial private `.zt` Pure-PQ ZAP (ML-KEM-1024 + ML-DSA-65, empty ALPN,
    // 0x82/0x83/0x84) BEFORE touching public HTTPS (`https://api.hanzo.ai`).
    let resp = if let Some(zap_resp) = try_iam_over_native_pq_zap(
        opts.issuer.as_deref(),
        &tok.access_token,
        &normalized_pub,
        &opts.ttl,
        &opts.audience,
        opts.source_address.as_deref(),
    )
    .await?
    {
        zap_resp
    } else {
        let origin = resolve_ssh_ca_origin(brand, opts.issuer.as_deref())?;
        if is_zap_only_enabled() && !is_loopback_origin(&origin) {
            bail!(
                "HANZO_ZAP_ONLY is enabled: refusing public HTTPS fallback to {origin} \
                 (configure Pure-PQ certs in HANZO_PQ_TLS_DIR / /etc/hanzo/pq-zap-tls and reach iam.zt:9653)"
            );
        }
        let endpoint = paths::iam_url(&origin, paths::SSH_CERTIFICATE);
        let token_endpoint = paths::iam_url(&origin, paths::TOKEN);

        let bearer = exchange_ssh_cert_bearer(&token_endpoint, &tok.access_token, &opts.audience)
            .await
            .unwrap_or_else(|| tok.access_token.clone());

        request_ssh_certificate(
            &endpoint,
            &bearer,
            &normalized_pub,
            &opts.ttl,
            &opts.audience,
            opts.source_address.as_deref(),
        )
        .await?
    };

    let mirror_auth_cert = opts
        .key_path
        .is_none()
        .then(|| crate::paths::auth_dir().join("ssh-cert.pub"));
    write_ssh_certificates_locked(
        &cert_path,
        mirror_auth_cert.as_deref(),
        &resp.certificate,
        SSH_CERT_WRITE_LOCK_TIMEOUT,
    )
    .await?;
    Ok(Minted {
        id,
        resp,
        key_path,
        cert_path,
    })
}

async fn write_ssh_certificates_locked(
    cert_path: &Path,
    mirror_auth_cert: Option<&Path>,
    certificate: &str,
    lock_timeout: Duration,
) -> Result<()> {
    let lock_subject = cert_path.to_path_buf();
    let _cert_lock = tokio::task::spawn_blocking(move || {
        crate::config::Lock::acquire_timeout(&lock_subject, lock_timeout)
    })
    .await
    .context("waiting for SSH certificate lock")??;

    write_certificate_atomic(cert_path, certificate)?;
    if let Some(auth_cert) = mirror_auth_cert {
        let _ = write_certificate_atomic(auth_cert, certificate);
    }
    Ok(())
}

/// `hanzo auth ssh-cert` — [`mint_ssh_cert`], report it, and optionally
/// configure `~/.ssh/config` for `ssh.hanzo.ai`, `git.zt`, and `ssh.*.hanzo`.
pub async fn ssh_cert(cfg: &mut Config, brand: &str, opts: SshCertOptions) -> Result<()> {
    let Minted {
        id,
        resp,
        key_path,
        cert_path,
    } = mint_ssh_cert(cfg, brand, &opts).await?;

    let ssh_config_path = if opts.configure_ssh {
        let cfg_path = default_ssh_config_path()?;
        upsert_ssh_config_block(&cfg_path, &key_path, &cert_path)?;
        Some(cfg_path)
    } else {
        None
    };

    if opts.json {
        let out = serde_json::json!({
            "key_path": key_path,
            "cert_path": cert_path,
            "ssh_config": ssh_config_path,
            "principal": resp.principal,
            "expires": resp.expires,
            "valid_after": resp.valid_after,
            "serial": resp.serial,
            "key_fingerprint": resp.key_fingerprint,
            "ca_fingerprint": resp.ca_fingerprint,
            "audience": resp.audience,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let fallback_id = format!("{}/{}", id.owner, id.name);
        println!(
            "Issued Hanzo IAM SSH certificate for {} (expires {})",
            if resp.principal.is_empty() {
                fallback_id.as_str()
            } else {
                resp.principal.as_str()
            },
            resp.expires
        );
        println!("  key:  {}", key_path.display());
        println!("  cert: {}", cert_path.display());
        if !resp.ca_fingerprint.is_empty() {
            println!("  ca:   {}", resp.ca_fingerprint);
        }
        if let Some(cfg_path) = ssh_config_path {
            println!("  ssh:  updated {}", cfg_path.display());
        }
    }
    Ok(())
}

fn canonical_ssh_ca_origin(origin: &str) -> String {
    let trimmed = paths::trim_server_url(origin.trim());
    if trimmed.eq_ignore_ascii_case("https://hanzo.ai") {
        CANONICAL_HANZO_API_ORIGIN.to_string()
    } else {
        trimmed.to_string()
    }
}

fn resolve_ssh_ca_origin(brand: &str, override_issuer: Option<&str>) -> Result<String> {
    if let Some(raw) = override_issuer {
        let trimmed = paths::trim_server_url(raw.trim());
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("zap-http://") || lower.starts_with("zap+http://") {
            bail!("legacy zap-http:// is forbidden; use zap+native+pq://");
        }
        if trimmed.is_empty()
            || (!trimmed.starts_with("https://")
                && !trimmed.starts_with("http://127.0.0.1")
                && !trimmed.starts_with("http://localhost"))
        {
            bail!("--issuer must be an https:// origin (or zap+native+pq:// / http://127.0.0.1 / http://localhost)");
        }
        return Ok(canonical_ssh_ca_origin(trimmed));
    }
    let resolved = paths::server_url_for_brand(brand)
        .ok_or_else(|| anyhow!("unknown IAM brand {brand:?}; pass --issuer {CANONICAL_HANZO_API_ORIGIN}"))?;
    Ok(canonical_ssh_ca_origin(&resolved))
}

fn is_loopback_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1") || lower.starts_with("http://localhost")
}

fn is_zap_only_value(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn is_zap_only_enabled() -> bool {
    is_zap_only_value(std::env::var("HANZO_ZAP_ONLY").ok().as_deref())
}

fn is_native_zap_scheme(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    [
        "zap+native+pq://",
        "zap+native+pq+zt://",
        "zap+pq://",
        "zap+pq+zt://",
        "zap+purepq://",
        "zap+purepq+zt://",
        "zap+native://",
        "zap+zt://",
        "zap://",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
}

/// Normalize a Pure-PQ ZAP IAM endpoint (`iam.zt:9653`, `zap+native+pq://iam.zt:9653`,
/// `cloud.zt`) into `host:port`, rejecting legacy `zap-http://` and HTTP(S) schemes fail-closed.
fn normalize_iam_zap_addr(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty HANZO_IAM_ZAP_ADDR entry");
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("zap-http://") || lower.starts_with("zap+http://") {
        bail!("legacy zap-http:// is forbidden ({trimmed}); use zap+native+pq://");
    }
    let rest = if let Some(idx) = trimmed.find("://") {
        if !is_native_zap_scheme(trimmed) {
            bail!(
                "unsupported scheme in HANZO_IAM_ZAP_ADDR ({trimmed}); expected host:port or zap+native+pq://"
            );
        }
        &trimmed[idx + 3..]
    } else {
        trimmed
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        bail!("missing host in HANZO_IAM_ZAP_ADDR ({trimmed})");
    }
    if authority.starts_with('[') {
        if authority.contains("]:") {
            return Ok(authority.to_string());
        }
        return Ok(format!("{authority}:{DEFAULT_IAM_ZAP_PORT}"));
    }
    if authority.contains(':') {
        Ok(authority.to_string())
    } else {
        Ok(format!("{authority}:{DEFAULT_IAM_ZAP_PORT}"))
    }
}

/// Resolve ordered IAM Pure-PQ ZAP addresses from `HANZO_IAM_ZAP_ADDR` (comma-separated)
/// or the canonical `.zt` fabric defaults (`iam.zt:9653`, fallback `cloud.zt:9653`).
fn discover_iam_zap_addrs_from<F>(env_lookup: F) -> Result<(Vec<String>, bool)>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = env_lookup("HANZO_IAM_ZAP_ADDR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let mut addrs = Vec::new();
            for part in trimmed.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                addrs.push(normalize_iam_zap_addr(p)?);
            }
            if !addrs.is_empty() {
                return Ok((addrs, true));
            }
        }
    }
    Ok((
        DEFAULT_IAM_ZAP_ADDRS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        false,
    ))
}

/// Build the exact Pure Native Binary ZAP `OpRequest (0x82)` frame for
/// `POST /v1/iam/ssh/certificate` with `Authorization: Bearer <token>`.
fn build_ssh_cert_zap_frame(
    bearer_token: &str,
    public_key: &str,
    ttl: &str,
    audience: &str,
    source_address: Option<&str>,
) -> Result<Vec<u8>> {
    let payload = SshCertRequest {
        public_key,
        ttl,
        audience,
        source_address,
    };
    let body = serde_json::to_vec(&payload).context("encoding SSH certificate request payload")?;
    let headers = ssh_cert_zap_headers(bearer_token);
    Ok(zap::encode_op_request(
        "POST",
        paths::SSH_CERTIFICATE,
        &headers,
        &body,
    ))
}

fn ssh_cert_zap_headers(bearer_token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Authorization", format!("Bearer {bearer_token}")),
        ("Accept", "application/json".to_string()),
        ("Content-Type", "application/json".to_string()),
        (
            "User-Agent",
            format!("hanzo-cli/{}", env!("CARGO_PKG_VERSION")),
        ),
    ]
}

async fn exchange_ssh_cert_bearer_over_zap(
    addr: &str,
    bundle: &pq_tls::PurePqTlsBundle,
    subject_token: &str,
    audience: &str,
) -> Option<String> {
    let audience = audience.trim();
    if audience.is_empty() || token_has_audience(subject_token, audience) {
        return None;
    }
    let client_id = crate::iam::identity::party(subject_token)?;
    let form_body = reqwest::Url::parse_with_params(
        "http://iam.zt/",
        &[
            ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
            ("client_id", client_id.as_str()),
            ("subject_token", subject_token),
            ("subject_token_type", SUBJECT_TOKEN_TYPE_ACCESS),
            ("audience", audience),
        ],
    )
    .ok()?
    .query()?
    .as_bytes()
    .to_vec();
    let headers = vec![
        ("Accept", "application/json".to_string()),
        (
            "Content-Type",
            "application/x-www-form-urlencoded".to_string(),
        ),
        (
            "User-Agent",
            format!("hanzo-cli/{}", env!("CARGO_PKG_VERSION")),
        ),
    ];
    let (status, body) = zap::send_pure_pq_raw(
        addr,
        bundle,
        "POST",
        paths::TOKEN,
        &headers,
        &form_body,
        IAM_ZAP_TIMEOUT,
    )
    .await
    .ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let parsed: TokenExchangeResponse = serde_json::from_slice(&body).ok()?;
    let tok = parsed.access_token.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

/// Attempt to mint the IAM SSH user certificate directly over private `.zt`
/// Strict Pure-PQ mTLS 1.3 (`ML-KEM-1024` + `ML-DSA-65`, empty ALPN) using
/// `src/zap.rs`'s `0x82`/`0x83`/`0x84` codec BEFORE falling back to public HTTPS.
///
/// Returns:
/// - `Ok(Some(resp))` when Pure-PQ ZAP succeeded.
/// - `Ok(None)` when Pure-PQ certs are absent (external laptop) or `.zt` is
///   unreachable AND `HANZO_ZAP_ONLY` is not enabled.
/// - `Err(_)` on IAM application errors (401/403/503), legacy `zap-http://`,
///   or fail-closed `HANZO_ZAP_ONLY` rejection.
async fn try_iam_over_native_pq_zap(
    override_issuer: Option<&str>,
    access_token: &str,
    public_key: &str,
    ttl: &str,
    audience: &str,
    source_address: Option<&str>,
) -> Result<Option<SshCertResponse>> {
    let zap_only = is_zap_only_enabled();
    let bundle = pq_tls::discover_pq_tls_bundle();
    let (env_addrs, addr_configured) = discover_iam_zap_addrs_from(|k| std::env::var(k).ok())?;

    try_iam_over_native_pq_zap_plan(
        override_issuer,
        bundle,
        env_addrs,
        addr_configured,
        zap_only,
        access_token,
        public_key,
        ttl,
        audience,
        source_address,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn try_iam_over_native_pq_zap_plan(
    override_issuer: Option<&str>,
    bundle: Option<pq_tls::PurePqTlsBundle>,
    env_addrs: Vec<String>,
    addr_configured: bool,
    zap_only: bool,
    access_token: &str,
    public_key: &str,
    ttl: &str,
    audience: &str,
    source_address: Option<&str>,
) -> Result<Option<SshCertResponse>> {
    let (addrs, force_zap) = match override_issuer {
        Some(raw) => {
            let lower = raw.trim().to_ascii_lowercase();
            if lower.starts_with("zap-http://") || lower.starts_with("zap+http://") {
                bail!("legacy zap-http:// is forbidden; use zap+native+pq://");
            }
            if is_native_zap_scheme(raw) {
                (vec![normalize_iam_zap_addr(raw)?], true)
            } else {
                // Explicit https:// or loopback http:// issuer requested.
                if zap_only && !is_loopback_origin(raw) {
                    bail!("HANZO_ZAP_ONLY is enabled: refusing public HTTPS issuer {raw:?}");
                }
                return Ok(None);
            }
        }
        None => (env_addrs, zap_only),
    };

    let should_try = force_zap || addr_configured || bundle.is_some();
    if !should_try {
        return Ok(None);
    }

    let Some(bundle) = bundle else {
        if force_zap {
            bail!(
                "HANZO_ZAP_ONLY is enabled (or zap+native+pq:// issuer requested), \
                 refusing public HTTPS fallback: no Pure-PQ TLS bundle found in \
                 HANZO_PQ_TLS_DIR, ZAP_TLS_DIR, /etc/hanzo/pq-zap-tls, or ~/local-prod/pq-zap-tls"
            );
        }
        return Ok(None);
    };

    let mut dial_errors = Vec::new();
    for addr in &addrs {
        let bearer = exchange_ssh_cert_bearer_over_zap(addr, &bundle, access_token, audience)
            .await
            .unwrap_or_else(|| access_token.to_string());
        let frame = build_ssh_cert_zap_frame(&bearer, public_key, ttl, audience, source_address)?;

        match zap::send_pure_pq_frame(addr, &bundle, &frame, IAM_ZAP_TIMEOUT).await {
            Ok((status, body)) => {
                let source = format!("zap+native+pq://{addr}{}", paths::SSH_CERTIFICATE);
                let parsed = parse_ssh_cert_response(status, &body, &source)?;
                return Ok(Some(parsed));
            }
            Err(err) => {
                dial_errors.push(format!("{addr}: {err:#}"));
            }
        }
    }

    if force_zap {
        bail!(
            "HANZO_ZAP_ONLY is enabled: refusing public HTTPS fallback after Pure-PQ ZAP \
             IAM dial failed ({})",
            dial_errors.join("; ")
        );
    }
    Ok(None)
}

fn user_home_dir() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home));
        }
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        if !profile.is_empty() {
            return Ok(PathBuf::from(profile));
        }
    }
    bail!("could not determine home directory (HOME/USERPROFILE unset)")
}

fn default_ssh_key_path() -> Result<PathBuf> {
    Ok(user_home_dir()?.join(".ssh").join("hanzo_ed25519"))
}

fn default_ssh_config_path() -> Result<PathBuf> {
    Ok(user_home_dir()?.join(".ssh").join("config"))
}

fn pub_path_for_key(key_path: &Path) -> PathBuf {
    let mut os = key_path.as_os_str().to_os_string();
    os.push(".pub");
    PathBuf::from(os)
}

fn cert_path_for_key(key_path: &Path) -> PathBuf {
    let mut os = key_path.as_os_str().to_os_string();
    os.push("-cert.pub");
    PathBuf::from(os)
}

fn ensure_ssh_keypair(key_path: &Path) -> Result<String> {
    let pub_path = pub_path_for_key(key_path);
    if pub_path.exists() {
        return fs::read_to_string(&pub_path)
            .with_context(|| format!("reading SSH public key {}", pub_path.display()));
    }
    if key_path.exists() {
        // Private key exists without matching .pub — derive public key via ssh-keygen -y.
        let out = Command::new("ssh-keygen")
            .args(["-y", "-f"])
            .arg(key_path)
            .output()
            .context("running ssh-keygen -y to extract public key")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("ssh-keygen -y failed: {}", err.trim());
        }
        let pub_text =
            String::from_utf8(out.stdout).context("ssh-keygen -y produced non-UTF-8 output")?;
        let trimmed = pub_text.trim();
        fs::write(&pub_path, format!("{trimmed}\n"))
            .with_context(|| format!("writing {}", pub_path.display()))?;
        return Ok(trimmed.to_string());
    }

    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let out = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C", "hanzo-iam", "-f"])
        .arg(key_path)
        .output()
        .context("running ssh-keygen to generate ~/.ssh/hanzo_ed25519")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("ssh-keygen failed: {}", err.trim());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    }

    fs::read_to_string(&pub_path)
        .with_context(|| format!("reading generated SSH public key {}", pub_path.display()))
}

fn validate_ssh_public_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("SSH public key is empty");
    }
    if trimmed.contains("PRIVATE KEY") {
        bail!("refusing to send private key material to SSH CA");
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        bail!("SSH public key must be a single line");
    }
    if !ALLOWED_SSH_CERT_KEY_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        bail!(
            "unsupported or retired SSH public key type (NIST ECDSA/DSA disabled; use ssh-ed25519 or ssh-mldsa)"
        );
    }
    Ok(trimmed.to_string())
}

const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const SUBJECT_TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Debug, Deserialize)]
struct TokenExchangeResponse {
    access_token: String,
}

fn token_has_audience(jwt: &str, audience: &str) -> bool {
    let Some(payload) = jwt.split('.').nth(1) else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == audience,
        Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(audience)),
        _ => false,
    }
}

/// Narrow the active CLI access token to `audience` (e.g. `hanzo-git`) via
/// Hanzo IAM's RFC 8693 public self-exchange (`azp == client_id`) before
/// calling `POST /v1/iam/ssh/certificate`. Returns `None` when no exchange is
/// needed or the issuer does not complete it, letting the caller present the
/// original token and surface the SSH CA's exact response.
async fn exchange_ssh_cert_bearer(
    token_endpoint: &str,
    subject_token: &str,
    audience: &str,
) -> Option<String> {
    let audience = audience.trim();
    if audience.is_empty() || token_has_audience(subject_token, audience) {
        return None;
    }
    let client_id = crate::iam::identity::party(subject_token)?;
    let client = reqwest::Client::builder()
        .connect_timeout(SSH_CA_CONNECT_TIMEOUT)
        .timeout(SSH_CA_TOKEN_EXCHANGE_TIMEOUT)
        .build()
        .ok()?;
    let resp = client
        .post(token_endpoint)
        .header(ACCEPT, "application/json")
        .header(
            USER_AGENT,
            format!("hanzo-cli/{}", env!("CARGO_PKG_VERSION")),
        )
        .form(&[
            ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
            ("client_id", client_id.as_str()),
            ("subject_token", subject_token),
            ("subject_token_type", SUBJECT_TOKEN_TYPE_ACCESS),
            ("audience", audience),
        ])
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let parsed: TokenExchangeResponse = resp.json().await.ok()?;
    let tok = parsed.access_token.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

async fn request_ssh_certificate(
    endpoint: &str,
    bearer_token: &str,
    public_key: &str,
    ttl: &str,
    audience: &str,
    source_address: Option<&str>,
) -> Result<SshCertResponse> {
    request_ssh_certificate_with_policy(
        endpoint,
        bearer_token,
        public_key,
        ttl,
        audience,
        source_address,
        SSH_CA_CONNECT_TIMEOUT,
        SSH_CA_REQUEST_TIMEOUT,
        SSH_CA_MAX_RETRIES,
        SSH_CA_RETRY_BACKOFF,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn request_ssh_certificate_with_policy(
    endpoint: &str,
    bearer_token: &str,
    public_key: &str,
    ttl: &str,
    audience: &str,
    source_address: Option<&str>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_retries: usize,
    retry_backoff: Duration,
) -> Result<SshCertResponse> {
    let client = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .build()
        .context("building HTTP client for SSH CA")?;

    let mut requested_ttl = ttl;
    let mut attempt = 0usize;
    let mut ttl_fallback_tried = false;

    loop {
        let payload = SshCertRequest {
            public_key,
            ttl: requested_ttl,
            audience,
            source_address,
        };
        let sent = client
            .post(endpoint)
            .header(AUTHORIZATION, format!("Bearer {bearer_token}"))
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .header(
                USER_AGENT,
                format!("hanzo-cli/{}", env!("CARGO_PKG_VERSION")),
            )
            .json(&payload)
            .send()
            .await;

        let resp = match sent {
            Ok(r) => r,
            Err(e) if attempt < max_retries && (e.is_timeout() || e.is_connect() || e.is_request()) => {
                let delay = crate::iam::oauth::jittered_backoff(retry_backoff.as_millis() as u64);
                attempt += 1;
                tokio::time::sleep(delay).await;
                continue;
            }
            Err(e) if e.is_timeout() => {
                bail!(
                    "POST {endpoint} timed out after {:.1}s (after {} attempt{}) — verify api.hanzo.ai IAM health or retry",
                    request_timeout.as_secs_f64(),
                    attempt + 1,
                    if attempt == 0 { "" } else { "s" }
                );
            }
            Err(e) => return Err(e).with_context(|| format!("POST {endpoint}")),
        };

        let status = resp.status();
        let body = resp.bytes().await.unwrap_or_default();
        if !status.is_success() {
            let body_str = String::from_utf8_lossy(&body);
            let detail = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .or_else(|| v.get("msg"))
                        .or_else(|| v.get("detail"))
                        .and_then(|s| s.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| body_str.trim().to_string());
            let detail_lc = detail.to_ascii_lowercase();
            // If IAM caps TTL below what was requested, retry once with server default/max.
            if status.as_u16() == 400
                && !requested_ttl.is_empty()
                && !ttl_fallback_tried
                && (detail_lc.contains("ttl")
                    || detail_lc.contains("maximum")
                    || detail_lc.contains("exceed"))
            {
                ttl_fallback_tried = true;
                requested_ttl = "";
                continue;
            }
            let retryable_5xx = matches!(status.as_u16(), 502 | 504)
                || (status.as_u16() == 503 && !detail_lc.contains("not configured"));
            if retryable_5xx && attempt < max_retries {
                let delay = crate::iam::oauth::jittered_backoff(retry_backoff.as_millis() as u64);
                attempt += 1;
                tokio::time::sleep(delay).await;
                continue;
            }
            return parse_ssh_cert_response(status.as_u16(), &body, endpoint);
        }

        return parse_ssh_cert_response(status.as_u16(), &body, endpoint);
    }
}

fn parse_ssh_cert_response(status: u16, body: &[u8], source: &str) -> Result<SshCertResponse> {
    let body_str = String::from_utf8_lossy(body);
    if !(200..300).contains(&status) {
        let detail = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .or_else(|| v.get("msg"))
                    .or_else(|| v.get("detail"))
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| body_str.trim().to_string());
        let reason = reqwest::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("unknown error");
        bail!(
            "SSH certificate request failed ({status}): {}",
            if detail.is_empty() {
                reason
            } else {
                detail.as_str()
            }
        );
    }

    let parsed: SshCertResponse = serde_json::from_slice(body)
        .with_context(|| format!("decoding SSH CA response from {source}"))?;
    if !parsed.certificate.trim().contains("-cert-v01@openssh.com ") {
        bail!("SSH CA response did not contain a valid OpenSSH certificate");
    }
    Ok(parsed)
}

pub(crate) fn write_certificate_atomic(cert_path: &Path, certificate: &str) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CERT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let seq = CERT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = cert_path.with_extension(format!("pub.tmp.{}.{seq}", std::process::id()));
    let content = format!("{}\n", certificate.trim());
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("writing temporary certificate {}", tmp_path.display()));
    }
    if let Err(e) = fs::rename(&tmp_path, cert_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!(
                "moving certificate {} into place at {}",
                tmp_path.display(),
                cert_path.display()
            )
        });
    }
    Ok(())
}

fn render_ssh_config_block(key_path: &Path, cert_path: &Path) -> String {
    format!(
        "{SSH_CONFIG_BEGIN}\n\
Host ssh.hanzo.ai git.zt ssh.*.hanzo\n\
    IdentityFile {key}\n\
    CertificateFile {cert}\n\
    IdentitiesOnly yes\n\
    KexAlgorithms {PQ_KEX_ALGORITHM}\n\
{SSH_CONFIG_END}\n",
        key = key_path.display(),
        cert = cert_path.display(),
    )
}

/// Idempotently upsert the managed Hanzo SSH cert stanza in `~/.ssh/config`
/// without modifying or clobbering any existing user-defined hosts.
fn upsert_ssh_config_block(config_path: &Path, key_path: &Path, cert_path: &Path) -> Result<()> {
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let existed = config_path.exists();
    let existing = if existed {
        fs::read_to_string(config_path)
            .with_context(|| format!("reading {}", config_path.display()))?
    } else {
        String::new()
    };

    let block = render_ssh_config_block(key_path, cert_path);
    let updated = match (
        existing.find(SSH_CONFIG_BEGIN),
        existing.find(SSH_CONFIG_END),
    ) {
        (Some(start), Some(end_marker)) if end_marker >= start => {
            let after_end = end_marker + SSH_CONFIG_END.len();
            let after_end = if existing[after_end..].starts_with("\r\n") {
                after_end + 2
            } else if existing[after_end..].starts_with('\n') {
                after_end + 1
            } else {
                after_end
            };
            let mut out = String::with_capacity(existing.len() + block.len());
            out.push_str(&existing[..start]);
            out.push_str(&block);
            out.push_str(&existing[after_end..]);
            out
        }
        _ => {
            let mut out = existing;
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&block);
            out
        }
    };

    fs::write(config_path, updated)
        .with_context(|| format!("writing {}", config_path.display()))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(config_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hanzo-ssh-cert-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn git_credential_answers_only_https_factory_hosts() {
        let asks = |input: &str| asks_for_factory(std::io::Cursor::new(input.to_string())).unwrap();
        assert!(asks("protocol=https\nhost=factory.hanzo.ai\n\n"));
        assert!(asks("protocol=https\nhost=GIT.HANZO.AI\n"));
        assert!(!asks("protocol=http\nhost=factory.hanzo.ai\n\n"));
        assert!(!asks("host=factory.hanzo.ai\n\n"));
        assert!(!asks("protocol=https\nhost=github.com\n\n"));
        assert!(!asks("protocol=https\nhost=git.hanzo.ai.evil.com\n\n"));
        assert!(!asks("protocol=https\n\nhost=factory.hanzo.ai\n"));
    }

    #[test]
    fn validate_ssh_public_key_accepts_ed25519_and_mldsa_rejects_ecdsa_and_private() {
        assert!(validate_ssh_public_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host\n"
        )
        .is_ok());
        assert!(
            validate_ssh_public_key("ssh-mldsa-65 AAAAB3NzaC1tbGRzYTY1AAAAITestKey user@host")
                .is_ok()
        );
        assert!(
            validate_ssh_public_key("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=")
                .is_err()
        );
        assert!(validate_ssh_public_key("-----BEGIN OPENSSH PRIVATE KEY-----\nabc").is_err());
        assert!(validate_ssh_public_key("ssh-ed25519 AAAA\nssh-ed25519 BBBB").is_err());
        assert!(validate_ssh_public_key("").is_err());
    }

    #[test]
    fn upsert_ssh_config_preserves_existing_hosts_and_is_idempotent() {
        let dir = temp_dir("cfg");
        let cfg_path = dir.join("config");
        let key_path = dir.join("hanzo_ed25519");
        let cert_path = cert_path_for_key(&key_path);

        let initial = "Host github.com\n    User git\n    IdentityFile ~/.ssh/id_github\n";
        fs::write(&cfg_path, initial).unwrap();

        upsert_ssh_config_block(&cfg_path, &key_path, &cert_path).unwrap();
        let after_first = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_first.contains("Host github.com"));
        assert!(after_first.contains("IdentityFile ~/.ssh/id_github"));
        assert!(after_first.contains("Host ssh.hanzo.ai git.zt ssh.*.hanzo"));
        assert!(after_first.contains("KexAlgorithms mlkem768x25519-sha256"));
        assert_eq!(after_first.matches(SSH_CONFIG_BEGIN).count(), 1);

        // Updating with a new key path replaces only the managed stanza.
        let key_path_2 = dir.join("hanzo_ed25519_v2");
        let cert_path_2 = cert_path_for_key(&key_path_2);
        upsert_ssh_config_block(&cfg_path, &key_path_2, &cert_path_2).unwrap();
        let after_second = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_second.contains("Host github.com"));
        assert!(after_second.contains(&key_path_2.display().to_string()));
        assert!(!after_second.contains(&format!("IdentityFile {}\n", key_path.display())));
        assert_eq!(after_second.matches(SSH_CONFIG_BEGIN).count(), 1);
        assert_eq!(after_second.matches(SSH_CONFIG_END).count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn request_ssh_certificate_round_trip_and_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("POST /v1/iam/ssh/certificate HTTP/1.1"));
            assert!(
                req.contains("authorization: Bearer test-iam-jwt")
                    || req.contains("Authorization: Bearer test-iam-jwt")
            );
            assert!(req.contains("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"));
            assert!(req.contains("\"audience\":\"hanzo-git\""));
            assert!(req.contains("\"ttl\":\"4h\""));

            let body = r#"{"certificate":"ssh-ed25519-cert-v01@openssh.com AAAAHHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t","expires":"2026-12-21T23:00:00Z","principal":"uuid-alice-123","serial":42,"ca_fingerprint":"SHA256:testca","audience":"hanzo-git"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let endpoint = format!("http://{addr}{}", paths::SSH_CERTIFICATE);
        let res = request_ssh_certificate(
            &endpoint,
            "test-iam-jwt",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey",
            "4h",
            "hanzo-git",
            None,
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(res.principal, "uuid-alice-123");
        assert_eq!(res.serial, 42);
        assert!(res
            .certificate
            .starts_with("ssh-ed25519-cert-v01@openssh.com "));

        let dir = temp_dir("write");
        let cert_path = dir.join("hanzo_ed25519-cert.pub");
        write_certificate_atomic(&cert_path, &res.certificate).unwrap();
        let written = fs::read_to_string(&cert_path).unwrap();
        assert_eq!(written.trim(), res.certificate);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn request_ssh_certificate_surfaces_ca_unconfigured_503() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"status":"error","error":"ssh ca is not configured"}"#;
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let endpoint = format!("http://{addr}{}", paths::SSH_CERTIFICATE);
        let err = request_ssh_certificate(
            &endpoint,
            "test-iam-jwt",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey",
            "4h",
            "hanzo-git",
            None,
        )
        .await
        .unwrap_err();
        server.await.unwrap();
        assert!(err.to_string().contains("503"));
        assert!(err.to_string().contains("ssh ca is not configured"));
    }

    #[tokio::test]
    async fn exchange_ssh_cert_bearer_exchanges_audience_for_public_client() {
        use base64::Engine;

        let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"ML-DSA-65","typ":"JWT"}"#);
        let pay = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            r#"{"owner":"admin","name":"z","sub":"u-1","azp":"admin-cli","aud":["admin-cli"]}"#,
        );
        let subject_jwt = format!("{hdr}.{pay}.sig");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                req.starts_with("POST /v1/iam/oauth/token HTTP/1.1"),
                "{req}"
            );
            assert!(
                req.contains(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"
                ),
                "{req}"
            );
            assert!(req.contains("client_id=admin-cli"), "{req}");
            assert!(req.contains("audience=hanzo-git"), "{req}");

            let body = r#"{"access_token":"exchanged-hanzo-git-jwt","token_type":"Bearer","expires_in":3600}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let endpoint = format!("http://{addr}{}", paths::TOKEN);
        let exchanged = exchange_ssh_cert_bearer(&endpoint, &subject_jwt, "hanzo-git")
            .await
            .expect("expected RFC 8693 self-exchange token");
        server.await.unwrap();
        assert_eq!(exchanged, "exchanged-hanzo-git-jwt");
    }

    #[test]
    fn discover_iam_zap_addrs_defaults_and_env_override_and_rejects_zap_http() {
        // Default: iam.zt:9653 first, cloud.zt:9653 fallback.
        let (defaults, configured) = discover_iam_zap_addrs_from(|_| None).unwrap();
        assert!(!configured);
        assert_eq!(defaults, vec!["iam.zt:9653", "cloud.zt:9653"]);

        // Explicit HANZO_IAM_ZAP_ADDR supports zap+native+pq:// and bare hostnames.
        let (custom, configured) = discover_iam_zap_addrs_from(|k| {
            (k == "HANZO_IAM_ZAP_ADDR").then(|| "zap+native+pq://iam.zt:9653, cloud.zt".to_string())
        })
        .unwrap();
        assert!(configured);
        assert_eq!(custom, vec!["iam.zt:9653", "cloud.zt:9653"]);

        // Legacy zap-http:// MUST be rejected fail-closed.
        let err = discover_iam_zap_addrs_from(|k| {
            (k == "HANZO_IAM_ZAP_ADDR").then(|| "zap-http://iam.zt:9653".to_string())
        })
        .unwrap_err();
        assert!(err.to_string().contains("zap-http"), "{err}");
    }

    #[test]
    fn build_ssh_cert_zap_frame_encodes_0x82_with_bearer_auth_and_json_body() {
        let frame = build_ssh_cert_zap_frame(
            "iam-jwt-bearer-123",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey",
            "4h",
            "hanzo-git",
            Some("10.0.0.0/8"),
        )
        .unwrap();

        let (op_id, headers, payload) = zap::decode_op_request_for_test(&frame).unwrap();
        assert_eq!(op_id, "POST /v1/iam/ssh/certificate");
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Bearer iam-jwt-bearer-123"),
            "missing Bearer auth header: {headers:?}"
        );
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "Content-Type" && v == "application/json"),
            "missing Content-Type header: {headers:?}"
        );
        let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(
            json["public_key"],
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"
        );
        assert_eq!(json["ttl"], "4h");
        assert_eq!(json["audience"], "hanzo-git");
        assert_eq!(json["source_address"], "10.0.0.0/8");
    }

    #[tokio::test]
    async fn zap_only_rejects_public_https_fallback_fail_closed() {
        assert!(is_zap_only_value(Some("1")));
        assert!(is_zap_only_value(Some("true")));
        assert!(!is_zap_only_value(Some("0")));
        assert!(!is_zap_only_value(None));

        // 1. HANZO_ZAP_ONLY=1 with no Pure-PQ certs MUST fail closed (never Ok(None)).
        let err = try_iam_over_native_pq_zap_plan(
            None,
            None,
            vec!["iam.zt:9653".to_string(), "cloud.zt:9653".to_string()],
            false,
            true,
            "tok",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey",
            "4h",
            "hanzo-git",
            None,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("HANZO_ZAP_ONLY")
                && err.to_string().contains("refusing public HTTPS fallback"),
            "{err}"
        );

        // 2. HANZO_ZAP_ONLY=1 with explicit https:// issuer MUST also fail closed.
        let err_https = try_iam_over_native_pq_zap_plan(
            Some("https://hanzo.ai"),
            None,
            vec!["iam.zt:9653".to_string()],
            false,
            true,
            "tok",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey",
            "4h",
            "hanzo-git",
            None,
        )
        .await
        .unwrap_err();
        assert!(
            err_https.to_string().contains("HANZO_ZAP_ONLY"),
            "{err_https}"
        );

        // 3. External laptop (no Pure-PQ certs, HANZO_ZAP_ONLY unset) allows public fallback (Ok(None)).
        let fallback = try_iam_over_native_pq_zap_plan(
            None,
            None,
            vec!["iam.zt:9653".to_string(), "cloud.zt:9653".to_string()],
            false,
            false,
            "tok",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey",
            "4h",
            "hanzo-git",
            None,
        )
        .await
        .unwrap();
        assert!(fallback.is_none());
    }

    #[test]
    fn resolve_ssh_ca_origin_enforces_canonical_api_endpoint() {
        let default_origin = resolve_ssh_ca_origin("hanzo", None).unwrap();
        assert_eq!(default_origin, "https://api.hanzo.ai");
        assert_eq!(
            paths::iam_url(&default_origin, paths::SSH_CERTIFICATE),
            "https://api.hanzo.ai/v1/iam/ssh/certificate"
        );
        assert_eq!(
            resolve_ssh_ca_origin("hanzo", Some("https://hanzo.ai")).unwrap(),
            "https://api.hanzo.ai"
        );
        assert_eq!(
            resolve_ssh_ca_origin("hanzo", Some("https://hanzo.ai/")).unwrap(),
            "https://api.hanzo.ai"
        );
        assert_eq!(
            resolve_ssh_ca_origin("hanzo", Some("http://127.0.0.1:8080/")).unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            resolve_ssh_ca_origin("hanzo@id-dev.hanzo.ai", None).unwrap(),
            "https://id-dev.hanzo.ai"
        );
        assert_eq!(
            resolve_ssh_ca_origin("lux", None).unwrap(),
            "https://lux.id"
        );
        assert_eq!(SSH_CA_CONNECT_TIMEOUT, Duration::from_secs(5));
        assert_eq!(SSH_CA_REQUEST_TIMEOUT, Duration::from_secs(15));
        assert_eq!(SSH_CA_MAX_RETRIES, 1);
    }

    #[tokio::test]
    async fn request_ssh_certificate_enforces_timeout_and_bounded_single_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let server = tokio::spawn(async move {
            // Accept up to 4 connections and hold them open without replying to trigger request timeout.
            let mut held = Vec::new();
            for _ in 0..4 {
                match tokio::time::timeout(Duration::from_secs(2), listener.accept()).await {
                    Ok(Ok((sock, _))) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        held.push(sock);
                    }
                    _ => break,
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let endpoint = format!("http://{addr}{}", paths::SSH_CERTIFICATE);
        let started = std::time::Instant::now();
        let err = request_ssh_certificate_with_policy(
            &endpoint,
            "test-iam-jwt",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey",
            "4h",
            "hanzo-git",
            None,
            Duration::from_millis(200),
            Duration::from_millis(150),
            SSH_CA_MAX_RETRIES,
            Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "SSH CA timeout must bound total duration; took {elapsed:?}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "expected initial attempt + exactly 1 bounded retry"
        );
        let msg = err.to_string();
        assert!(msg.contains("timed out"), "{msg}");
        assert!(msg.contains(&endpoint), "{msg}");
        assert!(msg.contains("2 attempts"), "{msg}");
        server.abort();
    }

    #[tokio::test]
    async fn write_ssh_certificates_locked_times_out_when_contended_and_releases_on_drop() {
        let dir = temp_dir("lock-hygiene");
        let cert_path = dir.join("hanzo_ed25519-cert.pub");
        let mirror_path = dir.join("ssh-cert.pub");

        // External lock held: bounded lock acquisition fails fast instead of hanging.
        let holder = crate::config::Lock::acquire(&cert_path).unwrap();
        let err = write_ssh_certificates_locked(
            &cert_path,
            Some(&mirror_path),
            "ssh-ed25519-cert-v01@openssh.com AAAA",
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");

        // Release holder: write succeeds and releases the lock immediately.
        drop(holder);
        write_ssh_certificates_locked(
            &cert_path,
            Some(&mirror_path),
            "ssh-ed25519-cert-v01@openssh.com AAAA",
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read_to_string(&cert_path).unwrap().trim(),
            "ssh-ed25519-cert-v01@openssh.com AAAA"
        );
        assert_eq!(
            fs::read_to_string(&mirror_path).unwrap().trim(),
            "ssh-ed25519-cert-v01@openssh.com AAAA"
        );

        // Lock must be free immediately after write_ssh_certificates_locked returns.
        assert!(
            crate::config::Lock::acquire_timeout(&cert_path, Duration::from_millis(50)).is_ok()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
