//! This host as a machine in `/v1/devices`: its persistent Ed25519 key, its link
//! under the signed-in person, and its signed heartbeat. A heartbeat is a JSON
//! document sent as a string and signed over `hanzo-source-heartbeat/2`, the id and
//! the document's SHA-256 (cloud `apps/device/device.go beatMessage`), so every
//! field it reports is covered. When linking encounters a revoked machine key,
//! the local key is automatically rotated to a fresh Ed25519 keypair and retried
//! once. The provider accounts this host seals into KMS are here too.

mod providers;
#[cfg(test)]
mod tests;

pub use providers::MachineProvider;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use colored::*;
use hanzo_client::{Method, Reply};
use providers::discover_local_providers;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::commands::product::{envelope_error, Seam};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

/// hanzod's SSE worker control endpoint on loopback.
const HANZOD_WORKER_URL: &str = "http://127.0.0.1:3690/v1/node/worker";
/// Timeout for best-effort local hanzod SSE worker sync.
const HANZOD_WORKER_TIMEOUT: Duration = Duration::from_secs(2);

struct LinkOutcome {
    seam: Seam,
    kp: Ed25519KeyPair,
    id: String,
    host_name: String,
    version: String,
    interval_secs: u64,
    effective_zap: String,
    linked: Value,
    beat_reply: Value,
    providers: Vec<MachineProvider>,
    rotated: bool,
    share_scope: String,
    worker_synced: bool,
}

struct LinkOptions<'a> {
    key_path: &'a Path,
    name: Option<String>,
    zap: Option<String>,
    share_scope: &'static str,
    worker_url: Option<&'a str>,
}

fn is_signed_in(cfg: &Config) -> bool {
    if std::env::var("HANZO_API_KEY")
        .ok()
        .is_some_and(|k| !k.trim().is_empty())
    {
        return true;
    }
    let realm =
        crate::iam::store::realm(cfg, DEFAULT_BRAND).unwrap_or_else(|_| DEFAULT_BRAND.to_string());
    crate::iam::store::active(cfg, &realm).is_some()
}

/// Best-effort auto-link: if signed in, register/heartbeat this machine on
/// `/v1/devices` using its persistent Ed25519 device keypair, renaming no record
/// (see [`register`]). Never fails the caller; emits a non-fatal warning when
/// offline or unreachable.
pub async fn ensure_linked(cfg: &mut Config) {
    match relink(cfg).await {
        None => {}
        Some(Ok(out)) => {
            println!(
                "  {} {} ({}) — {} provider(s)",
                "machine:".dimmed(),
                out.host_name.bold(),
                out.id.cyan(),
                out.providers.len()
            );
        }
        Some(Err(e)) => {
            crate::warn(&unlinked(&format!("{e:#}")));
        }
    }
}

/// What a failed auto-link means, in words: the sign-in stands.
fn unlinked(why: &str) -> String {
    let cause = if why.contains("no pinned digest") {
        "the hanzod on this machine has no pinned checksum for the program it would run, so it refused"
    } else {
        "registering it failed"
    };
    format!(
        "you are signed in. This machine was not added to your devices: {cause} ({why}). `hanzo link git` and git push do not need it."
    )
}

/// This machine's `/v1/devices` id from a link, as `ensure_linked` makes it but
/// printing nothing; the link records the id in config `[device] id` and renames
/// no record. `None` while signed out and in a hermetic test.
pub async fn device_id(cfg: &mut Config) -> Option<Result<String>> {
    relink(cfg).await.map(|out| out.map(|o| o.id))
}

/// Link this machine under the signed-in identity, eight seconds at most. `None`
/// while signed out and in a hermetic test.
async fn relink(cfg: &mut Config) -> Option<Result<LinkOutcome>> {
    if crate::commands::lifecycle::client::hermetic_test_mode() || !is_signed_in(cfg) {
        return None;
    }
    Some(
        tokio::time::timeout(
            Duration::from_secs(8),
            register_and_heartbeat(cfg, None, None, false, "org"),
        )
        .await
        .unwrap_or_else(|_| Err(anyhow!("timed out reaching cloud"))),
    )
}

/// Record `id` as this machine's own in config `[device] id`, writing only when
/// it changed.
fn record_id(cfg: &mut Config, id: &str) -> Result<()> {
    if cfg.device.id.as_deref() == Some(id) {
        return Ok(());
    }
    cfg.update(|fresh| {
        fresh.device.id = Some(id.to_string());
        Ok(())
    })
    .context("record this machine's device id")
}

async fn register_and_heartbeat(
    cfg: &mut Config,
    name: Option<String>,
    zap: Option<String>,
    share_providers: bool,
    share_scope: &'static str,
) -> Result<LinkOutcome> {
    let seam = Seam::open(cfg, DEFAULT_BRAND).await?;
    let key_path = machine_key_path()?;
    let providers = discover_local_providers(share_providers).await;
    let worker_url = if crate::commands::lifecycle::client::hermetic_test_mode() {
        None
    } else {
        Some(HANZOD_WORKER_URL)
    };
    let Registered {
        kp,
        id,
        host_name,
        interval_secs,
        effective_zap,
        linked,
        beat_reply,
        rotated,
        share_scope,
        worker_synced,
    } = register(
        &seam,
        cfg,
        &providers,
        LinkOptions {
            key_path: &key_path,
            name,
            zap,
            share_scope,
            worker_url,
        },
    )
    .await?;
    Ok(LinkOutcome {
        seam,
        kp,
        id,
        host_name,
        version: VERSION.to_string(),
        interval_secs,
        effective_zap,
        linked,
        beat_reply,
        providers,
        rotated,
        share_scope,
        worker_synced,
    })
}

/// The version every link and heartbeat reports.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What a link settled: this machine's record and its first beat.
struct Registered {
    kp: Ed25519KeyPair,
    id: String,
    host_name: String,
    interval_secs: u64,
    effective_zap: String,
    linked: Value,
    beat_reply: Value,
    rotated: bool,
    share_scope: String,
    worker_synced: bool,
}

/// Whether a `POST /v1/devices` error indicates the device key was revoked
/// (410, or 403/409/4xx carrying `"revoked"`).
fn is_revoked_reply(reply: &Reply) -> bool {
    if reply.status == 410 {
        return true;
    }
    if !(400..600).contains(&reply.status) {
        return false;
    }
    let detail = refusal(&reply.body)
        .unwrap_or_else(|| reply.body.to_string())
        .to_ascii_lowercase();
    detail.contains("revoked")
}

/// Best-effort share scope update on a linked machine (`PATCH /v1/devices/{id}/share`).
async fn set_machine_share_scope(seam: &Seam, id: &str, scope: &str) -> bool {
    match seam
        .send(
            Method::PATCH,
            &format!("/v1/devices/{id}/share"),
            &[],
            Some(json!({ "share_scope": scope })),
        )
        .await
    {
        Ok(reply) if (200..300).contains(&reply.status) => true,
        Ok(reply) => {
            let detail = refusal(&reply.body).unwrap_or_else(|| reply.body.to_string());
            tracing::warn!(
                machine_id = %id,
                status = reply.status,
                share_scope = %scope,
                "could not set machine share_scope={scope}: {detail}"
            );
            false
        }
        Err(e) => {
            tracing::warn!(machine_id = %id, share_scope = %scope, "could not set machine share_scope={scope}: {e:#}");
            false
        }
    }
}

/// Best-effort cloud `/v1/devices/{id}/share` scope sync for a linked machine
/// (used by `hanzo contribute` to elevate to `"network"` on opt-in or revoke
/// to `"personal"` on disable). Non-fatal when offline, signed out, unlinked,
/// or in hermetic test mode.
pub(crate) async fn sync_device_share_scope(cfg: &Config, scope: &str) -> bool {
    if crate::commands::lifecycle::client::hermetic_test_mode() || !is_signed_in(cfg) {
        return false;
    }
    let Some(id) = cfg
        .device
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let mut cfg_copy = cfg.clone();
    match tokio::time::timeout(Duration::from_secs(3), async {
        let Ok(seam) = Seam::open(&mut cfg_copy, DEFAULT_BRAND).await else {
            return false;
        };
        set_machine_share_scope(&seam, id, scope).await
    })
    .await
    {
        Ok(ok) => ok,
        Err(_) => {
            tracing::warn!(
                machine_id = %id,
                share_scope = %scope,
                "timed out syncing machine share_scope={scope}"
            );
            false
        }
    }
}

/// Best-effort sync of local `hanzod`'s SSE worker so it connects immediately
/// using the registered `device_id`. Non-fatal when `hanzod` is not running.
async fn sync_hanzod_worker(url: &str, device_id: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(HANZOD_WORKER_TIMEOUT)
        .build()
    else {
        return false;
    };
    match client
        .put(url)
        .json(&json!({ "enabled": true, "device": device_id }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            tracing::debug!(
                device_id = %device_id,
                status = %resp.status(),
                "local hanzod worker sync returned non-success"
            );
            false
        }
        Err(e) => {
            tracing::debug!(
                device_id = %device_id,
                "local hanzod worker unavailable at {url}: {e}"
            );
            false
        }
    }
}

/// This machine's record under the caller, beaten once, its id recorded in
/// config `[device] id`. With `name` the record is linked under that name:
/// created, or renamed as asked. Without one, the record that already holds this
/// machine's key keeps its name: it is found by a heartbeat only that key can
/// sign ([`holder`]), and a record named for the host is linked only when none
/// holds the key. Cloud's link overwrites a record's name, so it is never sent
/// over a record found that way.
///
/// If `POST /v1/devices` fails because the key was revoked, rotates `key_path`
/// to a fresh Ed25519 keypair (`0600`) and retries `POST /v1/devices` once.
/// Immediately after obtaining `device_id` (before entering any heartbeat loop),
/// shares the device with the active org (unless `share_org` is false) and
/// best-effort syncs local `hanzod`'s SSE worker.
async fn register(
    seam: &Seam,
    cfg: &mut Config,
    providers: &[MachineProvider],
    opts: LinkOptions<'_>,
) -> Result<Registered> {
    let mut kp = load_or_create_keypair(opts.key_path)?;
    let name = opts.name.filter(|s| !s.trim().is_empty());
    if name.is_none() {
        let own = cfg.device.id.clone();
        if let Some((record, beat_reply)) =
            holder(seam, &kp, own.as_deref(), opts.zap.as_deref(), providers).await?
        {
            record_id(cfg, &record.id)?;
            let effective_scope = if opts.share_scope == "personal" {
                "personal".to_string()
            } else if record.share_scope == opts.share_scope
                || set_machine_share_scope(seam, &record.id, opts.share_scope).await
            {
                opts.share_scope.to_string()
            } else if record.share_scope.is_empty() {
                "personal".to_string()
            } else {
                record.share_scope.clone()
            };
            let worker_synced = match opts.worker_url {
                Some(url) => sync_hanzod_worker(url, &record.id).await,
                None => false,
            };
            return Ok(Registered {
                kp,
                interval_secs: interval(&beat_reply),
                effective_zap: zap_for(opts.zap.as_deref(), &record.id),
                host_name: if record.name.trim().is_empty() {
                    record.id.clone()
                } else {
                    record.name.clone()
                },
                linked: serde_json::to_value(&record)?,
                id: record.id,
                beat_reply,
                rotated: false,
                share_scope: effective_scope,
                worker_synced,
            });
        }
    }

    let host_name = name.unwrap_or_else(default_hostname);
    let build_link_body = |kp: &Ed25519KeyPair| {
        let mut link_body = json!({
            "kind": "desktop",
            "name": host_name,
            "os": canonical_os(),
            "arch": canonical_arch(),
            "version": VERSION,
            "key": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()),
        });
        if opts.share_scope != "personal" {
            link_body["share_scope"] = json!(opts.share_scope);
        }
        if let Some(z) = opts.zap.as_deref().filter(|s| !s.trim().is_empty()) {
            link_body["zap"] = json!(z);
        }
        link_body
    };

    let mut rotated = false;
    let mut reply = seam
        .send(Method::POST, "/v1/devices", &[], Some(build_link_body(&kp)))
        .await?;
    if is_revoked_reply(&reply) {
        kp = rotate_keypair(opts.key_path)?;
        rotated = true;
        reply = seam
            .send(Method::POST, "/v1/devices", &[], Some(build_link_body(&kp)))
            .await?;
        if is_revoked_reply(&reply) {
            return Err(Revoked.into());
        }
    }
    let linked = expect_ok(reply, "link machine")?;
    let id = linked
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("cloud did not return a machine id"))?
        .to_string();
    record_id(cfg, &id)?;

    let effective_scope = if opts.share_scope != "personal" {
        if set_machine_share_scope(seam, &id, opts.share_scope).await {
            opts.share_scope.to_string()
        } else {
            "personal".to_string()
        }
    } else {
        "personal".to_string()
    };
    let worker_synced = match opts.worker_url {
        Some(url) => sync_hanzod_worker(url, &id).await,
        None => false,
    };

    let effective_zap = zap_for(opts.zap.as_deref(), &id);
    let beat_reply = send_heartbeat(seam, &kp, &id, VERSION, &effective_zap, providers, 0).await?;
    Ok(Registered {
        kp,
        interval_secs: interval(&linked),
        id,
        host_name,
        effective_zap,
        linked,
        beat_reply,
        rotated,
        share_scope: effective_scope,
        worker_synced,
    })
}

/// What cloud's device app answers a heartbeat whose signature verified but
/// which came too soon after the last (429) or is not newer than it (409)
/// (cloud `apps/device/device.go` `heartbeat`).
const TOO_SOON: &str = "heartbeat too soon";
const NOT_NEWER: &str = "heartbeat is not newer than the last";

/// The caller's record that holds this machine's key, with the reply to the
/// heartbeat that proved it: only the key's holder signs a beat the record
/// verifies. `own` (config's `[device] id`) is tried first, then the caller's
/// other unrevoked records. A record that refuses the signature (401), is not
/// the caller's (404) or is revoked (410) is not this machine's. A 429 saying
/// [`TOO_SOON`] or a 409 saying [`NOT_NEWER`] comes only after the signature
/// verified, so it names the holder, with no reply; a 409 or 429 saying
/// anything else (a gateway's) proves nothing, and if no record proves itself
/// the search fails with it rather than let a link rename the record it hid.
/// Any other refusal ends the search with its error.
async fn holder(
    seam: &Seam,
    kp: &Ed25519KeyPair,
    own: Option<&str>,
    zap: Option<&str>,
    providers: &[MachineProvider],
) -> Result<Option<(super::Machine, Value)>> {
    let (_, mut records) = super::fetch_machines(seam, None, None).await?;
    records.retain(|d| d.owned && d.state != "revoked");
    records.sort_by_key(|d| Some(d.id.as_str()) != own);
    let mut unproven = None;
    for record in records {
        let reply = beat(
            seam,
            kp,
            &record.id,
            VERSION,
            &zap_for(zap, &record.id),
            providers,
            0,
        )
        .await?;
        let body = match (reply.status, refusal(&reply.body).as_deref()) {
            (401 | 404 | 410, _) => continue,
            (429, Some(TOO_SOON)) | (409, Some(NOT_NEWER)) => Value::Null,
            (409 | 429, _) => {
                unproven = expect_ok(reply, "machine heartbeat").err();
                continue;
            }
            _ => expect_ok(reply, "machine heartbeat")?,
        };
        return Ok(Some((record, body)));
    }
    match unproven {
        Some(e) => Err(e.context("no record proved it holds this machine's key")),
        None => Ok(None),
    }
}

/// The ZAP endpoint a machine advertises: the one asked for, else its own on
/// zap.hanzo.ai (`/v1/dev/zap/{id}`).
fn zap_for(zap: Option<&str>, id: &str) -> String {
    zap.map(str::to_string)
        .unwrap_or_else(|| format!("https://zap.hanzo.ai/v1/dev/zap/{id}"))
}

/// The heartbeat period cloud asks for, in seconds: 30 when it names none, 5 at
/// least.
fn interval(reply: &Value) -> u64 {
    reply
        .get("interval")
        .and_then(Value::as_u64)
        .unwrap_or(30)
        .max(5)
}

/// Guard holding the background signed Ed25519 `/v1/devices/{id}/heartbeat`
/// task while `hanzo link` stays alive. Aborted on drop.
pub struct HeartbeatGuard(tokio::task::JoinHandle<()>);

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Options passed from `hanzo link` for `/v1/devices` registration and
/// signed Ed25519 heartbeats.
#[derive(Debug, Clone, Default)]
pub struct HostLinkOpts {
    pub name: Option<String>,
    pub zap: Option<String>,
    pub share_providers: bool,
    pub private: bool,
    pub once: bool,
    pub json: bool,
}

impl HostLinkOpts {
    pub(crate) fn requested_share_scope(&self) -> &'static str {
        if self.private {
            "personal"
        } else {
            "org"
        }
    }
}

pub async fn link(cfg: &mut Config, opts: HostLinkOpts) -> Result<Option<HeartbeatGuard>> {
    let requested_scope = opts.requested_share_scope();
    let LinkOutcome {
        mut seam,
        kp,
        id,
        host_name,
        version,
        interval_secs,
        effective_zap,
        linked,
        beat_reply,
        providers,
        rotated,
        share_scope,
        worker_synced,
    } = register_and_heartbeat(
        cfg,
        opts.name,
        opts.zap,
        opts.share_providers,
        requested_scope,
    )
    .await?;

    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "machine": linked,
                "heartbeat": beat_reply,
                "zap": effective_zap,
                "providers": providers,
                "rotated_key": rotated,
                "share_scope": share_scope,
                "hanzod_worker_synced": worker_synced,
            }))?
        );
    } else {
        if rotated {
            println!("{} rotated revoked Ed25519 device key", "↻".cyan());
        }
        println!(
            "{} linked {} ({}) — online with {} provider(s)",
            "✓".green(),
            host_name.bold(),
            id.cyan(),
            providers.len()
        );
        println!("  zap       {effective_zap}");
        println!("  scope     {share_scope}");
        if worker_synced {
            println!("  worker    synced local hanzod SSE worker ({id})");
        }
        for p in &providers {
            println!(
                "  provider  {:<12} {:<16} {} ({}{})",
                p.provider,
                p.instance.dimmed(),
                p.state,
                p.kind,
                if p.shared { ", shared" } else { "" }
            );
        }
    }

    if opts.once {
        return Ok(None);
    }

    let mut bg_cfg = cfg.clone();
    let share_providers = opts.share_providers;
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.tick().await; // consume immediate tick
        let mut last_auth_refresh = tokio::time::Instant::now();
        // OAuth access tokens typically live 45–60m; refresh proactively every 35m and on any 401.
        const PROACTIVE_REFRESH: Duration = Duration::from_secs(35 * 60);
        loop {
            ticker.tick().await;
            if last_auth_refresh.elapsed() >= PROACTIVE_REFRESH {
                if let Ok(fresh) = Seam::open(&mut bg_cfg, DEFAULT_BRAND).await {
                    seam = fresh;
                    last_auth_refresh = tokio::time::Instant::now();
                }
            }
            let provs = discover_local_providers(share_providers).await;
            match send_heartbeat(&seam, &kp, &id, &version, &effective_zap, &provs, 0).await {
                Ok(_) => {}
                Err(e) if e.is::<Revoked>() => {
                    tracing::warn!(device_id = %id, "{e}");
                    break;
                }
                Err(e) if is_auth_failure(&e) => {
                    match Seam::open(&mut bg_cfg, DEFAULT_BRAND).await {
                        Ok(fresh) => {
                            seam = fresh;
                            last_auth_refresh = tokio::time::Instant::now();
                            match send_heartbeat(
                                &seam,
                                &kp,
                                &id,
                                &version,
                                &effective_zap,
                                &provs,
                                0,
                            )
                            .await
                            {
                                Ok(_) => {}
                                Err(retry_err) if retry_err.is::<Revoked>() => {
                                    tracing::warn!(device_id = %id, "{retry_err}");
                                    break;
                                }
                                Err(retry_err) => tracing::warn!(
                                    device_id = %id,
                                    "heartbeat failed after token refresh: {retry_err:#}"
                                ),
                            }
                        }
                        Err(refresh_err) => tracing::warn!(
                            device_id = %id,
                            "heartbeat auth refresh failed: {refresh_err:#}"
                        ),
                    }
                }
                Err(e) => tracing::warn!(device_id = %id, "heartbeat failed: {e:#}"),
            }
        }
    });
    Ok(Some(HeartbeatGuard(handle)))
}

fn is_auth_failure(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    msg.contains("(401)")
        || msg.contains("401 Unauthorized")
        || msg.contains("validated principal is required")
        || msg.contains(crate::commands::status::SIGNED_OUT)
}

async fn send_heartbeat(
    seam: &Seam,
    kp: &Ed25519KeyPair,
    id: &str,
    version: &str,
    zap: &str,
    providers: &[MachineProvider],
    busy: i32,
) -> Result<Value> {
    let reply = beat(seam, kp, id, version, zap, providers, busy).await?;
    if reply.status == 410 {
        return Err(Revoked.into());
    }
    expect_ok(reply, "machine heartbeat")
}

/// One heartbeat for the record `id`, signed by this machine's key, with cloud's
/// answer as it came.
async fn beat(
    seam: &Seam,
    kp: &Ed25519KeyPair,
    id: &str,
    version: &str,
    zap: &str,
    providers: &[MachineProvider],
    busy: i32,
) -> Result<Reply> {
    let doc = beat_document(
        &Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        version,
        zap,
        providers,
        busy,
    )?;
    let sig = URL_SAFE_NO_PAD.encode(
        kp.sign(heartbeat_signing_message(id, &doc).as_bytes())
            .as_ref(),
    );
    seam.send(
        Method::POST,
        &format!("/v1/devices/{id}/heartbeat"),
        &[],
        Some(json!({ "beat": doc, "sig": sig })),
    )
    .await
}

/// The heartbeat document, written once: its exact bytes are what the signature
/// covers and what the cloud decodes.
fn beat_document(
    at: &str,
    version: &str,
    zap: &str,
    providers: &[MachineProvider],
    busy: i32,
) -> Result<String> {
    serde_json::to_string(&json!({
        "at": at,
        "version": version,
        "zap": zap,
        "providers": providers,
        "busy": busy,
    }))
    .context("encoding heartbeat document")
}

/// The cloud answered 410: this machine's device key was revoked. Final: the key
/// cannot link again, so linking and heartbeats stop.
#[derive(Debug)]
pub struct Revoked;

impl std::fmt::Display for Revoked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key = machine_key_path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "the machine key".to_string());
        write!(
            f,
            "this machine's device key was revoked and cannot link again; remove {key} to link with a new key"
        )
    }
}

impl std::error::Error for Revoked {}

fn format_revoke_not_found(id: &str, detail: &str) -> anyhow::Error {
    let hint = if !(id.starts_with("mch_") || id.starts_with("dev_") || id.starts_with("src_")) {
        "`hanzo compute machines revoke` takes a machine id (mch_… / dev_…), not a hostname — run `hanzo compute machines` to see linked machine ids"
    } else {
        "that machine is not linked under the active identity/org (it may already be revoked or belong to another org) — run `hanzo compute machines` to check"
    };
    anyhow!("revoke machine failed (404): {detail}\n  hint: {hint}")
}

pub async fn revoke(cfg: &mut Config, id: &str) -> Result<()> {
    let seam = Seam::open(cfg, DEFAULT_BRAND).await?;
    let reply = seam
        .send(Method::DELETE, &format!("/v1/devices/{id}"), &[], None)
        .await?;
    if reply.status == 404 {
        let detail = envelope_error(&reply.body)
            .or_else(|| {
                reply
                    .body
                    .get("detail")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "source not found".to_string());
        return Err(format_revoke_not_found(id, &detail));
    }
    expect_ok(reply, "revoke machine")?;
    println!("{} revoked machine {id}", "✓".green());
    Ok(())
}

pub async fn add_account(
    cfg: &mut Config,
    provider_name: &str,
    label: &str,
    key_arg: &str,
    as_json: bool,
) -> Result<()> {
    let value = if key_arg == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("reading API key from stdin")?;
        buf.trim().to_string()
    } else {
        key_arg.trim().to_string()
    };
    if value.is_empty() {
        bail!("key value is empty");
    }
    let seam = Seam::open(cfg, DEFAULT_BRAND).await?;
    let body = json!({
        "provider": provider_name,
        "kind": "key",
        "label": label,
        "value": value,
    });
    let val = expect_ok(
        seam.send(Method::POST, "/v1/devices/accounts", &[], Some(body))
            .await?,
        "add provider account",
    )?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }
    let id = val.get("id").and_then(Value::as_str).unwrap_or("");
    let fp = val.get("fingerprint").and_then(Value::as_str).unwrap_or("");
    println!(
        "{} sealed {provider_name} key '{label}' ({id}, fp {fp})",
        "✓".green()
    );
    Ok(())
}

pub async fn delete_account(cfg: &mut Config, id: &str) -> Result<()> {
    let seam = Seam::open(cfg, DEFAULT_BRAND).await?;
    expect_ok(
        seam.send(
            Method::DELETE,
            &format!("/v1/devices/accounts/{id}"),
            &[],
            None,
        )
        .await?,
        "delete provider account",
    )?;
    println!("{} removed provider account {id}", "✓".green());
    Ok(())
}

/// A refusal's message: an envelope's, else an RFC 9457 problem's `detail`, the
/// shape cloud's zip routes answer in.
fn refusal(body: &Value) -> Option<String> {
    envelope_error(body).or_else(|| {
        body.get("detail")
            .and_then(Value::as_str)
            .map(str::to_string)
    })
}

fn expect_ok(reply: Reply, action: &str) -> Result<Value> {
    if (200..300).contains(&reply.status) {
        return Ok(reply.body);
    }
    let detail = refusal(&reply.body).unwrap_or_else(|| reply.body.to_string());
    if reply.status == 401 {
        bail!("{action}: {}", crate::commands::product::SIGNED_OUT_HINT);
    }
    if let Some(hint) = crate::commands::product::auth_hint(reply.status, &detail) {
        bail!(
            "{action} failed ({}): {detail}\n  hint: {hint}",
            reply.status
        )
    }
    bail!("{action} failed ({}): {detail}", reply.status)
}

/// The bytes the cloud verifies a heartbeat against (`beatMessage`): the id and
/// the lowercase hex SHA-256 of the exact document sent.
pub fn heartbeat_signing_message(id: &str, doc: &str) -> String {
    use sha2::{Digest, Sha256};
    let sum: String = Sha256::digest(doc.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("hanzo-source-heartbeat/2\n{id}\n{sum}\n")
}

pub fn machine_key_path() -> Result<PathBuf> {
    crate::paths::machine_key_path()
}

pub fn machine_mldsa65_key_path() -> Result<PathBuf> {
    crate::paths::machine_mldsa65_key_path()
}

/// Canonical FIPS 204 ML-DSA-65 signature algorithm identifier (default for new envelopes/receipts).
pub const DEFAULT_SIGNATURE_ALGORITHM: &str = "ML-DSA-65";
/// Legacy Ed25519 signature algorithm identifier (accepted on verify for backwards compatibility).
pub const LEGACY_SIGNATURE_ALGORITHM: &str = "Ed25519";
/// FIPS 204 ML-DSA-65 verifying key size in bytes.
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
/// FIPS 204 ML-DSA-65 signature size in bytes.
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

/// Persistent FIPS 204 ML-DSA-65 machine keypair backed by a 32-byte zeroizing seed.
pub struct MlDsa65KeyPair {
    seed: zeroize::Zeroizing<[u8; 32]>,
    public_key: Vec<u8>,
}

impl MlDsa65KeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        use ml_dsa::{MlDsa65, Seed, SigningKey};
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
        let public_key = sk.expanded_key().verifying_key().encode().to_vec();
        Self {
            seed: zeroize::Zeroizing::new(seed),
            public_key,
        }
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    pub fn node_id(&self) -> String {
        node_id_for_public_key(&self.public_key)
    }

    /// Produce a deterministic FIPS 204 ML-DSA-65 signature (empty context, matching `hanzoai/node` & `hanzoai/engine`).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        use ml_dsa::{MlDsa65, Seed, SigningKey};
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*self.seed));
        let sig = sk
            .expanded_key()
            .sign_deterministic(message, b"")
            .map_err(|_| anyhow!("FIPS 204 ML-DSA-65 signing failed"))?;
        Ok(sig.encode().to_vec())
    }
}

/// Load or generate a persistent FIPS 204 ML-DSA-65 machine keypair (`0600`, 32-byte seed).
pub fn load_or_create_mldsa65_keypair(path: &Path) -> Result<MlDsa65KeyPair> {
    let _guard = crate::config::Lock::acquire(path)?;
    if path.is_file() {
        let raw = std::fs::read(path)
            .with_context(|| format!("reading ML-DSA-65 machine key {}", path.display()))?;
        let seed: [u8; 32] = raw.try_into().map_err(|_| {
            anyhow!(
                "invalid ML-DSA-65 seed length in {} (expected 32 bytes)",
                path.display()
            )
        })?;
        return Ok(MlDsa65KeyPair::from_seed(seed));
    }
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_private(path, &seed)?;
    Ok(MlDsa65KeyPair::from_seed(seed))
}

/// Verify a FIPS 204 ML-DSA-65 signature over `message` (fail-closed on length or verification error).
pub fn verify_mldsa65_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let pk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(public_key).map_err(|_| {
        anyhow!(
            "invalid ML-DSA-65 public key length: expected {MLDSA65_PUBLIC_KEY_BYTES}, got {}",
            public_key.len()
        )
    })?;
    let vk = VerifyingKey::<MlDsa65>::decode(&pk_enc);
    let sig_enc = EncodedSignature::<MlDsa65>::try_from(signature).map_err(|_| {
        anyhow!(
            "invalid ML-DSA-65 signature length: expected {MLDSA65_SIGNATURE_BYTES}, got {}",
            signature.len()
        )
    })?;
    let sig = Signature::<MlDsa65>::decode(&sig_enc)
        .ok_or_else(|| anyhow!("malformed ML-DSA-65 signature encoding"))?;
    if !vk.verify_with_context(message, b"", &sig) {
        bail!("invalid ML-DSA-65 signature");
    }
    Ok(())
}

/// Verify a signature dispatching strictly on `alg` (`ML-DSA-65` or legacy `Ed25519`), failing closed on mismatch.
pub fn verify_signature_by_alg(
    alg: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let norm = alg.trim().to_ascii_lowercase();
    match norm.as_str() {
        "ml-dsa-65" | "mldsa65" | "fips204-ml-dsa-65" => {
            verify_mldsa65_signature(public_key, message, signature)
        }
        "ed25519" | "" => {
            if public_key.len() != 32 {
                bail!(
                    "invalid Ed25519 public key length: expected 32, got {}",
                    public_key.len()
                );
            }
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
                .verify(message, signature)
                .map_err(|_| anyhow!("invalid Ed25519 signature"))
        }
        other => bail!("unsupported signature algorithm `{other}` (expected ML-DSA-65 or Ed25519)"),
    }
}

/// Deterministic node identifier derived from the machine's public key (ML-DSA-65 or Ed25519).
pub fn node_id_for_public_key(public_key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(public_key);
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("node-{hex}")
}

/// Deterministic node identifier for an active machine Ed25519 keypair.
pub fn node_id(kp: &Ed25519KeyPair) -> String {
    node_id_for_public_key(kp.public_key().as_ref())
}

pub fn load_or_create_keypair(path: &Path) -> Result<Ed25519KeyPair> {
    // Two first-time `hanzo link` processes must share one device key.
    // The lock lives beside the key, so it also guards a not-yet-created file.
    let _guard = crate::config::Lock::acquire(path)?;
    if path.is_file() {
        let pkcs8 = std::fs::read(path)
            .with_context(|| format!("reading machine device key {}", path.display()))?;
        return Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| anyhow!("invalid Ed25519 keypair in {}", path.display()));
    }
    generate_keypair_locked(path)
}

/// Remove a revoked device key at `path` and generate a fresh Ed25519 keypair (`0600`).
pub fn rotate_keypair(path: &Path) -> Result<Ed25519KeyPair> {
    let _guard = crate::config::Lock::acquire(path)?;
    if path.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("removing revoked machine device key {}", path.display()))?;
    }
    generate_keypair_locked(path)
}

fn generate_keypair_locked(path: &Path) -> Result<Ed25519KeyPair> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("generating Ed25519 machine keypair"))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_private(path, doc.as_ref())?;
    Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| anyhow!("loading generated Ed25519 machine keypair"))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("writing {}", path.display()))?;
        f.write_all(bytes)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 permissions on {}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))
    }
}

fn command_output_trimmed(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    let cleaned = trimmed
        .strip_suffix(".local")
        .filter(|h| !h.is_empty())
        .unwrap_or(trimmed);
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

fn default_hostname() -> String {
    let mut name = std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    #[cfg(windows)]
    if name.is_none() {
        name = std::env::var("COMPUTERNAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }
    if name.is_none() {
        name = std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }
    #[cfg(target_os = "macos")]
    if name.is_none() {
        name = command_output_trimmed("scutil", &["--get", "LocalHostName"]);
    }
    name.or_else(|| command_output_trimmed("hostname", &[]))
        .unwrap_or_else(|| "hanzo-machine".to_string())
}

fn canonical_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

fn canonical_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}
