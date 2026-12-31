//! The identity store — THE one way any command resolves a credential.
//!
//! Composes the two halves that `commands::wallet` already established: the
//! secret lives in the OS keychain (`token`), the non-secret index lives in
//! `config.toml` (`config::AuthState`). Nothing else reads a token; every
//! consumer goes through [`active_token`], so "which identity am I?" has exactly
//! one answer in exactly one place.
//!
//! HARD INVARIANT — the active identity changes ONLY by explicit user action
//! (choosing the account at `hanzo auth login`, `hanzo auth switch`). There is no auto-switch, no fallback and no
//! cascade: if the active identity's credential is missing, the run is
//! UNAUTHENTICATED. It never quietly becomes some other identity you happen to
//! hold. Acting as the wrong principal is worse than not acting.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::config::{Config, StoredIdentity};

use super::identity::{self, Identity, Selector};
use super::oauth;
use super::paths::{self, brand_flag};
use super::token::{self, FileVault, TokenSet, Vault};
use super::ttl::Ttl;

/// Bounded cooldown after an ambiguous/transient refresh failure (timeout,
/// connection reset, 5xx) for the exact same refresh token digest. Prevents a
/// burst of queued waiters from hammering IAM or immediately replaying a token
/// whose rotation response may have been lost in flight (RFC 9700).
const TRANSIENT_COOLDOWN_SECS: i64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RefreshOutcomeKind {
    Transient,
    Spent,
}

/// Non-secret coordination metadata stored inside the per-slot refresh lock
/// file while the exclusive OS lock is held. Keyed by SHA-256 of the refresh
/// token so a fresh login immediately invalidates any prior outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefreshOutcome {
    rt_sha256: String,
    at: i64,
    kind: RefreshOutcomeKind,
    detail: String,
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Deterministic, filesystem-safe per-identity lock tag derived from the vault
/// key (`{brand}/{owner}/{name}`). Never embeds usernames or secrets.
fn slot_tag(brand: &str, id: &Identity) -> String {
    sha256_hex(&token::key(brand, id))[..16].to_string()
}

fn read_refresh_outcome(guard: &mut crate::config::Lock) -> Option<RefreshOutcome> {
    let raw = guard.read_payload().ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

fn write_refresh_outcome(guard: &mut crate::config::Lock, outcome: &RefreshOutcome) {
    if let Ok(bytes) = serde_json::to_vec(outcome) {
        let _ = guard.write_payload(&bytes);
    }
}

fn clear_refresh_outcome(guard: &mut crate::config::Lock) {
    let _ = guard.write_payload(b"");
}

/// The refusal of an identity whose session IAM ended: it is signed out. A
/// caller that shows the state downcasts to this instead of reading the words.
#[derive(Debug)]
pub struct Ended(String);

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Ended {}

/// An identity whose session is over, said once: `signed out — sign in` and the
/// command that signs THAT identity in. IAM's own body stays out of it.
pub(crate) fn signed_out(brand: &str, id: &Identity) -> String {
    format!("{} ({id}): {}", hanzo_gen::SIGNED_OUT, relogin(brand, id))
}

fn spent_message(brand: &str, id: &Identity, detail: &str) -> String {
    let said = signed_out(brand, id);
    if detail.to_ascii_lowercase().contains("replay") {
        format!("{said} — this refresh token was already rotated or a prior refresh response was lost")
    } else {
        said
    }
}

/// File the identity `tokens` authenticates as, and make it active only when
/// `activate`: a sign-in adds an account the person did not choose beside the
/// active identity, never in its place (`login::activates`).
///
/// There is NO identity parameter, by design: the identity is derived from the
/// token's own claims, so no caller — not even this crate — can file a
/// credential under a principal of its choosing. Re-adding an identity that is
/// already known UPDATES it in place; it never duplicates the index row.
pub fn file(cfg: &mut Config, brand: &str, tokens: &TokenSet, activate: bool) -> Result<Identity> {
    file_in(&*token::vault()?, cfg, brand, tokens, activate)
}

/// Resolve the ACTIVE identity's credential for `brand`, REFRESHED if the access
/// token has run out.
///
/// `None` means "not signed in" — never "signed in as somebody else". Returns
/// the identity alongside the token because the two must not drift: callers that
/// need to know WHO they are (billing, org-scoped resume) read it from here
/// rather than re-deriving it somewhere else.
///
/// THE ONE ACCESSOR, and `async` so that it can be. For a while there were two —
/// this one, which handed back whatever was in the keychain, and a refreshing
/// sibling — and eight of the eleven consumers reached for the wrong one, so
/// `hanzo auth token` printed an expired token once the first one ended, and the
/// failure surfaced downstream as "X-Org-Id required" rather than "your session ended".
/// A seam a caller can get wrong is not a seam; there is now nothing to choose.
pub async fn active_token(cfg: &mut Config, brand: &str) -> Result<Option<(Identity, TokenSet)>> {
    active_token_on(FileVault::resolve()?, cfg, brand, None).await
}

/// [`active_token`], newly issued to last no longer than `ttl`. The credential
/// held afterwards is that one, and the next command to need more renews it.
pub async fn brief_token(
    cfg: &mut Config,
    brand: &str,
    ttl: Ttl,
) -> Result<Option<(Identity, TokenSet)>> {
    let Some((id, tok)) = active_token_on(FileVault::resolve()?, cfg, brand, Some(ttl)).await?
    else {
        return Ok(None);
    };
    ttl.holds(&tok.access_token, now_unix())?;
    Ok(Some((id, tok)))
}

async fn active_token_on(
    vault: FileVault,
    cfg: &mut Config,
    brand: &str,
    ttl: Option<Ttl>,
) -> Result<Option<(Identity, TokenSet)>> {
    let brand: &str = &realm(cfg, brand)?;
    let usable = |t: &TokenSet| ttl.is_none() && !expiring(&t.access_token, now_unix());
    let Some((id, tok)) = active_token_in(&vault, cfg, brand)? else {
        return Ok(None);
    };
    if usable(&tok) {
        return Ok(Some((id, tok)));
    }
    // Nothing to spend, or a brand with no IAM: hand back what we hold and let the
    // SERVER refuse it. Falling back can only ever match the old behaviour.
    let (Some(_), Some(origin)) = (
        tok.refresh_token.as_deref(),
        paths::server_url_for_brand(brand),
    ) else {
        return Ok(Some((id, tok)));
    };
    // SERIALIZE the refresh across processes AND async tasks per identity slot.
    // IAM enforces RFC 9700 single-use refresh-token rotation and revokes the
    // whole family on replay, so concurrent callers racing here would destroy
    // the session. Acquire the blocking OS flock on Tokio's blocking pool so
    // contending async tasks in the same process (`hanzod`, `hanzo dev`, tests)
    // never starve executor worker threads or deadlock on single-thread runtimes.
    let lock_subject = token::refresh_subject_for(vault.path(), &slot_tag(brand, &id));
    let mut guard =
        tokio::task::spawn_blocking(move || crate::config::Lock::acquire(&lock_subject))
            .await
            .context("waiting for refresh lock")??;

    // Re-read BOTH config (for `Adopted::Moved` or concurrent logout) and the
    // vault AFTER acquiring the lock. If the holder we waited on already rotated
    // the credential, return the fresh token immediately without touching IAM.
    // Never fall back to the pre-lock `(id, tok)` — spending it would be a replay.
    cfg.reload_from_disk()?;
    let (id, tok) = match active_token_in(&vault, cfg, brand)? {
        Some((id2, tok2)) if usable(&tok2) => {
            return Ok(Some((id2, tok2)));
        }
        Some((id2, tok2)) if tok2.refresh_token.is_some() => (id2, tok2),
        other => return Ok(other),
    };

    let rt = tok
        .refresh_token
        .as_deref()
        .expect("checked refresh_token.is_some() above");
    let rt_sha256 = sha256_hex(rt);
    let now = now_unix();
    if let Some(prev) = read_refresh_outcome(&mut guard).filter(|o| o.rt_sha256 == rt_sha256) {
        match prev.kind {
            RefreshOutcomeKind::Spent => {
                return Err(Ended(spent_message(brand, &id, &prev.detail)).into());
            }
            RefreshOutcomeKind::Transient
                if now.saturating_sub(prev.at) < TRANSIENT_COOLDOWN_SECS =>
            {
                crate::warn(&format!(
                    "{} (using held {id} credential)",
                    prev.detail
                ));
                return Ok(Some((id, tok)));
            }
            RefreshOutcomeKind::Transient => {}
        }
    }

    let fresh = match oauth::spend(&origin, &tok, ttl).await {
        Ok(fresh) => fresh,
        // IAM refused it: the session is over, for this identity and no other.
        Err(e) if e.is::<oauth::Spent>() => {
            let detail = e.to_string();
            write_refresh_outcome(
                &mut guard,
                &RefreshOutcome {
                    rt_sha256,
                    at: now_unix(),
                    kind: RefreshOutcomeKind::Spent,
                    detail: detail.clone(),
                },
            );
            return Err(Ended(spent_message(brand, &id, &detail)).into());
        }
        Err(e) => {
            // IAM did not answer (or returned 5xx/timeout). Preserve the stored
            // refresh token intact and record a bounded cooldown for this digest
            // so queued waiters do not pile on retries during an outage.
            let detail = if e.is::<oauth::Transient>() || e.is::<oauth::Unsent>() {
                e.to_string()
            } else {
                oauth::unreachable_message(&format!("{e:#}"))
            };
            write_refresh_outcome(
                &mut guard,
                &RefreshOutcome {
                    rt_sha256,
                    at: now_unix(),
                    kind: RefreshOutcomeKind::Transient,
                    detail: detail.clone(),
                },
            );
            crate::warn(&format!("{detail} (using held {id} credential)"));
            return Ok(Some((id, tok)));
        }
    };
    let (id, fresh) = match adopted(brand, &id, fresh)? {
        Adopted::Same(fresh) => (id, fresh),
        Adopted::Moved(to, fresh) => {
            moved_in(&vault, cfg, brand, &id, &to, &fresh)?;
            clear_refresh_outcome(&mut guard);
            crate::warn(&format!(
                "IAM moved {id} to {to}, the org this account now works in — signed in as {to}"
            ));
            return Ok(Some((to, fresh)));
        }
    };
    if let Err(e) = token::store(&vault, brand, &id, &fresh) {
        // NOT swallowed. IAM rotates on every grant and treats a re-presented
        // refresh token as a replay, revoking the whole family — so the token still
        // on disk is already dead, and the next run will have to sign in again.
        // Mark the old refresh token spent so queued waiters do not replay it.
        write_refresh_outcome(
            &mut guard,
            &RefreshOutcome {
                rt_sha256,
                at: now_unix(),
                kind: RefreshOutcomeKind::Spent,
                detail: format!("rotated credential could not be saved: {e}"),
            },
        );
        crate::warn(&format!(
            "could not save the refreshed {id} credential ({e}) — this run is fine, but you \
             will have to run `{}` again",
            relogin(brand, &id)
        ));
    } else {
        clear_refresh_outcome(&mut guard);
    }
    Ok(Some((id, fresh)))
}

/// What a refreshed credential is to the identity it was spent for.
#[derive(Debug)]
enum Adopted {
    /// The same identity: file it where it was.
    Same(TokenSet),
    /// The same person under a new identity: IAM moved them (a founder moves into
    /// the org they found, re-keyed from `<old>/<name>` to `<org>/<name>`), and the
    /// credential belongs under the identity it now names.
    Moved(Identity, TokenSet),
}

/// Accept a refreshed credential for `id`, or refuse it. PURE.
///
/// A refresh returns a newly minted access token, and nothing obliges the server
/// to put the same claims in it. `active_token_in` fails CLOSED when a slot's
/// contents name a different principal, so filing a re-labelled token under the
/// old key would poison that slot: every later read would bail until the user
/// worked out that only `hanzo auth login` clears it.
///
/// One relabel is IAM's own and is followed: the same person (`sub`) under a new
/// `owner`, which is what moving a founder into the org they found does. The
/// identity is re-keyed, not replaced, so the active pointer follows the person
/// rather than switching to anyone else. Never into or out of the `admin` org:
/// SuperAdmin is an identity a person signs in to on purpose, never one a refresh
/// hands them. Any other relabel is refused, where the reason is still known.
fn adopted(brand: &str, id: &Identity, fresh: TokenSet) -> Result<Adopted> {
    issued(brand, &fresh.access_token)?;
    let claimed = Identity::from_access_token(&fresh.access_token)
        .context("identifying the refreshed credential")?;
    if &claimed == id {
        return Ok(Adopted::Same(fresh));
    }
    if moved(id, &claimed, &fresh) {
        return Ok(Adopted::Moved(claimed, fresh));
    }
    bail!(
        "the refreshed {brand} credential identifies as {claimed}, not {id} — refusing to \
         file it; run `{}`",
        relogin(brand, id)
    )
}

/// Whether `to` is `from` re-keyed by IAM: the same name and person in a different
/// org, neither of them the SuperAdmin org. PURE. The person is the `sub` the
/// refreshed credential states, which IAM keeps across the move; a credential that
/// states none is not followed.
fn moved(from: &Identity, to: &Identity, fresh: &TokenSet) -> bool {
    const SUPERADMIN: &str = "admin";
    from.name == to.name
        && from.owner != to.owner
        && from.owner != SUPERADMIN
        && to.owner != SUPERADMIN
        && super::identity::subject(&fresh.access_token).is_some()
}

/// File `tokens` under `to` and retire `from`, the identity IAM moved: the new
/// credential is stored first, then the index re-keys in one write — `to` takes
/// `from`'s place, and the active pointer with it when it was there — and only
/// then is `from`'s secret dropped. An interruption anywhere leaves the person
/// signed in under one of the two keys, never neither.
fn moved_in(
    v: &dyn Vault,
    cfg: &mut Config,
    brand: &str,
    from: &Identity,
    to: &Identity,
    tokens: &TokenSet,
) -> Result<()> {
    token::store(v, brand, to, tokens)?;
    cfg.update(|c| {
        c.auth
            .identities
            .retain(|i| !(i.brand == brand && i.owner == from.owner && i.name == from.name));
        index(c, brand, to);
        let was_default =
            c.auth.active.get(brand).map(String::as_str) == Some(from.to_string().as_str());
        let was_chosen = chosen_in(c, brand, from);
        unset_active(c, brand, from);
        if was_default {
            set_active(c, brand, to);
        } else if was_chosen {
            set_active_in(c, brand, to);
        }
        Ok(())
    })?;
    token::take(v, brand, from)?;
    Ok(())
}

/// The realm `brand` is on the ACTIVE network — THE one place a network decides
/// which credentials a command may file, find and send.
///
/// Every function here that takes a brand resolves it through this, so no
/// caller can reach another network's identities, whatever it passes: on devnet
/// `hanzo` is `hanzo@id-dev.hanzo.ai`, a credential hanzo.ai signed is not in
/// that realm, and no other brand has one. A realm passed back in (the detached
/// account menu, a session's token helper) must be the one the active network
/// names. A network that names no issuer is sent no credential at all.
pub(crate) fn realm(cfg: &Config, brand: &str) -> Result<String> {
    let network = crate::commands::network::active(cfg);
    let Some(issuer) = network.iam.as_deref() else {
        bail!(
            "the network {} names no issuer, so no credential is sent to it; name the one its \
             API trusts with `hanzo network add {} … --iam <origin>`",
            network.name,
            network.name
        );
    };
    let want = paths::realm(paths::brand_of(brand), issuer)?;
    if brand != paths::brand_of(brand) && brand != want {
        bail!(
            "{brand} is not a realm of the active network {} ({want})",
            network.name
        );
    }
    Ok(want)
}

/// Refuse an OAuth application (`client_credentials`, e.g. `hanzo/hanzo-grid`)
/// token in the human user credential vault. Machine credentials belong in
/// `HANZO_TOKEN_COMMAND` / `HANZO_API_KEY`, never as a signed-in user slot.
fn human(realm: &str, id: &Identity, access_token: &str) -> Result<()> {
    if identity::is_application(access_token) {
        bail!(
            "{id} is an OAuth application (`client_credentials`), not a human user — refusing to \
             store or use it in the user credential vault. Remove any existing slot with \
             `hanzo auth logout {id}{}` and sign in as a user with `hanzo auth login{}` \
             (pass machine credentials via `HANZO_TOKEN_COMMAND` or `HANZO_API_KEY`)",
            brand_flag(realm),
            brand_flag(realm)
        );
    }
    Ok(())
}

/// Refuse a credential its realm's issuer did not sign, by the token's own
/// `iss`: one filed in a realm is one sent to that realm's network, so a
/// hanzo.ai credential is never filed where devnet would receive it, nor a
/// devnet one where mainnet would. A token that states no issuer is held to
/// this only in a network's own realm, where every credential states one.
fn issued(realm: &str, access_token: &str) -> Result<()> {
    let Some(origin) = paths::server_url_for_brand(realm) else {
        return Ok(()); // an unknown brand is refused by `oauth::server_url`
    };
    match identity::issuer(access_token) {
        Some(iss) if paths::trusts(realm, &iss) => Ok(()),
        None if !realm.contains('@') => Ok(()),
        stated => bail!(
            "this credential was issued by {}, and {realm} signs in at {origin} — refusing to \
             file or send it; run `hanzo auth login{}`",
            stated.as_deref().unwrap_or("no stated issuer"),
            brand_flag(realm)
        ),
    }
}

/// `hanzo auth login` for `id`'s org: through that org's own client, which is
/// plain `hanzo auth login` only for the org the default client serves.
fn sign_in(brand: &str, id: &Identity, tail: &str) -> String {
    let org = if oauth::client(Some(&id.owner)) == oauth::client(None) {
        String::new()
    } else {
        format!(" --as {}", id.owner)
    };
    format!("hanzo{org} auth login{tail}{}", brand_flag(brand))
}

/// The command that signs `id` in again. Named, so the sign-in comes back as
/// this identity and not whichever account the browser holds.
pub(crate) fn relogin(brand: &str, id: &Identity) -> String {
    sign_in(brand, id, &format!(" --account {id}"))
}

/// The command that signs in as a different account than `id`: hanzo.ai asks
/// which, through the same client `id` came from.
pub(crate) fn choose(brand: &str, id: &Identity) -> String {
    sign_in(brand, id, "")
}

/// Whether this access token is spent, or close enough that spending it would
/// race. PURE.
///
/// The access token IS a JWT, so its own `exp` is the authority — there is no
/// second copy of the expiry to drift from it, and `expires_in` (a duration with
/// no anchor) cannot answer this at all. Refreshes SLIGHTLY EARLY: a token that
/// passes this check and expires in flight is the same failure it exists to
/// remove. A token whose `exp` cannot be read is treated as LIVE — validity is
/// the server's call, and refusing to send something we merely cannot parse
/// would break a caller for our own lack of understanding.
fn expiring(access_token: &str, now: i64) -> bool {
    const SKEW: i64 = 300;
    jwt_exp(access_token).is_some_and(|exp| exp - SKEW <= now)
}

/// Whether this access token has already run out, by its own `exp`. PURE but
/// for the clock. A token with no readable `exp` is not called spent: the server
/// is the one that knows.
pub fn spent(access_token: &str) -> bool {
    spent_at(access_token, now_unix())
}

fn spent_at(access_token: &str, now: i64) -> bool {
    jwt_exp(access_token).is_some_and(|exp| exp <= now)
}

/// Seconds since the epoch, without pulling in a clock abstraction for one read.
pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The `exp` claim of a JWT, or None if it is not one / carries no exp.
///
/// Deliberately does NOT verify the signature: this decides whether to spend a
/// refresh token, not whether to trust the contents. The server verifies.
pub(crate) fn jwt_exp(token: &str) -> Option<i64> {
    use base64::Engine;
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("exp")?.as_i64()
}

/// Resolve the credential for a SPECIFIC held identity — the read-only fan-out
/// the stacked usage view needs (every identity's OWN balance, read with its OWN
/// token). This is NOT `active_token`: it never consults, and never moves, the
/// active pointer, and it never falls back. `None` means we do not hold `id`'s
/// credential (revoked / keychain wiped) — exactly as `active_token` reports the
/// active one; it never reaches for another identity's token. `id` must be one we
/// INDEX, so a caller cannot address an arbitrary keychain slot through it.
pub fn token_for(cfg: &Config, brand: &str, id: &Identity) -> Result<Option<TokenSet>> {
    token_for_in(&*token::vault()?, cfg, brand, id)
}

/// Set the active identity for `brand`.
pub fn switch(cfg: &mut Config, brand: &str, sel: Option<Selector>) -> Result<Identity> {
    switch_in(&*token::vault()?, cfg, brand, sel)
}

/// What a removal DROPPED: the identity, and the credential that was filed for
/// it. The store is local-only — it never talks to IAM — so it hands the
/// credential back to the caller, who is the last thing able to tell the server
/// to stop honouring it, as the client it was issued to. A `None` is an identity
/// whose credential was already gone.
#[derive(Debug)]
pub struct Removed {
    pub id: Identity,
    pub held: Option<TokenSet>,
}

impl From<(Identity, Option<TokenSet>)> for Removed {
    fn from((id, held): (Identity, Option<TokenSet>)) -> Self {
        Removed { id, held }
    }
}

/// Remove ONE identity: its keychain entry and its index row.
pub fn remove(cfg: &mut Config, brand: &str, sel: Option<Selector>) -> Result<Removed> {
    remove_in(&*token::vault()?, cfg, brand, sel)
}

/// Remove EVERY identity for `brand` (`hanzo auth logout --all`).
pub fn remove_all(cfg: &mut Config, brand: &str) -> Result<Vec<Removed>> {
    remove_all_in(&*token::vault()?, cfg, brand)
}

/// Every identity known for `brand`, in stable display order.
pub fn list(cfg: &Config, brand: &str) -> Vec<Identity> {
    let Ok(brand) = realm(cfg, brand) else {
        return Vec::new();
    };
    let mut ids: Vec<Identity> = cfg
        .auth
        .identities
        .iter()
        .filter(|i| i.brand == brand)
        .filter_map(|i| format!("{}/{}", i.owner, i.name).parse::<Selector>().ok())
        .filter_map(|s| match s {
            Selector::Exact(id) => Some(id),
            Selector::Owner(_) => None,
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Whether a held credential can still speak: its access token has not run out,
/// or a refresh token can renew it. A credential that cannot is a sign-out, not
/// an account. The server has the last word: a refresh IAM refuses is recorded
/// beside the credential (`RefreshOutcome`), and from then on it is signed out
/// for every reader of the store.
pub fn alive(brand: &str, id: &Identity, held: &TokenSet) -> bool {
    alive_at(credentials().as_deref(), brand, id, held)
}

fn alive_at(at: Option<&Path>, brand: &str, id: &Identity, held: &TokenSet) -> bool {
    !spent(&held.access_token)
        || held
            .refresh_token
            .as_deref()
            .is_some_and(|rt| !refused(at, brand, id, rt))
}

/// The credential file this machine's store is, or `None` when it has none to say.
fn credentials() -> Option<PathBuf> {
    FileVault::resolve().ok().map(|v| v.path().to_path_buf())
}

/// Whether a refresh already learned that IAM refuses this refresh token. Read
/// without the lock: a torn read is no outcome, and the next refresh learns it.
fn refused(at: Option<&Path>, brand: &str, id: &Identity, refresh_token: &str) -> bool {
    let Some(at) = at else { return false };
    let file = hanzo_identity::lock::lock_path(&token::refresh_subject_for(at, &slot_tag(brand, id)));
    std::fs::read_to_string(file)
        .ok()
        .and_then(|raw| serde_json::from_str::<RefreshOutcome>(raw.trim()).ok())
        .is_some_and(|o| {
            matches!(o.kind, RefreshOutcomeKind::Spent) && o.rt_sha256 == sha256_hex(refresh_token)
        })
}

/// If the held refresh token's most recent failure was a transient gateway/network
/// error (`502`/`503`/`504`/timeout/reset), return that clear message instead of
/// misleadingly telling the user they are signed out.
fn recent_transient_at(
    at: Option<&Path>,
    brand: &str,
    id: &Identity,
    refresh_token: &str,
) -> Option<String> {
    let at = at?;
    let file = hanzo_identity::lock::lock_path(&token::refresh_subject_for(at, &slot_tag(brand, id)));
    let outcome = std::fs::read_to_string(file)
        .ok()
        .and_then(|raw| serde_json::from_str::<RefreshOutcome>(raw.trim()).ok())?;
    if matches!(outcome.kind, RefreshOutcomeKind::Transient)
        && outcome.rt_sha256 == sha256_hex(refresh_token)
    {
        Some(outcome.detail)
    } else {
        None
    }
}

/// Message for an access token that is still expired after [`active_token`]:
/// surfaces the transient gateway outage message when refresh failed due to
/// `502`/`503`/`504`/network error (preserving the session), and only reports
/// `signed out` when no transient outage is responsible.
pub(crate) fn expired_token_message(
    cfg: &Config,
    brand: &str,
    id: &Identity,
    held: &TokenSet,
) -> String {
    let resolved = realm(cfg, brand).unwrap_or_else(|_| brand.to_string());
    if let Some(rt) = held.refresh_token.as_deref() {
        if let Some(msg) = recent_transient_at(credentials().as_deref(), &resolved, id, rt) {
            return msg;
        }
    }
    signed_out(&resolved, id)
}

/// The identities of `brand` that are signed in: indexed, with a credential held
/// that [`alive`]. THE one reading of "signed in" every account list uses; an
/// identity the index remembers and the vault does not hold is signed out.
pub fn live(cfg: &Config, brand: &str) -> Vec<Identity> {
    let Ok(v) = token::vault() else {
        return Vec::new();
    };
    live_in(&*v, credentials().as_deref(), cfg, brand)
}

fn live_in(v: &dyn Vault, at: Option<&Path>, cfg: &Config, brand: &str) -> Vec<Identity> {
    list(cfg, brand)
        .into_iter()
        .filter(|id| {
            token_for_in(v, cfg, brand, id)
                .ok()
                .flatten()
                .is_some_and(|held| alive_at(at, brand, id, &held))
        })
        .collect()
}

/// Every identity for `brand` as JSON, the active one marked: `key`, `owner`,
/// `subject` (the address its stored token claims), `expiry` (that token's, unix
/// seconds), `active` and `live` (signed in: [`alive`]). The data behind `hanzo
/// auth list --json`; no token is in it and no network is asked.
pub fn identities_json(cfg: &Config, brand: &str) -> Result<String> {
    identities_json_in(&*token::vault()?, credentials().as_deref(), cfg, brand)
}

fn identities_json_in(v: &dyn Vault, at: Option<&Path>, cfg: &Config, brand: &str) -> Result<String> {
    let brand: &str = &realm(cfg, brand)?;
    oauth::server_url(brand)?; // reject unknown brands before touching the keychain
    let default = active(cfg, brand);
    let rows: Vec<serde_json::Value> = list(cfg, brand)
        .iter()
        .map(|id| {
            let held = token_for_in(v, cfg, brand, id).ok().flatten();
            let mut row = serde_json::json!({
                "key": id.to_string(),
                "owner": id.owner,
                "subject": held.as_ref().and_then(|t| identity::email(&t.access_token)).unwrap_or_default(),
                "active": Some(id) == default.as_ref(),
                "live": held.as_ref().is_some_and(|t| alive_at(at, brand, id, t)),
            });
            if let Some(exp) = held.as_ref().and_then(|t| jwt_exp(&t.access_token)) {
                row["expiry"] = exp.into();
            }
            row
        })
        .collect();
    Ok(serde_json::to_string_pretty(&rows)?)
}

/// The active identity for `brand`, if one is set AND still indexed. A pointer
/// at an unknown identity resolves to `None` — it never falls through to another.
pub fn active(cfg: &Config, brand: &str) -> Option<Identity> {
    let brand: &str = &realm(cfg, brand).ok()?;
    let raw = cfg.auth.active.get(brand)?;
    let id = match raw.parse::<Selector>().ok()? {
        Selector::Exact(id) => id,
        Selector::Owner(_) => return None,
    };
    list(cfg, brand).contains(&id).then_some(id)
}

/// The identity active within `org`: that org's own choice when it names an
/// identity held there, else the default when it lives there, else the only one
/// held there. `None` when several are held and none was chosen.
pub fn active_in(cfg: &Config, brand: &str, org: &str) -> Option<Identity> {
    let brand: &str = &realm(cfg, brand).ok()?;
    let held: Vec<Identity> = list(cfg, brand)
        .into_iter()
        .filter(|i| i.owner == org)
        .collect();
    let chosen = cfg
        .auth
        .active_in
        .get(brand)
        .and_then(|orgs| orgs.get(org))
        .map(|name| Identity {
            owner: org.to_string(),
            name: name.clone(),
        })
        .filter(|id| held.contains(id));
    chosen
        .or_else(|| active(cfg, brand).filter(|a| a.owner == org))
        .or_else(|| match held.as_slice() {
            [one] => Some(one.clone()),
            _ => None,
        })
}

/// The identity a command speaks as: under `--as <org>`, the one active in that
/// org, else the default. So `--as admin` runs one command as `admin/z` beside
/// a default of `hanzo/z`, with no switch to undo. It is the person's own flag
/// choosing among their own credentials; the server still decides what that
/// identity may do.
pub fn acting(cfg: &Config, brand: &str) -> Option<Identity> {
    cfg.org
        .as_deref()
        .and_then(|org| active_in(cfg, brand, org))
        .or_else(|| active(cfg, brand))
}

/// The identity `--as <org>` speaks as, or a refusal when the acting identity
/// is not in that org, rather than answer for the one that would speak instead.
/// `None` without `--as`, or with nothing signed in. Pure: the index only.
pub fn within(cfg: &Config, brand: &str) -> Result<Option<Identity>> {
    let brand: &str = &realm(cfg, brand)?;
    let (Some(org), Some(id)) = (cfg.org.as_deref(), acting(cfg, brand)) else {
        return Ok(None);
    };
    if id.owner == org {
        return Ok(Some(id));
    }
    // Name where the org came from when it was not typed: a `default_org` or
    // `HANZO_ORG` naming a Factory org (`luxdao`) rather than the Hanzo org (`lux`)
    // reads as the CLI inventing it otherwise (hanzo-inc/cloud#1288).
    let from = match cfg.org_from {
        Some(src) if src != "--as" => format!(" ({org} is set by {src})"),
        _ => String::new(),
    };
    match list(cfg, brand).iter().filter(|i| i.owner == org).count() {
        0 => bail!(
            "you hold no {brand} identity in {org}{from}; `hanzo --as {org} auth login{}` signs one in \
             (without --as you are {id})",
            brand_flag(brand)
        ),
        n => bail!(
            "you hold {n} {brand} identities in {org}{from} and none is active; `hanzo auth switch <owner/name>` \
             picks one (without --as you are {id})"
        ),
    }
}

/// `--as owner/name` names one held identity exactly, where `--as owner` names an
/// org. For this invocation the org becomes `owner` and that org's choice becomes
/// `name`, in memory only: `acting` then resolves to the named identity, and the
/// file never hears of it. Refused when the identity is not held, never answered
/// for another. A bare `--as owner`, or none, is left alone.
pub fn pin(cfg: &mut Config, brand: &str) -> Result<()> {
    let Some(raw) = cfg.org.as_deref().filter(|org| org.contains('/')) else {
        return Ok(());
    };
    let Selector::Exact(id) = raw.parse::<Selector>()? else {
        return Ok(());
    };
    let brand: &str = &realm(cfg, brand)?;
    if !list(cfg, brand).contains(&id) {
        bail!("you hold no {brand} identity {id}; `hanzo auth list` lists them");
    }
    cfg.org = Some(id.owner.clone());
    cfg.org_from = None;
    set_active_in(cfg, brand, &id);
    Ok(())
}

/// The reserved org whose membership IS the SuperAdmin predicate, server-side.
/// Named here ONLY to explain a refusal — never to decide one.
/// Render identities for a human, marking the active one.
pub fn render(cfg: &Config, brand: &str) -> String {
    let act = active(cfg, brand);
    list(cfg, brand)
        .iter()
        .map(|id| {
            let mark = if Some(id) == act.as_ref() { "*" } else { " " };
            format!("  {mark} {id}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ---- the vault-parameterised core (unit-testable; see `token::Vault`) -------

/// [`file_in`], activating: the shape the store's own tests sign in with.
#[cfg(test)]
pub(crate) fn add_in(
    v: &dyn Vault,
    cfg: &mut Config,
    brand: &str,
    tokens: &TokenSet,
) -> Result<Identity> {
    file_in(v, cfg, brand, tokens, true)
}

pub(crate) fn file_in(
    v: &dyn Vault,
    cfg: &mut Config,
    brand: &str,
    tokens: &TokenSet,
    activate: bool,
) -> Result<Identity> {
    let brand: &str = &realm(cfg, brand)?;
    oauth::server_url(brand)?; // reject unknown brands before touching the keychain
    let id = Identity::from_access_token(&tokens.access_token)?;
    human(brand, &id, &tokens.access_token)?;
    issued(brand, &tokens.access_token)?;
    token::store(v, brand, &id, tokens)?;
    cfg.update(|c| {
        index(c, brand, &id);
        // Signing in IS the explicit user action: the identity is its org's active
        // one, and the default too when the person chose it (`login::activates`).
        set_active_in(c, brand, &id);
        if activate {
            set_active(c, brand, &id);
        }
        Ok(())
    })?;
    // An explicit login to this brand supersedes any pre-multi-identity
    // credential filed under the bare brand: the user just re-authenticated, so
    // the old blob is dead weight. This is also the escape hatch that clears a
    // legacy entry whose claims cannot be read — `hanzo auth login` always works.
    v.remove(token::legacy_key(brand))?;
    Ok(id)
}

/// Set the active identity, verifying we actually HOLD its credential.
///
/// The keychain read happens OUTSIDE `cfg.update`, and MUST stay outside.
/// `update` holds an exclusive cross-process lock across its closure, while a
/// keyring read can block for as long as a human takes: the OS keychain
/// auto-locks on idle, and reading it then opens a GUI prompt and waits (the
/// `keyring` crate sets no timeout). Reading it under the lock would stall EVERY
/// other `hanzo` process that writes config — including a `hanzo dev` whose
/// migration calls `update` — with no explanation and the prompt in another
/// window. Switching stays instant and never prompts while holding the lock.
///
/// Correctness does not need it in the transaction, because THE KEYCHAIN IS NOT
/// IN THE TRANSACTION: `token::store` and `token::take` all run outside the
/// lock, so an in-lock read would be TOCTOU anyway — a concurrent `logout` can
/// delete the credential the instant this releases. The real guarantee is the
/// in-lock re-resolve below, which catches a concurrent change and fails closed.
/// Hoisting the KEYCHAIN READ preserves every SAFETY case; the resolve itself
/// still has to happen under the lock, which is why it happens twice.
pub(crate) fn switch_in(
    v: &dyn Vault,
    cfg: &mut Config,
    brand: &str,
    sel: Option<Selector>,
) -> Result<Identity> {
    let brand: &str = &realm(cfg, brand)?;
    oauth::server_url(brand)?; // reject unknown brands before touching anything
    let target = match &sel {
        Some(s) => resolve_selector(cfg, brand, s)?,
        None => toggle_target(cfg, brand)?,
    };
    // The index is only a pointer; the credential is the thing. Switching onto an
    // indexed-but-unheld identity would print a billing org we have no token for
    // and leave every later command saying "not signed in". Never advertise money
    // we cannot verify — fail closed instead.
    if token::load(v, brand, &target)?.is_none() {
        bail!(
            "{brand} identity {target} is indexed but its credential is not in the keychain \
             — run `hanzo auth login{}` to sign in as it again",
            brand_flag(brand)
        );
    }
    cfg.update(|c| {
        // Re-RESOLVE under the lock against fresh state, and refuse if it moved.
        //
        // A membership check alone would be equivalent to this only for
        // `Selector::Exact`. For a bare owner or the toggle, membership is not
        // the only precondition — UNAMBIGUITY is too, and a concurrent login can
        // change it: `hanzo auth switch hanzo` would silently pick one where a fresh
        // resolve refuses as ambiguous. Re-resolving turns that silent divergence
        // into a fail-closed refusal, subsumes the membership check, and restores
        // parity with `remove_in`, which already re-resolves under the lock. Both
        // are pure functions of the index, so this costs nothing.
        let fresh = match &sel {
            Some(s) => resolve_selector(c, brand, s)?,
            None => toggle_target(c, brand)?,
        };
        if fresh != target {
            bail!(
                "identities on {brand} changed while switching — verified {target}, now resolves \
                 to {fresh}. Nothing changed; re-run `hanzo auth switch`."
            );
        }
        set_active(c, brand, &fresh);
        Ok(())
    })?;
    Ok(target)
}

pub(crate) fn active_token_in(
    v: &dyn Vault,
    cfg: &mut Config,
    brand: &str,
) -> Result<Option<(Identity, TokenSet)>> {
    let brand: &str = &realm(cfg, brand)?;
    oauth::server_url(brand)?; // reject unknown brands before touching the keychain
    migrate_in(v, cfg, brand)?;

    let Some(id) = acting(cfg, brand) else {
        return Ok(None);
    };
    // `--as <org>` holding identities, none of them acting: refuse by name, as
    // `within` does, never speak as the active identity of another org instead.
    if cfg
        .org
        .as_deref()
        .is_some_and(|org| id.owner != org && list(cfg, brand).iter().any(|i| i.owner == org))
    {
        within(cfg, brand)?;
    }
    // NO FALLBACK, NO CASCADE. A missing credential for the active identity
    // means unauthenticated — we never reach for another identity's token.
    let Some(tokens) = token::load(v, brand, &id)? else {
        return Ok(None);
    };
    // The slot must hold what it claims to hold. `add` files by DERIVED
    // identity, so this always holds; checking it means a hand-edited config or
    // a foreign keychain write cannot make us present the wrong principal.
    let claimed = Identity::from_access_token(&tokens.access_token)
        .context("identifying the stored credential")?;
    if claimed != id {
        bail!(
            "stored credential for {brand} identity {id} actually identifies as {claimed} — \
             refusing to use it; run `hanzo auth login{}`",
            brand_flag(brand)
        );
    }
    human(brand, &id, &tokens.access_token)?;
    issued(brand, &tokens.access_token)?;
    if let Some(org) = cfg.org.as_deref() {
        selection(&id, org, &identity::orgs(&tokens.access_token))?;
    }
    Ok(Some((id, tokens)))
}

/// Refuses an `--as <org>` selection the server would silently discard, so the
/// answer names the identity and the org instead of arriving as a 403 about
/// whichever org the call fell back to. A selection is honoured for an org the
/// token's signed membership set names, and for any org when the identity is the
/// platform's own (owner `admin`, the SuperAdmin predicate); this only explains.
fn selection(id: &Identity, org: &str, orgs: &[String]) -> Result<()> {
    // A token that names no membership set (minted before IAM signed one) says
    // nothing either way, so it is not the CLI's place to refuse.
    if orgs.is_empty() || org == id.owner || id.owner == "admin" || orgs.iter().any(|o| o == org) {
        return Ok(());
    }
    bail!(
        "{id} is not a member of org {org}, so `--as {org}` would be ignored by the server \
         (it acts in: {}). Sign in as an identity in {org} with `hanzo --as {org} auth login`, \
         or use one that belongs to it",
        orgs.join(", ")
    )
}

pub(crate) fn token_for_in(
    v: &dyn Vault,
    cfg: &Config,
    brand: &str,
    id: &Identity,
) -> Result<Option<TokenSet>> {
    let brand: &str = &realm(cfg, brand)?;
    oauth::server_url(brand)?; // reject unknown brands before touching the keychain
                               // Only ever resolve an identity we actually INDEX — the same membership
                               // `active`/`switch`/`remove` use — never an arbitrary slot a caller named.
    if !list(cfg, brand).contains(id) {
        return Ok(None);
    }
    // NO FALLBACK, NO CASCADE — a missing credential is `None`, not another
    // identity's token.
    let Some(tokens) = token::load(v, brand, id)? else {
        return Ok(None);
    };
    // The slot must hold what it CLAIMS to hold — the same fail-closed check as
    // `active_token_in`, so a hand-edited config or a foreign keychain write can
    // never make one identity's balance display under another's name.
    let claimed = Identity::from_access_token(&tokens.access_token)
        .context("identifying the stored credential")?;
    if &claimed != id {
        bail!(
            "stored credential for {brand} identity {id} actually identifies as {claimed} — \
             refusing to use it; run `hanzo auth login{}`",
            brand_flag(brand)
        );
    }
    issued(brand, &tokens.access_token)?;
    Ok(Some(tokens))
}

/// Forwards-only migration of the pre-multi-identity credential (keyed by the
/// bare brand) into its identity slot. ONE SHOT: it re-files, indexes, and
/// DELETES the old key. There is no dual-read and no compat layer behind it.
fn migrate_in(v: &dyn Vault, cfg: &mut Config, brand: &str) -> Result<Option<Identity>> {
    let legacy = token::legacy_key(brand);
    let Some(json) = v.get(legacy)? else {
        return Ok(None);
    };
    let tokens: TokenSet =
        serde_json::from_str(&json).context("reading the credential stored by an older `hanzo`")?;
    let id = Identity::from_access_token(&tokens.access_token).with_context(|| {
        format!(
            "the credential stored by an older `hanzo` carries no identity — \
             run `hanzo auth login{}` to replace it (or `hanzo auth logout --all{}` to clear it)",
            brand_flag(brand),
            brand_flag(brand)
        )
    })?;

    // Order is the crash-safety argument: write the new slot BEFORE dropping the
    // old one, so an interrupted migration re-runs cleanly and never loses the
    // only copy of a credential.
    token::store(v, brand, &id, &tokens)?;
    cfg.update(|c| {
        index(c, brand, &id);
        // Carrying a prior login forward is not a switch. If an identity is
        // already active, migration must NOT steal the pointer — that would be
        // the auto-switch this module forbids.
        //
        // This check runs INSIDE the update, i.e. against fresh on-disk state
        // under the lock. That is what makes it correct under a race: a migration
        // that started before a concurrent `hanzo auth login` finished still sees that
        // login's pointer here and leaves it alone. Deciding on the caller's
        // stale snapshot would silently revert the user's explicit choice — on
        // the real fleet, demoting them off the identity they just picked.
        if active(c, brand).is_none() {
            set_active(c, brand, &id);
        }
        Ok(())
    })?;
    v.remove(legacy)?;
    Ok(Some(id))
}

pub(crate) fn remove_in(
    v: &dyn Vault,
    cfg: &mut Config,
    brand: &str,
    sel: Option<Selector>,
) -> Result<Removed> {
    let brand: &str = &realm(cfg, brand)?;
    oauth::server_url(brand)?; // reject unknown brands before touching the keychain
                               // Resolve + de-index atomically against fresh state, THEN drop the secret.
                               // Index-first is the crash-safe order: the index is the only reference, so an
                               // interrupted logout leaves an unreferenced secret (harmless, and `login`
                               // re-files it) rather than a pointer to a credential that is already gone.
    let target = cfg.update(|c| {
        let target = match &sel {
            Some(s) => resolve_selector(c, brand, s)?,
            None => active(c, brand).ok_or_else(|| {
                anyhow!(
                    "no active identity on {brand} — name one:\n{}\n\n  hanzo auth logout <owner/name>",
                    render(c, brand)
                )
            })?,
        };
        c.auth
            .identities
            .retain(|i| !(i.brand == brand && i.owner == target.owner && i.name == target.name));
        // The pointer must never dangle at a removed identity — and must never
        // slide onto a surviving one either. Signing out of the active identity
        // leaves you signed out, not silently signed in as somebody else.
        unset_active(c, brand, &target);
        Ok(target)
    })?;
    let held = token::take(v, brand, &target)?;
    Ok((target, held).into())
}

pub(crate) fn remove_all_in(v: &dyn Vault, cfg: &mut Config, brand: &str) -> Result<Vec<Removed>> {
    let brand: &str = &realm(cfg, brand)?;
    oauth::server_url(brand)?; // reject unknown brands before touching the keychain
    let ids = cfg.update(|c| {
        let ids = list(c, brand);
        c.auth.identities.retain(|i| i.brand != brand);
        c.auth.active.remove(brand);
        c.auth.active_in.remove(brand);
        Ok(ids)
    })?;
    let mut removed = Vec::with_capacity(ids.len());
    for id in ids {
        let held = token::take(v, brand, &id)?;
        removed.push((id, held).into());
    }
    // Leave nothing addressable behind, including a pre-multi-identity blob.
    v.remove(token::legacy_key(brand))?;
    Ok(removed)
}

// ---- pure index + selection logic ------------------------------------------

/// Idempotent upsert — re-login updates in place, never duplicates a row.
fn index(cfg: &mut Config, brand: &str, id: &Identity) {
    let row = StoredIdentity {
        brand: brand.to_string(),
        owner: id.owner.clone(),
        name: id.name.clone(),
    };
    if !cfg.auth.identities.contains(&row) {
        cfg.auth.identities.push(row);
    }
}

/// Make `id` the default identity and the active one in its org.
fn set_active(cfg: &mut Config, brand: &str, id: &Identity) {
    cfg.auth.active.insert(brand.to_string(), id.to_string());
    set_active_in(cfg, brand, id);
}

/// Make `id` the active identity in its org, leaving the default and every other
/// org's choice as they were.
fn set_active_in(cfg: &mut Config, brand: &str, id: &Identity) {
    cfg.auth
        .active_in
        .entry(brand.to_string())
        .or_default()
        .insert(id.owner.clone(), id.name.clone());
}

/// Whether `id` is the identity its org's choice names.
fn chosen_in(cfg: &Config, brand: &str, id: &Identity) -> bool {
    cfg.auth
        .active_in
        .get(brand)
        .and_then(|orgs| orgs.get(&id.owner))
        == Some(&id.name)
}

/// Drop every pointer at `id`: a pointer never dangles at a removed identity,
/// and never slides onto a surviving one either.
fn unset_active(cfg: &mut Config, brand: &str, id: &Identity) {
    if cfg.auth.active.get(brand).map(String::as_str) == Some(id.to_string().as_str()) {
        cfg.auth.active.remove(brand);
    }
    if chosen_in(cfg, brand, id) {
        if let Some(orgs) = cfg.auth.active_in.get_mut(brand) {
            orgs.remove(&id.owner);
        }
        cfg.auth.active_in.retain(|_, orgs| !orgs.is_empty());
    }
}

/// Resolve a user-supplied selector against the identities that ALREADY exist.
/// Selecting is not labeling: this can only ever return a stored identity.
fn resolve_selector(cfg: &Config, brand: &str, sel: &Selector) -> Result<Identity> {
    let ids = list(cfg, brand);
    if ids.is_empty() {
        bail!(
            "not signed in to {brand} — run `hanzo auth login{}`",
            brand_flag(brand)
        );
    }
    match sel {
        Selector::Exact(id) => {
            if ids.contains(id) {
                Ok(id.clone())
            } else {
                bail!("no {brand} identity {id}. Known:\n{}", render(cfg, brand))
            }
        }
        Selector::Owner(owner) => {
            let matches: Vec<&Identity> = ids.iter().filter(|i| &i.owner == owner).collect();
            match matches.as_slice() {
                [] => bail!(
                    "no {brand} identity in org {owner}. Known:\n{}",
                    render(cfg, brand)
                ),
                [one] => Ok((*one).clone()),
                many => bail!(
                    "{owner} is ambiguous — {} identities in that org. Name one:\n{}",
                    many.len(),
                    many.iter()
                        .map(|i| format!("  {i}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
            }
        }
    }
}

/// `hanzo auth switch` with no argument: toggle when the choice is unambiguous.
fn toggle_target(cfg: &Config, brand: &str) -> Result<Identity> {
    let ids = list(cfg, brand);
    match ids.len() {
        0 => bail!("not signed in to {brand} — run `hanzo auth login{}`", brand_flag(brand)),
        1 => Ok(ids[0].clone()),
        2 => {
            let cur = active(cfg, brand).ok_or_else(|| {
                anyhow!(
                    "no active identity on {brand} — name one:\n{}\n\n  hanzo auth switch <owner/name>",
                    render(cfg, brand)
                )
            })?;
            ids.into_iter()
                .find(|i| i != &cur)
                .ok_or_else(|| anyhow!("nothing to switch to on {brand}"))
        }
        n => bail!(
            "{n} identities on {brand} — name the one you want:\n{}\n\n  hanzo auth switch <owner/name>",
            render(cfg, brand)
        ),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_selection_the_server_would_discard_is_refused_by_name() {
        let held = |s: &str| match s.parse::<Selector>().unwrap() {
            Selector::Exact(i) => i,
            _ => unreachable!(),
        };
        let id = held("hanzo/z");
        assert!(
            selection(&id, "zoo", &[]).is_ok(),
            "no signed set: not ours to refuse"
        );
        assert!(
            selection(&id, "hanzo", &["hanzo".into()]).is_ok(),
            "own org"
        );
        assert!(
            selection(&id, "lux", &["hanzo".into(), "lux".into()]).is_ok(),
            "named by the signed orgs"
        );
        let err = selection(&id, "zoo", &["hanzo".into()])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("hanzo/z is not a member of org zoo")
                && err.contains("hanzo --as zoo auth login"),
            "{err}"
        );
        assert!(
            selection(&held("admin/z"), "zoo", &["admin".into()]).is_ok(),
            "SuperAdmin selects any org"
        );
    }

    use super::*;
    use crate::iam::identity::testjwt::{claims_jwt, jwt};
    use crate::iam::token::memvault::MemVault;

    const ADMIN: &str = "admin/z";
    const ORG: &str = "hanzo/z";

    // Derived from claims, as everywhere else — there is no other way.
    fn ident(s: &str) -> Identity {
        let (owner, name) = s.split_once('/').unwrap();
        Identity::from_access_token(&jwt(owner, name)).unwrap()
    }

    fn tokens(access: &str) -> TokenSet {
        TokenSet {
            access_token: access.to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: None,
            id_token: None,
            expires_in: None,
            scope: None,
        }
    }

    /// A config that never writes to the real `~/.config/hanzo/config.toml`.
    fn cfg() -> Config {
        let mut c = Config::default();
        c.set_path_for_test(std::env::temp_dir().join(format!(
            "hanzo-store-test-{}-{:?}.toml",
            std::process::id(),
            std::thread::current().id()
        )));
        c
    }

    /// `cfg()` on devnet, whose issuer is its own.
    fn devnet() -> Config {
        let mut c = cfg();
        c.network.active = Some("devnet".into());
        c
    }

    /// A token as an issuer mints it: `iss` stated.
    fn issued_jwt(iss: &str, owner: &str, name: &str) -> String {
        claims_jwt(&format!(
            r#"{{"iss":"{iss}","owner":"{owner}","name":"{name}","sub":"u-1"}}"#
        ))
    }

    // ---- networks ------------------------------------------------------------

    /// Devnet runs unreviewed code, so a credential hanzo.ai signed is never
    /// filed where devnet would be sent it — stated issuer or none.
    #[test]
    fn devnet_refuses_a_credential_its_issuer_did_not_sign() {
        let (v, mut c) = (MemVault::new(), devnet());
        for token in [
            issued_jwt("https://hanzo.ai", "hanzo", "z"),
            jwt("hanzo", "z"),
        ] {
            let err = add_in(&v, &mut c, "hanzo", &tokens(&token))
                .unwrap_err()
                .to_string();
            assert!(err.contains("signs in at https://id-dev.hanzo.ai"), "{err}");
        }
        assert!(list(&c, "hanzo").is_empty());
    }

    /// hanzo signs in at hanzo.ai and still honours what hanzo.id signed: a
    /// credential from either is filed and sent; an issuer that is neither is
    /// refused, and no other brand takes hanzo's two.
    #[test]
    fn hanzo_files_what_either_of_its_issuers_signed() {
        let (v, mut c) = (MemVault::new(), cfg());
        for (iss, name) in [
            ("https://hanzo.ai", "a"),
            ("https://hanzo.ai/", "b"),
            ("https://hanzo.id", "c"),
        ] {
            let token = issued_jwt(iss, "hanzo", name);
            add_in(&v, &mut c, "hanzo", &tokens(&token))
                .unwrap_or_else(|e| panic!("{iss} refused: {e}"));
            let held = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
            assert_eq!(held.1.access_token, token, "{iss}");
        }
        assert_eq!(list(&c, "hanzo").len(), 3);

        for iss in [
            "https://hanzo.evil.example",
            "https://hanzo.ai.evil.example",
            "https://api.hanzo.ai",
            "http://hanzo.ai",
            "https://id-dev.hanzo.ai",
            "https://lux.id",
        ] {
            let err = add_in(&v, &mut c, "hanzo", &tokens(&issued_jwt(iss, "hanzo", "x")))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("hanzo signs in at https://hanzo.ai"),
                "{iss}: {err}"
            );
        }
        assert_eq!(list(&c, "hanzo").len(), 3, "a refused credential was filed");

        for iss in ["https://hanzo.ai", "https://hanzo.id"] {
            let err = add_in(&v, &mut c, "lux", &tokens(&issued_jwt(iss, "lux", "z")))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("lux signs in at https://lux.id"),
                "{iss}: {err}"
            );
        }
        let _ = std::fs::remove_file(c.effective_path());
    }

    #[test]
    fn application_tokens_cannot_be_filed_as_human_identities() {
        let (v, mut c) = (MemVault::new(), cfg());
        let app_tok = claims_jwt(
            r#"{"iss":"https://hanzo.id","owner":"hanzo","name":"hanzo-grid","type":"application","sub":"app:admin/hanzo-grid"}"#,
        );
        let err = add_in(&v, &mut c, "hanzo", &tokens(&app_tok))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("hanzo/hanzo-grid is an OAuth application"),
            "{err}"
        );
        assert!(list(&c, "hanzo").is_empty());

        let human_tok = issued_jwt("https://hanzo.id", "hanzo", "z");
        let id = add_in(&v, &mut c, "hanzo", &tokens(&human_tok)).unwrap();
        assert_eq!(id.to_string(), "hanzo/z");
        let _ = std::fs::remove_file(c.effective_path());
    }

    /// One network's identities are not another's: each is filed in its own
    /// realm, found only on its own network, and presented only there.
    #[test]
    fn identities_never_cross_networks() {
        let (v, mut c) = (MemVault::new(), cfg());
        let on = |c: &mut Config, network: &str| {
            let network = network.to_string();
            c.update(|x| {
                x.network.active = Some(network);
                Ok(())
            })
            .unwrap();
        };
        let prod = issued_jwt("https://hanzo.ai", "hanzo", "z");
        let own = issued_jwt("https://id-dev.hanzo.ai", "hanzo", "z");
        on(&mut c, "mainnet");
        add_in(&v, &mut c, "hanzo", &tokens(&prod)).unwrap();

        // Devnet holds nothing until signed in on devnet.
        on(&mut c, "devnet");
        assert!(active_token_in(&v, &mut c, "hanzo").unwrap().is_none());
        assert!(list(&c, "hanzo").is_empty());
        add_in(&v, &mut c, "hanzo", &tokens(&own)).unwrap();
        assert!(v.has("hanzo/hanzo/z"));
        assert!(v.has("hanzo@id-dev.hanzo.ai/hanzo/z"));
        let (_, t) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(t.access_token, own);

        // Testnet trusts hanzo.ai, so it is mainnet's realm.
        for network in ["mainnet", "testnet"] {
            on(&mut c, network);
            let (_, t) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
            assert_eq!(t.access_token, prod, "{network}");
        }
        // Mainnet's realm refuses devnet's credential as devnet's refuses hanzo.ai's.
        assert!(add_in(&v, &mut c, "hanzo", &tokens(&own)).is_err());
        let _ = std::fs::remove_file(c.effective_path());
    }

    /// A network that names no issuer is sent no credential; on devnet no brand
    /// but the default has one.
    #[test]
    fn no_issuer_no_credential_and_no_other_brand_on_devnet() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        c.network.custom.push(crate::config::StoredNetwork {
            name: "mine".into(),
            label: "mine".into(),
            network_id: 7,
            chain_id: 7,
            rpc: "https://rpc.example".into(),
            api: "https://api.example".into(),
            iam: None,
            explorer: None,
            zap: None,
        });
        c.network.bound = Some("mine".into());
        assert!(active_token_in(&v, &mut c, "hanzo").is_err());
        assert!(list(&c, "hanzo").is_empty());
        c.network.bound = Some("devnet".into());
        assert!(realm(&c, "lux").is_err());
        assert!(active_token_in(&v, &mut c, "lux").is_err());
        let _ = std::fs::remove_file(c.effective_path());
    }

    /// A realm handed back in must be the active network's: a command on mainnet
    /// cannot reach devnet's identities by naming their realm.
    #[test]
    fn a_realm_is_only_the_active_networks() {
        assert_eq!(realm(&devnet(), "hanzo").unwrap(), "hanzo@id-dev.hanzo.ai");
        assert_eq!(
            realm(&devnet(), "hanzo@id-dev.hanzo.ai").unwrap(),
            "hanzo@id-dev.hanzo.ai"
        );
        assert_eq!(realm(&cfg(), "hanzo").unwrap(), "hanzo");
        assert!(realm(&cfg(), "hanzo@id-dev.hanzo.ai").is_err());
        assert!(realm(&devnet(), "hanzo@evil.example").is_err());
    }

    fn sel(s: &str) -> Option<Selector> {
        Some(s.parse::<Selector>().unwrap())
    }

    /// Sign in as both of z@hanzo.ai's provisioned identities.
    fn both(v: &MemVault, c: &mut Config) {
        add_in(v, c, "hanzo", &tokens(&jwt("admin", "z"))).unwrap();
        add_in(v, c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
    }

    /// A sign-in nobody chose files the account beside the active identity
    /// and leaves the active one where it was; a chosen one takes its place.
    #[test]
    fn filing_unasked_keeps_the_active_identity() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        let other = file_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "grundy")), false).unwrap();
        assert_eq!(other.to_string(), "hanzo/grundy");
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), "hanzo/z");
        assert!(
            list(&c, "hanzo").contains(&other),
            "the account was not filed"
        );
        assert!(token_for_in(&v, &c, "hanzo", &other).unwrap().is_some());

        file_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "grundy")), true).unwrap();
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), "hanzo/grundy");
    }

    // ---- the incident ------------------------------------------------------

    /// THE regression: a second login must not clobber the first.
    #[test]
    fn two_identities_coexist_and_the_second_login_does_not_clobber_the_first() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);

        assert_eq!(
            list(&c, "hanzo")
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>(),
            vec![ADMIN, ORG]
        );
        // Both credentials are still addressable — the incident was that the
        // SuperAdmin token was unreachable from the CLI.
        assert!(v.has("hanzo/admin/z"));
        assert!(v.has("hanzo/hanzo/z"));
        // The most recent login is active.
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
    }

    /// Switching identity switches the BILLING org for free: `owner` is the
    /// billing key, so there is no billing selector to get out of sync.
    #[test]
    fn switch_flips_the_active_identity_and_therefore_the_billing_org() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        assert_eq!(active(&c, "hanzo").unwrap().owner, "hanzo");

        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();

        let (id, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ADMIN);
        // `owner == "admin"` is the SuperAdmin predicate the commerce gate reads
        // server-side — reachable from the CLI at last.
        assert_eq!(id.owner, "admin");
        assert_eq!(tok.access_token, jwt("admin", "z"));
    }

    /// EVERY consumer resolves through this one seam, so asserting the seam
    /// asserts all of them. The structural half of this claim (that no consumer
    /// bypasses it) is pinned by `no_consumer_bypasses_the_active_identity_seam`.
    #[test]
    fn every_consumer_follows_the_active_identity() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);

        for want in [ADMIN, ORG, ADMIN] {
            switch_in(&v, &mut c, "hanzo", sel(want)).unwrap();
            // The `hanzo dev` routing bearer, the wallet's cloud-custody bearer
            // and `whoami` all call exactly this.
            let (id, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
            assert_eq!(id.to_string(), want);
            assert_eq!(tok.access_token, jwt(&id.owner, &id.name));
        }
    }

    /// `--as <org>` speaks as the identity held there for that one command and
    /// moves nothing: the active identity is untouched, and an org with no held
    /// identity leaves the active one speaking.
    #[test]
    fn as_an_org_speaks_as_its_identity_without_switching() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        c.org = Some("admin".into());
        let (id, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ADMIN);
        assert_eq!(tok.access_token, jwt("admin", "z"));
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);

        c.org = Some("lux".into());
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ORG);
    }

    /// `--as owner/name` speaks as exactly that identity, among several in one org,
    /// and moves nothing; one that is not held is refused, not substituted.
    #[test]
    fn as_owner_slash_name_speaks_as_that_identity_exactly() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "ops"))).unwrap();
        switch_in(&v, &mut c, "hanzo", sel(ORG)).unwrap();
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);

        c.org = Some("hanzo/ops".into());
        pin(&mut c, "hanzo").unwrap();
        assert_eq!(
            c.org.as_deref(),
            Some("hanzo"),
            "the org is what rides as X-Org-Id"
        );
        let (id, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(
            (id.to_string().as_str(), tok.access_token),
            ("hanzo/ops", jwt("hanzo", "ops"))
        );

        // Nothing moved: the default is the same.
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);

        c.org = Some("hanzo/nobody".into());
        let err = pin(&mut c, "hanzo").unwrap_err().to_string();
        assert!(
            err.contains("you hold no hanzo identity hanzo/nobody"),
            "{err}"
        );

        // A bare org, or none, is `--as` as it was.
        c.org = Some("admin".into());
        pin(&mut c, "hanzo").unwrap();
        assert_eq!(c.org.as_deref(), Some("admin"));
    }

    /// `auth list --json` is the held identities as data: key, owner, the address
    /// and expiry their tokens claim, and which is the default. No token in it.
    #[test]
    fn the_list_as_json_names_every_identity_and_marks_the_default() {
        let (v, mut cfg) = (MemVault::new(), cfg());
        for who in [
            r#"{"owner":"hanzo","name":"a","email":"a@hanzo.ai","exp":2000000000}"#,
            r#"{"owner":"hanzo","name":"z","email":"z@hanzo.ai"}"#,
        ] {
            add_in(&v, &mut cfg, "hanzo", &tokens(&claims_jwt(who))).unwrap();
        }
        let out = identities_json_in(&v, None, &cfg, "hanzo").unwrap();
        let rows: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            rows,
            serde_json::json!([
                {"key": "hanzo/a", "owner": "hanzo", "subject": "a@hanzo.ai", "expiry": 2000000000, "active": false, "live": true},
                {"key": "hanzo/z", "owner": "hanzo", "subject": "z@hanzo.ai", "active": true, "live": true},
            ])
        );
        assert!(!out.contains("eyJ"), "no token in the list");
    }

    /// Signed in is a fact about the vault, not the index: an identity the index
    /// remembers whose credential is gone, or ran out with nothing to renew it,
    /// is signed out, and `auth list --json` says so.
    #[test]
    fn an_identity_is_live_only_while_its_credential_can_speak() {
        let (v, mut c) = (MemVault::new(), cfg());
        let held = |who: &str, exp: i64| {
            tokens(&claims_jwt(&format!(
                r#"{{"owner":"hanzo","name":"{who}","sub":"u-1","exp":{exp}}}"#
            )))
        };
        add_in(&v, &mut c, "hanzo", &held("fresh", 2_000_000_000)).unwrap();
        let mut renewable = held("renewable", 1_000_000_000);
        renewable.refresh_token = Some("rt".into());
        file_in(&v, &mut c, "hanzo", &renewable, false).unwrap();
        file_in(&v, &mut c, "hanzo", &held("spent", 1_000_000_000), false).unwrap();
        let gone = file_in(&v, &mut c, "hanzo", &held("gone", 2_000_000_000), false).unwrap();
        v.remove(&token::key("hanzo", &gone)).unwrap();

        let live: Vec<String> = live_in(&v, None, &c, "hanzo").iter().map(|i| i.to_string()).collect();
        assert_eq!(live, ["hanzo/fresh", "hanzo/renewable"]);

        let rows: serde_json::Value =
            serde_json::from_str(&identities_json_in(&v, None, &c, "hanzo").unwrap()).unwrap();
        let flags: Vec<(String, bool)> = rows
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["key"].as_str().unwrap().into(), r["live"].as_bool().unwrap()))
            .collect();
        assert_eq!(
            flags,
            [
                ("hanzo/fresh".into(), true),
                ("hanzo/gone".into(), false),
                ("hanzo/renewable".into(), true),
                ("hanzo/spent".into(), false),
            ]
        );
    }

    /// A refresh IAM refused is learned once and is a sign-out for every reader of
    /// the store: the identity stops being live, until a new sign-in brings a new
    /// refresh token.
    #[test]
    fn a_refresh_iam_refused_signs_the_identity_out_for_every_reader() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("credentials");
        let id = ident(ORG);
        let mut held = tokens(&claims_jwt(
            r#"{"owner":"hanzo","name":"z","sub":"u-1","exp":1000000000}"#,
        ));
        held.refresh_token = Some("rt-1".into());
        assert!(alive_at(Some(&at), "hanzo", &id, &held), "nothing learned yet");

        let outcome = RefreshOutcome {
            rt_sha256: sha256_hex("rt-1"),
            at: 1,
            kind: RefreshOutcomeKind::Spent,
            detail: "invalid_grant".into(),
        };
        let file = hanzo_identity::lock::lock_path(&token::refresh_subject_for(&at, &slot_tag("hanzo", &id)));
        std::fs::write(&file, serde_json::to_vec(&outcome).unwrap()).unwrap();
        assert!(!alive_at(Some(&at), "hanzo", &id, &held), "refused: signed out");

        held.refresh_token = Some("rt-2".into());
        assert!(alive_at(Some(&at), "hanzo", &id, &held), "a new sign-in is a new refresh token");
        held.access_token = tokens(&claims_jwt(
            r#"{"owner":"hanzo","name":"z","sub":"u-1","exp":4000000000}"#,
        ))
        .access_token;
        held.refresh_token = Some("rt-1".into());
        assert!(alive_at(Some(&at), "hanzo", &id, &held), "an access token that still speaks");
    }

    /// A session is renewed through the client of the org it belongs to.
    #[test]
    fn signing_in_again_names_the_identitys_own_org() {
        assert_eq!(
            relogin("hanzo", &ident(ADMIN)),
            "hanzo --as admin auth login --account admin/z"
        );
        assert_eq!(
            relogin("hanzo", &ident(ORG)),
            "hanzo auth login --account hanzo/z"
        );
        assert_eq!(choose("hanzo", &ident(ORG)), "hanzo auth login");
        assert_eq!(
            choose("hanzo", &ident(ADMIN)),
            "hanzo --as admin auth login"
        );
        assert_eq!(
            relogin("lux", &ident("lux/a")),
            "hanzo --as lux auth login --account lux/a --brand lux"
        );
        let err = adopted("hanzo", &ident(ADMIN), tokens(&jwt("hanzo", "z"))).unwrap_err();
        assert!(
            err.to_string()
                .contains("run `hanzo --as admin auth login --account admin/z`"),
            "{err}"
        );
    }

    /// `--as` naming an org with no identity held there is refused by name,
    /// never answered for the identity that would speak instead.
    #[test]
    fn as_an_org_you_hold_no_identity_in_is_refused_not_substituted() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        c.org = Some("admin".into());
        let err = within(&c, "hanzo").unwrap_err().to_string();
        assert!(err.contains("no hanzo identity in admin"), "{err}");
        assert!(err.contains("hanzo --as admin auth login"), "{err}");
        assert!(err.contains("without --as you are hanzo/z"), "{err}");

        add_in(&v, &mut c, "hanzo", &tokens(&jwt("admin", "z"))).unwrap();
        switch_in(&v, &mut c, "hanzo", sel(ORG)).unwrap();
        assert_eq!(within(&c, "hanzo").unwrap(), Some(ident(ADMIN)));

        add_in(&v, &mut c, "hanzo", &tokens(&jwt("admin", "ops"))).unwrap();
        switch_in(&v, &mut c, "hanzo", sel(ORG)).unwrap();
        assert_eq!(
            within(&c, "hanzo").unwrap(),
            Some(ident("admin/ops")),
            "the latest sign-in in admin"
        );
        // An index written before orgs had a choice of their own names none.
        c.auth.active_in.clear();
        let err = within(&c, "hanzo").unwrap_err().to_string();
        assert!(err.contains("2 hanzo identities in admin"), "{err}");

        c.org = Some("hanzo".into());
        assert_eq!(within(&c, "hanzo").unwrap(), Some(ident(ORG)));
        c.org = None;
        assert_eq!(within(&c, "hanzo").unwrap(), None);
    }

    /// An org nobody typed (`default_org`, `HANZO_ORG`) is named with its source
    /// in the refusal; a typed `--as` adds nothing.
    #[test]
    fn a_refused_org_names_the_setting_that_chose_it() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        c.org = Some("luxdao".into());
        c.org_from = Some("HANZO_ORG");
        let err = within(&c, "hanzo").unwrap_err().to_string();
        assert!(
            err.contains("no hanzo identity in luxdao (luxdao is set by HANZO_ORG)"),
            "{err}"
        );
        c.org_from = Some("--as");
        let err = within(&c, "hanzo").unwrap_err().to_string();
        assert!(err.contains("no hanzo identity in luxdao;"), "{err}");
    }

    /// The token every command sends obeys the same rule: `--as` an org holding
    /// several identities, none of them active, refuses, and never sends the
    /// active identity's token (a SuperAdmin's) with that org's header. Only an
    /// index written before orgs had a choice of their own is in that state.
    #[test]
    fn as_an_org_with_no_active_identity_sends_no_token() {
        let (v, mut c) = (MemVault::new(), cfg());
        for (owner, name) in [("hanzo", "z"), ("hanzo", "a"), ("admin", "z")] {
            add_in(&v, &mut c, "hanzo", &tokens(&jwt(owner, name))).unwrap();
        }
        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();
        c.auth.active_in.clear();
        c.org = Some("hanzo".into());
        let err = active_token_in(&v, &mut c, "hanzo")
            .unwrap_err()
            .to_string();
        assert!(err.contains("2 hanzo identities in hanzo"), "{err}");

        switch_in(&v, &mut c, "hanzo", sel(ORG)).unwrap();
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ORG);
    }

    /// The incident: `hanzo --as hanzo auth login` filed hanzo/z, said
    /// `--as hanzo` speaks as hanzo/z, and the next `--as hanzo` command refused
    /// because four identities were held there and none was active. A sign-in is
    /// its org's active identity whether or not it moves the default.
    #[test]
    fn a_sign_in_is_its_orgs_active_identity() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("admin", "z"))).unwrap();
        for name in ["a", "b", "c"] {
            file_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", name)), false).unwrap();
        }
        c.org = Some("hanzo".into());
        file_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z")), false).unwrap();

        assert_eq!(
            active(&c, "hanzo").unwrap().to_string(),
            ADMIN,
            "the default stays"
        );
        let (id, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ORG);
        assert_eq!(tok.access_token, jwt("hanzo", "z"));
        assert_eq!(within(&c, "hanzo").unwrap(), Some(ident(ORG)));

        // Signing in as another identity of that org moves that org's choice.
        file_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "b")), false).unwrap();
        assert_eq!(active_in(&c, "hanzo", "hanzo"), Some(ident("hanzo/b")));
    }

    /// `use` sets the default and its org's choice, and leaves every other org's
    /// choice alone: it used to clear org A's the moment org B was selected.
    #[test]
    fn use_moves_one_orgs_choice_and_no_other() {
        let (v, mut c) = (MemVault::new(), cfg());
        for (owner, name) in [
            ("hanzo", "z"),
            ("hanzo", "a"),
            ("admin", "z"),
            ("admin", "ops"),
        ] {
            add_in(&v, &mut c, "hanzo", &tokens(&jwt(owner, name))).unwrap();
        }
        switch_in(&v, &mut c, "hanzo", sel("hanzo/z")).unwrap();
        switch_in(&v, &mut c, "hanzo", sel("admin/ops")).unwrap();
        assert_eq!(active(&c, "hanzo"), Some(ident("admin/ops")));
        assert_eq!(active_in(&c, "hanzo", "admin"), Some(ident("admin/ops")));
        assert_eq!(
            active_in(&c, "hanzo", "hanzo"),
            Some(ident("hanzo/z")),
            "hanzo's choice survived"
        );

        c.org = Some("hanzo".into());
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), "hanzo/z");

        // Restoring the default (`use admin/z`) is the report's case.
        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(
            id.to_string(),
            "hanzo/z",
            "--as hanzo still speaks as hanzo/z"
        );
        c.org = Some("admin".into());
        assert_eq!(within(&c, "hanzo").unwrap(), Some(ident(ADMIN)));

        // Selecting in org A moves the default and A, and B stays.
        switch_in(&v, &mut c, "hanzo", sel("hanzo/a")).unwrap();
        assert_eq!(active(&c, "hanzo"), Some(ident("hanzo/a")));
        assert_eq!(active_in(&c, "hanzo", "admin"), Some(ident(ADMIN)));
        assert_eq!(active_in(&c, "hanzo", "hanzo"), Some(ident("hanzo/a")));
    }

    /// Signing out of an org's active identity leaves that org with none
    /// (several held), and every other org as it was: no sliding onto a survivor.
    #[test]
    fn logout_clears_only_its_orgs_choice() {
        let (v, mut c) = (MemVault::new(), cfg());
        for (owner, name) in [
            ("hanzo", "z"),
            ("hanzo", "a"),
            ("hanzo", "b"),
            ("admin", "z"),
        ] {
            add_in(&v, &mut c, "hanzo", &tokens(&jwt(owner, name))).unwrap();
        }
        switch_in(&v, &mut c, "hanzo", sel("hanzo/z")).unwrap();
        remove_in(&v, &mut c, "hanzo", sel("hanzo/z")).unwrap();
        assert_eq!(active_in(&c, "hanzo", "hanzo"), None);
        assert_eq!(active_in(&c, "hanzo", "admin"), Some(ident(ADMIN)));
        c.org = Some("hanzo".into());
        assert!(
            active_token_in(&v, &mut c, "hanzo").unwrap().is_none(),
            "no survivor speaks for hanzo"
        );

        remove_all_in(&v, &mut c, "hanzo").unwrap();
        assert!(c.auth.active_in.is_empty());
    }

    /// An org whose identity IAM moved keeps its choice on the moved identity.
    #[test]
    fn a_moved_identity_keeps_its_orgs_choice() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "x"))).unwrap();
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "y"))).unwrap();
        file_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "x")), false).unwrap();
        assert_eq!(active_in(&c, "hanzo", "hanzo"), Some(ident("hanzo/x")));
        moved_in(
            &v,
            &mut c,
            "hanzo",
            &ident("hanzo/x"),
            &ident("lux/x"),
            &tokens(&jwt("lux", "x")),
        )
        .unwrap();
        assert_eq!(active_in(&c, "hanzo", "lux"), Some(ident("lux/x")));
        assert_eq!(
            active_in(&c, "hanzo", "hanzo"),
            Some(ident("hanzo/y")),
            "the lone survivor"
        );
    }

    // ---- token_for: read-only per-identity resolution (the usage fan-out) ---

    /// `token_for` resolves a HELD identity's OWN token — the NON-active one
    /// included — which is exactly what the stacked usage view needs, and it
    /// never moves the active pointer.
    #[test]
    fn token_for_resolves_each_held_identitys_own_token() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        switch_in(&v, &mut c, "hanzo", sel(ORG)).unwrap(); // hanzo/z active

        // The NON-active identity resolves to ITS OWN token, not the active one's.
        let admin = ident(ADMIN);
        assert_eq!(
            token_for_in(&v, &c, "hanzo", &admin)
                .unwrap()
                .unwrap()
                .access_token,
            jwt("admin", "z")
        );
        // The active identity resolves to its own too.
        let org = ident(ORG);
        assert_eq!(
            token_for_in(&v, &c, "hanzo", &org)
                .unwrap()
                .unwrap()
                .access_token,
            jwt("hanzo", "z")
        );
        // Reading a credential NEVER moves the active pointer.
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
    }

    /// A missing credential for a held identity is `None` — never a fallback to
    /// another identity's token (the same hard invariant as `active_token`).
    #[test]
    fn token_for_a_missing_credential_is_none_never_a_fallback() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        v.remove("hanzo/admin/z").unwrap(); // admin credential vanishes; index stays
        assert!(token_for_in(&v, &c, "hanzo", &ident(ADMIN))
            .unwrap()
            .is_none());
    }

    /// An identity we do not INDEX resolves to `None` even if a slot exists — a
    /// caller cannot reach an arbitrary keychain slot through `token_for`.
    #[test]
    fn token_for_an_unindexed_identity_is_none() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        // A slot we never indexed, even present in the vault, is not resolvable.
        v.set(
            "hanzo/admin/z",
            &serde_json::to_string(&tokens(&jwt("admin", "z"))).unwrap(),
        )
        .unwrap();
        assert!(
            token_for_in(&v, &c, "hanzo", &ident(ADMIN))
                .unwrap()
                .is_none(),
            "unindexed slot is unreachable"
        );
    }

    /// A tampered slot fails CLOSED: a credential that self-identifies as someone
    /// else is refused, so one identity's balance can never display under
    /// another's name.
    #[test]
    fn token_for_a_mismatched_slot_fails_closed() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        // Overwrite admin/z's slot with a token that CLAIMS hanzo/z.
        v.set(
            "hanzo/admin/z",
            &serde_json::to_string(&tokens(&jwt("hanzo", "z"))).unwrap(),
        )
        .unwrap();
        let err = token_for_in(&v, &c, "hanzo", &ident(ADMIN))
            .unwrap_err()
            .to_string();
        assert!(err.contains("identifies as"), "must fail closed: {err}");
    }

    /// `token_for` rejects an unknown brand before touching the keychain.
    #[test]
    fn token_for_refuses_an_unknown_brand() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        assert!(token_for_in(&v, &c, "bogus", &ident(ORG)).is_err());
    }

    // ---- the hard invariant: active changes ONLY by explicit user action ----

    /// A missing credential for the active identity means UNAUTHENTICATED. It
    /// must never cascade onto another identity we happen to hold.
    #[test]
    fn a_missing_credential_never_falls_back_to_another_identity() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();

        // The active identity's credential vanishes (revoked / keychain wiped).
        v.remove("hanzo/admin/z").unwrap();

        assert!(
            active_token_in(&v, &mut c, "hanzo").unwrap().is_none(),
            "must report NOT SIGNED IN, never fall back to hanzo/z"
        );
        // The pointer did not move on its own.
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ADMIN);
    }

    /// Reading a credential must never move the active pointer.
    #[test]
    fn resolving_a_credential_never_moves_the_active_pointer() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();
        for _ in 0..3 {
            active_token_in(&v, &mut c, "hanzo").unwrap();
            assert_eq!(active(&c, "hanzo").unwrap().to_string(), ADMIN);
        }
    }

    /// Signing out of the ACTIVE identity leaves you signed OUT — not silently
    /// signed in as the identity that happens to remain.
    #[test]
    fn logout_of_the_active_identity_does_not_slide_onto_the_survivor() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();

        remove_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();

        assert!(
            active(&c, "hanzo").is_none(),
            "no auto-switch to the survivor"
        );
        assert!(active_token_in(&v, &mut c, "hanzo").unwrap().is_none());
        // The survivor is untouched and still selectable.
        assert_eq!(
            list(&c, "hanzo")
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>(),
            vec![ORG]
        );
        assert!(v.has("hanzo/hanzo/z"));
    }

    // ---- logout ------------------------------------------------------------

    /// `logout admin/z` leaves `hanzo/z` intact, and the pointer stays coherent.
    #[test]
    fn logout_one_identity_leaves_the_other_intact_and_active() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c); // hanzo/z ends up active
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);

        remove_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();

        // Removing a NON-active identity must not disturb the pointer.
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
        assert!(!v.has("hanzo/admin/z"), "keychain entry is gone");
        assert!(v.has("hanzo/hanzo/z"));
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ORG);
    }

    #[test]
    fn logout_all_removes_every_identity_and_the_pointer() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);

        let removed = remove_all_in(&v, &mut c, "hanzo").unwrap();

        assert_eq!(removed.len(), 2);
        assert!(list(&c, "hanzo").is_empty());
        assert!(active(&c, "hanzo").is_none());
        assert!(
            v.keys().is_empty(),
            "no credential left behind: {:?}",
            v.keys()
        );
    }

    /// Brand isolation: logging out of one brand leaves another brand alone.
    #[test]
    fn logout_all_is_scoped_to_one_brand() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        add_in(&v, &mut c, "lux", &tokens(&jwt("lux", "z"))).unwrap();

        remove_all_in(&v, &mut c, "hanzo").unwrap();

        assert!(list(&c, "hanzo").is_empty());
        assert_eq!(list(&c, "lux").len(), 1);
        assert_eq!(active(&c, "lux").unwrap().to_string(), "lux/z");
    }

    // ---- re-login is an update, not a duplicate ----------------------------

    #[test]
    fn relogin_as_the_same_identity_updates_in_place() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();

        // A fresh token for an identity we already hold (the ordinary case: the
        // old one expired). Same claims, different token material.
        let refreshed = TokenSet {
            refresh_token: Some("NEW_RT".to_string()),
            ..tokens(&jwt("admin", "z"))
        };
        add_in(&v, &mut c, "hanzo", &refreshed).unwrap();

        assert_eq!(c.auth.identities.len(), 2, "no duplicate index row");
        assert_eq!(list(&c, "hanzo").len(), 2);
        let (id, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ADMIN);
        assert_eq!(
            tok.refresh_token.as_deref(),
            Some("NEW_RT"),
            "token replaced"
        );
        assert_eq!(v.keys(), vec!["hanzo/admin/z", "hanzo/hanzo/z"]);
    }

    // ---- identity is derived, never supplied -------------------------------

    /// There is no API that files a token under a caller-chosen name: `add_in`
    /// takes only the token. A token claiming `hanzo/z` therefore CANNOT be made
    /// to occupy `admin/z`'s slot, which is what the commerce gate keys on.
    #[test]
    fn a_token_cannot_be_filed_under_another_principals_slot() {
        let (v, mut c) = (MemVault::new(), cfg());
        // The strongest available attempt at mislabeling: name the slot in the
        // config index by hand, then hand over a token for a different principal.
        c.auth.active.insert("hanzo".to_string(), ADMIN.to_string());

        let filed = add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();

        assert_eq!(filed.to_string(), ORG, "filed by its OWN claims");
        assert!(v.has("hanzo/hanzo/z"));
        assert!(!v.has("hanzo/admin/z"), "the admin slot was never written");
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ORG);
    }

    /// A hand-edited config pointing at a slot cannot make us present the wrong
    /// principal: the slot's token self-identifies, and a mismatch fails closed.
    #[test]
    fn a_tampered_index_row_cannot_relabel_a_credential() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();

        // Forge the index: claim the org token is the SuperAdmin identity, and
        // plant it in the SuperAdmin slot.
        v.set(
            "hanzo/admin/z",
            &serde_json::to_string(&tokens(&jwt("hanzo", "z"))).unwrap(),
        )
        .unwrap();
        c.auth.identities.push(StoredIdentity {
            brand: "hanzo".to_string(),
            owner: "admin".to_string(),
            name: "z".to_string(),
        });
        c.auth.active.insert("hanzo".to_string(), ADMIN.to_string());

        let err = active_token_in(&v, &mut c, "hanzo")
            .unwrap_err()
            .to_string();
        assert!(err.contains("identifies as"), "must fail closed: {err}");
    }

    /// A non-JWT bearer carries no identity and cannot be stored at all.
    #[test]
    fn a_token_without_claims_is_refused() {
        let (v, mut c) = (MemVault::new(), cfg());
        assert!(add_in(&v, &mut c, "hanzo", &tokens("hk-not-a-jwt")).is_err());
        assert!(v.keys().is_empty());
        assert!(c.auth.identities.is_empty());
    }

    // ---- migration: forwards-only, one shot --------------------------------

    /// The pre-multi-identity entry (keyed by the bare brand) re-files itself,
    /// gets indexed, becomes active, and the legacy key is GONE.
    #[test]
    fn legacy_entry_migrates_once_and_the_old_key_is_gone() {
        let (v, mut c) = (MemVault::new(), cfg());
        v.set(
            "hanzo",
            &serde_json::to_string(&tokens(&jwt("hanzo", "z"))).unwrap(),
        )
        .unwrap();

        let (id, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();

        assert_eq!(id.to_string(), ORG);
        assert_eq!(tok.access_token, jwt("hanzo", "z"));
        assert_eq!(
            list(&c, "hanzo")
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>(),
            vec![ORG]
        );
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
        // One shot: the legacy key is gone and only the identity slot remains.
        assert!(!v.has("hanzo"), "legacy bare-brand key must be deleted");
        assert_eq!(v.keys(), vec!["hanzo/hanzo/z"]);
    }

    /// Migration carries a prior login forward; it must never STEAL an active
    /// pointer the user chose (that would be an auto-switch).
    #[test]
    fn migration_never_steals_an_active_pointer() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        switch_in(&v, &mut c, "hanzo", sel(ADMIN)).unwrap();
        // A stale legacy blob for the OTHER identity turns up.
        v.set(
            "hanzo",
            &serde_json::to_string(&tokens(&jwt("hanzo", "z"))).unwrap(),
        )
        .unwrap();

        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();

        assert_eq!(id.to_string(), ADMIN, "the user's choice stands");
        assert!(!v.has("hanzo"), "legacy key still consumed");
    }

    /// RED'S RACE, run for real against one config file on disk.
    ///
    /// Interleaving:
    ///   A: `hanzo dev` starts migrating the legacy credential (in flight)
    ///   B: `hanzo auth login` explicitly sets active = hanzo/z, and saves
    ///   A: migration finishes
    ///
    /// A must NOT land the user on the legacy identity. On the real fleet the
    /// legacy key is the ORG owner, so the reachable direction is DEMOTION —
    /// silently reproducing the deposit-403 incident this branch exists to fix.
    /// The `active(c).is_none()` check runs inside `update`, against fresh state
    /// under the lock, so B's explicit choice wins.
    #[test]
    fn a_migration_in_flight_cannot_revert_a_concurrent_explicit_login() {
        let (v, mut a) = (MemVault::new(), cfg());
        // A and B are two `hanzo` processes over the SAME config file.
        let mut b = Config::load(Some(a.effective_path())).unwrap();

        // The pre-multi-identity credential A is about to migrate. A has ALREADY
        // read this blob — it is in flight — which is why B's login below is
        // staged as its two committed effects (credential + index) rather than
        // through `add_in`: a real `add_in` also consumes the legacy key, and
        // that consumption is precisely what has not reached A yet.
        v.set(
            "hanzo",
            &serde_json::to_string(&tokens(&jwt("admin", "z"))).unwrap(),
        )
        .unwrap();

        // B logs in explicitly, and COMMITS, while A's migration is in flight.
        let org = Identity::from_access_token(&jwt("hanzo", "z")).unwrap();
        token::store(&v, "hanzo", &org, &tokens(&jwt("hanzo", "z"))).unwrap();
        b.update(|c| {
            index(c, "hanzo", &org);
            set_active(c, "hanzo", &org);
            Ok(())
        })
        .unwrap();
        assert_eq!(active(&b, "hanzo").unwrap().to_string(), ORG);

        // A finishes. `a` still holds its STALE pre-login snapshot.
        assert!(
            active(&a, "hanzo").is_none(),
            "A's snapshot predates B's login"
        );
        let (id, _) = active_token_in(&v, &mut a, "hanzo").unwrap().unwrap();

        // B's explicit choice stands, in A's own view and on disk.
        assert_eq!(
            id.to_string(),
            ORG,
            "migration must not demote the user off their choice"
        );
        let disk = Config::load(Some(a.effective_path())).unwrap();
        assert_eq!(active(&disk, "hanzo").unwrap().to_string(), ORG);
        // ...and B's index row was not erased by A's stale snapshot.
        assert_eq!(
            list(&disk, "hanzo")
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>(),
            vec![ADMIN, ORG],
            "both identities survive; neither writer clobbered the other"
        );
        let _ = std::fs::remove_file(a.effective_path());
    }

    /// A vault that reports whether the config lock was HELD while it was read.
    ///
    /// This is the blind spot every other test here has: `MemVault` returns
    /// instantly, so a keychain read taken under the config lock looks identical
    /// to one taken outside it. The real keyring does not return instantly — it
    /// can open a GUI prompt and wait on a human — and a read under the lock
    /// stalls every other `hanzo` process that writes config.
    struct LockProbeVault<'a> {
        inner: &'a MemVault,
        lock_file: std::path::PathBuf,
        lock_was_held: std::cell::Cell<bool>,
    }

    impl<'a> LockProbeVault<'a> {
        fn new(inner: &'a MemVault, cfg: &Config) -> Self {
            Self {
                inner,
                lock_file: hanzo_identity::lock::lock_path(&cfg.effective_path()),
                lock_was_held: std::cell::Cell::new(false),
            }
        }

        /// Can an independent handle take the config lock right now? `flock` is
        /// held per open-file-description, so a separate `open` contends even
        /// inside one process — exactly as another `hanzo` process would.
        fn probe(&self) {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&self.lock_file)
                .unwrap();
            match f.try_lock() {
                Ok(()) => {
                    let _ = f.unlock();
                }
                Err(_) => self.lock_was_held.set(true),
            }
        }
    }

    impl Vault for LockProbeVault<'_> {
        fn get(&self, key: &str) -> Result<Option<String>> {
            self.probe();
            self.inner.get(key)
        }
        fn set(&self, key: &str, value: &str) -> Result<()> {
            self.probe();
            self.inner.set(key, value)
        }
        fn remove(&self, key: &str) -> Result<bool> {
            self.probe();
            self.inner.remove(key)
        }
    }

    /// The keychain must NEVER be touched while the config lock is held.
    ///
    /// A keyring read can block on a human (auto-locked collection → GUI prompt,
    /// no timeout). Under the lock that hangs every other `hanzo` process on the
    /// box. `switch` in particular promised to be instant and prompt-free.
    #[test]
    fn no_keychain_access_happens_while_the_config_lock_is_held() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);

        let probe = LockProbeVault::new(&v, &c);
        switch_in(&probe, &mut c, "hanzo", sel(ADMIN)).unwrap();
        assert!(
            !probe.lock_was_held.get(),
            "switch read the keychain while holding the config lock — a keyring \
             prompt would stall every other `hanzo` process on the box"
        );
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ADMIN);

        // The same must hold for every other keychain-touching operation.
        let probe = LockProbeVault::new(&v, &c);
        add_in(&probe, &mut c, "hanzo", &tokens(&jwt("zoo", "z"))).unwrap();
        assert!(
            !probe.lock_was_held.get(),
            "login touched the keychain under the lock"
        );

        let probe = LockProbeVault::new(&v, &c);
        remove_in(&probe, &mut c, "hanzo", sel("zoo/z")).unwrap();
        assert!(
            !probe.lock_was_held.get(),
            "logout touched the keychain under the lock"
        );

        let probe = LockProbeVault::new(&v, &c);
        active_token_in(&probe, &mut c, "hanzo").unwrap();
        assert!(
            !probe.lock_was_held.get(),
            "resolve touched the keychain under the lock"
        );

        let probe = LockProbeVault::new(&v, &c);
        remove_all_in(&probe, &mut c, "hanzo").unwrap();
        assert!(
            !probe.lock_was_held.get(),
            "logout --all touched the keychain under the lock"
        );
        let _ = std::fs::remove_file(c.effective_path());
    }

    /// The migration path writes the keychain too — and it is the one on the
    /// `hanzo dev` critical path, so a stall there is worst of all.
    #[test]
    fn migration_does_not_touch_the_keychain_under_the_lock() {
        let (v, mut c) = (MemVault::new(), cfg());
        v.set(
            "hanzo",
            &serde_json::to_string(&tokens(&jwt("hanzo", "z"))).unwrap(),
        )
        .unwrap();

        let probe = LockProbeVault::new(&v, &c);
        let (id, _) = active_token_in(&probe, &mut c, "hanzo").unwrap().unwrap();

        assert_eq!(id.to_string(), ORG);
        assert!(
            !probe.lock_was_held.get(),
            "migration touched the keychain under the config lock"
        );
        let _ = std::fs::remove_file(c.effective_path());
    }

    /// Never print a billing org for a credential we do not hold.
    #[test]
    fn switching_onto_an_indexed_but_unheld_identity_fails_closed() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        switch_in(&v, &mut c, "hanzo", sel(ORG)).unwrap();

        // The credential goes away (revoked / keychain wiped) but the index row
        // remains — exactly the state that made `switch` lie about billing.
        v.remove("hanzo/admin/z").unwrap();

        let err = switch_in(&v, &mut c, "hanzo", sel(ADMIN))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not in the keychain"), "{err}");
        assert!(
            err.contains("hanzo auth login"),
            "must be actionable: {err}"
        );
        // A refused switch changes nothing.
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
    }

    /// An unidentifiable legacy blob fails CLOSED with an actionable message —
    /// it is never silently dropped, and never used unlabeled.
    #[test]
    fn an_unidentifiable_legacy_entry_fails_closed_and_login_clears_it() {
        let (v, mut c) = (MemVault::new(), cfg());
        v.set(
            "hanzo",
            &serde_json::to_string(&tokens("hk-legacy-key")).unwrap(),
        )
        .unwrap();

        let err = active_token_in(&v, &mut c, "hanzo")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("hanzo auth login"),
            "must be actionable: {err}"
        );

        // The advertised escape hatch actually works.
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        assert!(!v.has("hanzo"), "login supersedes the legacy blob");
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(id.to_string(), ORG);
    }

    // ---- selection ---------------------------------------------------------

    #[test]
    fn switch_resolves_a_bare_owner_when_unambiguous() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        assert_eq!(
            switch_in(&v, &mut c, "hanzo", sel("admin"))
                .unwrap()
                .to_string(),
            ADMIN
        );
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ADMIN);
    }

    #[test]
    fn a_bare_owner_that_is_ambiguous_is_refused_and_lists() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "ops"))).unwrap();

        let err = switch_in(&v, &mut c, "hanzo", sel("hanzo"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("ambiguous"), "{err}");
        assert!(
            err.contains("hanzo/ops") && err.contains("hanzo/z"),
            "{err}"
        );
    }

    /// Bare `hanzo auth switch` with exactly two identities toggles.
    #[test]
    fn bare_switch_toggles_between_exactly_two() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
        assert_eq!(
            switch_in(&v, &mut c, "hanzo", None).unwrap().to_string(),
            ADMIN
        );
        assert_eq!(
            switch_in(&v, &mut c, "hanzo", None).unwrap().to_string(),
            ORG
        );
    }

    /// Bare `hanzo auth switch` with more than two is ambiguous: list, do not guess.
    #[test]
    fn bare_switch_with_more_than_two_lists_and_refuses() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("zoo", "z"))).unwrap();

        let err = switch_in(&v, &mut c, "hanzo", None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("3 identities"), "{err}");
        assert!(err.contains("hanzo auth switch <owner/name>"), "{err}");
        // The active identity is untouched by a refused switch.
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), "zoo/z");
    }

    #[test]
    fn switching_to_an_unknown_identity_is_refused_and_changes_nothing() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        assert!(switch_in(&v, &mut c, "hanzo", sel("nope/x")).is_err());
        assert!(switch_in(&v, &mut c, "hanzo", sel("nope")).is_err());
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
    }

    #[test]
    fn commands_refuse_an_unknown_brand_before_touching_the_keychain() {
        let (v, mut c) = (MemVault::new(), cfg());
        for r in [
            add_in(&v, &mut c, "bogus", &tokens(&jwt("hanzo", "z"))).map(|_| ()),
            active_token_in(&v, &mut c, "bogus").map(|_| ()),
            remove_in(&v, &mut c, "bogus", sel(ORG)).map(|_| ()),
            remove_all_in(&v, &mut c, "bogus").map(|_| ()),
            switch_in(&v, &mut c, "bogus", sel(ORG)).map(|_| ()),
        ] {
            assert!(r.is_err(), "unknown brand must be rejected");
        }
        assert!(v.keys().is_empty(), "keychain was touched: {:?}", v.keys());
    }

    #[test]
    fn nothing_is_signed_in_by_default() {
        let (v, mut c) = (MemVault::new(), cfg());
        assert!(active_token_in(&v, &mut c, "hanzo").unwrap().is_none());
        assert!(active(&c, "hanzo").is_none());
        assert!(list(&c, "hanzo").is_empty());
    }

    /// The structural half of "every consumer follows the active identity":
    /// no consumer may reach a credential except through this module's seam.
    ///
    /// This is the claim the behavioural tests cannot make on their own —
    /// `every_consumer_follows_the_active_identity` proves the seam is correct,
    /// and this proves nothing goes around it. The old bug was exactly a
    /// per-brand `token::load(brand)` at six call sites; if a seventh appears,
    /// or one regresses, this fails.
    #[test]
    fn no_consumer_bypasses_the_active_identity_seam() {
        // Walk the WHOLE crate source — not a fixed file list — so a NEW file that
        // reaches a credential the wrong way is caught the day it lands, and a
        // moved consumer can't quietly fall out of scope. The seam is STRUCTURAL.
        let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

        // Every raw door into the credential store. `token::{load,store,delete}`
        // are the per-identity backend verbs; `token::vault` hands out a `Vault`
        // that can set/get ANY slot (identity, provider OR wallet), so a consumer
        // that grabs it goes around all three namespaced filings; `token::keyring`
        // is the native backend. `active_token_in` is the seam's own NON-REFRESHING
        // resolve — reaching it hands back whatever is in the keychain, expired or
        // not, which is exactly the bug `active_token` was made `async` to remove.
        // No CONSUMER may name any of them.
        let doors = [
            "token::load",
            "token::store",
            "token::take",
            "token::keyring",
            "token::vault",
            "active_token_in",
        ];

        // The ONLY files permitted to touch each door — the seam itself. `token.rs`
        // DEFINES the store and `store.rs` IS the identity filing (and hosts this
        // guard), so both may use every door; `provider.rs`/`wallet.rs` are the
        // provider-key / wallet-key filings and reach ONLY `vault()`. Everything
        // else must resolve a credential through `iam::store` / `iam::provider` /
        // `commands::wallet`, never the raw store.
        let permitted = |rel: &str, door: &str| match rel {
            "iam/token.rs" | "iam/store.rs" => true,
            "iam/provider.rs" | "commands/wallet.rs" => door == "token::vault",
            _ => false,
        };

        let mut files = Vec::new();
        collect_rs(&src_root, &mut files);
        assert!(
            files.len() > 10,
            "seam guard walked only {} files — the src tree walk is broken (root {})",
            files.len(),
            src_root.display(),
        );

        for path in &files {
            let rel = path
                .strip_prefix(&src_root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let src = std::fs::read_to_string(path).unwrap();
            for door in doors {
                if permitted(&rel, door) {
                    continue;
                }
                assert!(
                    !src.contains(door),
                    "{rel} names {door} directly — a consumer must resolve a credential through \
                     the iam::store / iam::provider / commands::wallet seam, never the raw store, \
                     or a second identity silently acts as the first"
                );
            }
        }
    }

    /// Collect every `.rs` file under `dir`, recursively — the seam guard's
    /// structural scan (so the guarantee covers files that do not exist yet).
    fn collect_rs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    /// The index is METADATA. A token must never reach `config.toml`.
    #[test]
    fn the_config_index_never_holds_token_material() {
        let (v, mut c) = (MemVault::new(), cfg());
        both(&v, &mut c);
        let toml = toml::to_string_pretty(&c).unwrap();
        // The index IS written (identity metadata + the active pointer) ...
        assert!(toml.contains("[auth.active]"));
        assert!(toml.contains("[[auth.identities]]"));
        assert!(toml.contains("admin"));
        // ... but never any token material.
        assert!(!toml.contains(&jwt("admin", "z")));
        assert!(!toml.contains("access_token"));
        assert!(!toml.contains("eyJ"), "no JWT material in config: {toml}");
    }

    // ---- the spent-token incident -------------------------------------------

    /// A JWT for `owner`/`name` that stops being valid at `exp`.
    fn jwt_until(owner: &str, name: &str, exp: i64) -> String {
        claims_jwt(&format!(
            r#"{{"owner":"{owner}","name":"{name}","sub":"u-1","exp":{exp}}}"#
        ))
    }

    /// THE incident, in its measured numbers. The browser login at
    /// 2026-07-31T18:18:02Z minted an access token whose `exp` was exactly 3600s
    /// later; `hanzo auth token`, run a couple of hours after that, printed it
    /// verbatim. It was not a stale COPY and not the wrong slot — it was the
    /// right credential, an hour past its life, because the accessor that path
    /// used never looked at the expiry.
    #[test]
    fn the_credential_from_an_hour_old_login_is_already_spent() {
        const LOGIN: i64 = 1_785_521_882; // 2026-07-31T18:18:02Z, from the keychain
        let tok = jwt_until("hanzo", "Grace Hopper", LOGIN + 3600);
        assert!(!expiring(&tok, LOGIN), "brand new at the moment of login");
        assert!(expiring(&tok, LOGIN + 7_200), "and spent two hours later");
    }

    /// The expiry is read from the token's OWN `exp`, and acted on slightly
    /// early: a token that passes the check and then expires in flight is the
    /// same failure this exists to remove.
    #[test]
    fn expiry_comes_from_the_token_itself_and_is_acted_on_early() {
        const NOW: i64 = 1_785_521_882;
        assert!(
            !expiring(&jwt_until("hanzo", "z", NOW + 3600), NOW),
            "an hour left"
        );
        assert!(
            !expiring(&jwt_until("hanzo", "z", NOW + 301), NOW),
            "just outside the skew"
        );
        assert!(
            expiring(&jwt_until("hanzo", "z", NOW + 30), NOW),
            "would expire in flight"
        );
        assert!(
            expiring(&jwt_until("hanzo", "z", NOW - 1), NOW),
            "already spent"
        );
        assert!(
            spent_at(&jwt_until("hanzo", "z", NOW - 1), NOW),
            "spent is past exp"
        );
        assert!(
            !spent_at(&jwt_until("hanzo", "z", NOW + 30), NOW),
            "inside the skew is not spent"
        );
        assert!(
            !spent_at("not-a-jwt", NOW),
            "no exp is the server's to judge"
        );
    }

    /// A token we cannot read an expiry out of is LIVE. Validity is the server's
    /// call; refusing to send something we merely cannot parse would break a
    /// caller for our own lack of understanding.
    #[test]
    fn a_token_with_no_readable_expiry_is_treated_as_live() {
        const NOW: i64 = 1_785_521_882;
        assert!(
            !expiring(&jwt("hanzo", "z"), NOW),
            "a JWT with no exp claim"
        );
        assert!(!expiring("not-a-jwt", NOW));
        assert!(!expiring("", NOW));
    }

    /// A refreshed credential must land in the SLOT IT WAS READ FROM. That is
    /// the whole point: the next process has to find the new token. File it
    /// anywhere else and the spent one stays on disk, so every run refreshes and
    /// none of them benefits — and against IAM, which consumes a refresh token on
    /// every grant, the second run presents a dead one.
    #[test]
    fn a_refreshed_credential_replaces_the_one_it_was_read_from() {
        let (v, mut c) = (MemVault::new(), cfg());
        let spent = jwt_until("hanzo", "z", 1);
        add_in(&v, &mut c, "hanzo", &tokens(&spent)).unwrap();

        let (id, held) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(held.access_token, spent);
        assert!(
            expiring(&held.access_token, now_unix()),
            "the read hands back a spent token"
        );

        // What the refresh half does once IAM has answered.
        let Adopted::Same(fresh) = adopted(
            "hanzo",
            &id,
            tokens(&jwt_until("hanzo", "z", 9_999_999_999)),
        )
        .unwrap() else {
            panic!("the same identity read as a move");
        };
        token::store(&v, "hanzo", &id, &fresh).unwrap();

        // A LATER PROCESS — its own config, the same vault — reads the fresh
        // token, under the same identity.
        let mut later = cfg();
        later.auth = c.auth.clone();
        let (again, got) = active_token_in(&v, &mut later, "hanzo").unwrap().unwrap();
        assert_eq!(again, id);
        assert_eq!(got.access_token, fresh.access_token);
        assert_ne!(got.access_token, spent);
        assert!(!expiring(&got.access_token, now_unix()));
    }

    /// A refresh returns a NEWLY MINTED access token and nothing obliges the
    /// server to put the same claims in it. `active_token_in` fails closed when a
    /// slot's contents name a different principal, so filing a re-labelled token
    /// under the old key would wedge that slot: every later read bails, and only
    /// `hanzo auth login` clears it. Refuse before writing — a rename then costs
    /// a login rather than a credential nobody can use or explain.
    #[test]
    fn a_refresh_that_comes_back_as_someone_else_is_refused_not_filed() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();

        let err = adopted("hanzo", &id, tokens(&jwt("admin", "z")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("identifies as admin/z"), "{err}");
        assert!(err.contains("hanzo auth login"), "{err}");

        // Nothing was written, so the slot still resolves to what it always held.
        let (still, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(still.to_string(), ORG);
        assert_eq!(tok.access_token, jwt("hanzo", "z"));
    }

    /// IAM moves a founder into the org they found: the same person, re-keyed from
    /// `hanzo/<name>` to `<org>/<name>`. The refresh is followed, not refused — the
    /// credential is filed under the identity it names, the old key is retired, and
    /// the active pointer moves with the person.
    #[test]
    fn a_founder_moved_into_their_org_is_followed() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "alice"))).unwrap();
        let (id, _) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();

        let Adopted::Moved(to, fresh) =
            adopted("hanzo", &id, tokens(&jwt("acme", "alice"))).unwrap()
        else {
            panic!("a founder's move was not followed");
        };
        assert_eq!(to.to_string(), "acme/alice");
        moved_in(&v, &mut c, "hanzo", &id, &to, &fresh).unwrap();

        let (now, tok) = active_token_in(&v, &mut c, "hanzo").unwrap().unwrap();
        assert_eq!(now.to_string(), "acme/alice");
        assert_eq!(tok.access_token, fresh.access_token);
        let held: Vec<String> = list(&c, "hanzo").iter().map(|i| i.to_string()).collect();
        assert_eq!(held, vec!["acme/alice".to_string()]);
        assert!(
            token::take(&v, "hanzo", &id).unwrap().is_none(),
            "the old key still holds a secret"
        );
    }

    /// A moved identity that was not the active one stays not active: the pointer
    /// follows the person it named, and names nobody new.
    #[test]
    fn moving_an_inactive_identity_leaves_the_active_one_alone() {
        let (v, mut c) = (MemVault::new(), cfg());
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "alice"))).unwrap();
        add_in(&v, &mut c, "hanzo", &tokens(&jwt("hanzo", "z"))).unwrap();
        let alice = ident("hanzo/alice");
        moved_in(
            &v,
            &mut c,
            "hanzo",
            &alice,
            &ident("acme/alice"),
            &tokens(&jwt("acme", "alice")),
        )
        .unwrap();
        assert_eq!(active(&c, "hanzo").unwrap().to_string(), ORG);
    }

    /// Only the same person is followed, and never into or out of SuperAdmin.
    #[test]
    fn only_the_same_person_outside_superadmin_is_followed() {
        let alice = ident("hanzo/alice");
        let bob = tokens(&claims_jwt(r#"{"owner":"acme","name":"bob","sub":"u-1"}"#));
        assert!(
            adopted("hanzo", &alice, bob).is_err(),
            "a different name was followed"
        );
        let nobody = tokens(&claims_jwt(r#"{"owner":"acme","name":"alice"}"#));
        assert!(
            adopted("hanzo", &alice, nobody).is_err(),
            "a credential stating no person was followed"
        );
        assert!(
            adopted("hanzo", &alice, tokens(&jwt("admin", "alice"))).is_err(),
            "a refresh made someone a SuperAdmin"
        );
        assert!(
            adopted(
                "hanzo",
                &ident("admin/alice"),
                tokens(&jwt("acme", "alice"))
            )
            .is_err(),
            "a SuperAdmin was moved out of admin by a refresh"
        );
    }

    /// There is ONE public accessor for the active credential and it is `async`,
    /// because refreshing needs I/O.
    ///
    /// This is the shape the incident had: a SECOND, synchronous accessor lived
    /// beside the refreshing one, and eight of the eleven consumers reached for
    /// it — `hanzo auth token` among them. Nothing was wrong with either function.
    /// The bug was that there were two, so being right required every caller to
    /// know which. Making the one accessor `async` means the type system now
    /// carries that guarantee for callers; this guards the OTHER half, that a
    /// convenient synchronous sibling never comes back.
    #[test]
    fn there_is_one_accessor_for_the_active_credential_and_it_is_async() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/iam/store.rs"),
        )
        .unwrap();
        let decls = |prefix: &str| {
            src.lines()
                .filter(|l| l.trim_start().starts_with(prefix))
                .count()
        };
        assert_eq!(decls("pub async fn active_token"), 1, "the one accessor");
        assert_eq!(
            decls("pub fn active_token"),
            0,
            "a synchronous accessor for the active credential hands back whatever is in the \
             keychain, expired or not — that is the bug, whatever it is called"
        );
    }

    // ---- single-flight refresh concurrency & RFC 9700 replay handling -------

    #[derive(Default)]
    struct MockIamState {
        current_rt: String,
        next_owner: Option<String>,
        mode: MockIamMode,
        requests: usize,
        replays: usize,
    }

    #[derive(Default, Clone, Copy)]
    enum MockIamMode {
        #[default]
        Rotate,
        Transient503,
        SpentReplay,
    }

    fn refresh_jwt(iss: &str, owner: &str, name: &str, exp: i64, jti: usize) -> String {
        claims_jwt(&format!(
            r#"{{"iss":"{iss}","owner":"{owner}","name":"{name}","sub":"u-1","azp":"hanzo-cli","exp":{exp},"jti":"{jti}"}}"#
        ))
    }

    async fn spawn_mock_iam(state: std::sync::Arc<std::sync::Mutex<MockIamState>>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let origin_bg = origin.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = std::sync::Arc::clone(&state);
                let origin = origin_bg.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let mut content_length = None;
                    let mut header_end = None;
                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                let headers = String::from_utf8_lossy(&buf[..pos]);
                                content_length = headers.lines().find_map(|l| {
                                    let lower = l.to_ascii_lowercase();
                                    lower
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                });
                            }
                        }
                        if let Some(end) = header_end {
                            if buf.len() >= end + content_length.unwrap_or(0) {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("GET /.well-known/") {
                        let body = format!(
                            r#"{{"issuer":"{origin}","token_endpoint":"{origin}/v1/iam/oauth/token"}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    let body = header_end
                        .map(|e| String::from_utf8_lossy(&buf[e..]).into_owned())
                        .unwrap_or_default();
                    let presented = body
                        .split('&')
                        .find_map(|p| p.strip_prefix("refresh_token="))
                        .unwrap_or("")
                        .to_string();

                    // Hold the response briefly so all concurrent callers genuinely overlap.
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

                    let (status, payload) = {
                        let mut st = state.lock().unwrap();
                        st.requests += 1;
                        match st.mode {
                            MockIamMode::Transient503 => (
                                "503 Service Unavailable",
                                r#"{"error":"temporarily_unavailable"}"#.to_string(),
                            ),
                            MockIamMode::SpentReplay => (
                                "400 Bad Request",
                                r#"{"error":"invalid_grant","error_description":"refresh token replay detected"}"#.to_string(),
                            ),
                            MockIamMode::Rotate => {
                                if presented == st.current_rt {
                                    let seq = st.requests;
                                    let next_rt = format!("rt-{seq}");
                                    st.current_rt = next_rt.clone();
                                    let owner =
                                        st.next_owner.as_deref().unwrap_or("hanzo").to_string();
                                    let name = if st.next_owner.is_some() {
                                        "alice"
                                    } else {
                                        "z"
                                    };
                                    let life = body
                                        .split('&')
                                        .find_map(|p| p.strip_prefix("lifetime="))
                                        .map_or(3600, |n| n.parse().unwrap());
                                    let at = refresh_jwt(
                                        &origin,
                                        &owner,
                                        name,
                                        now_unix() + life,
                                        seq,
                                    );
                                    (
                                        "200 OK",
                                        format!(
                                            r#"{{"access_token":"{at}","token_type":"Bearer","refresh_token":"{next_rt}"}}"#
                                        ),
                                    )
                                } else {
                                    st.replays += 1;
                                    (
                                        "400 Bad Request",
                                        r#"{"error":"invalid_grant","error_description":"refresh token replay detected"}"#.to_string(),
                                    )
                                }
                            }
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        origin
    }

    fn seed_refresh_env(
        dir: &std::path::Path,
        origin: &str,
        owner: &str,
        name: &str,
        rt: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let cfg_path = dir.join("config.toml");
        let creds_path = dir.join("credentials");
        let mut c = Config::default();
        c.set_path_for_test(cfg_path.clone());
        c.update(|cfg| {
            cfg.network.active = Some("mock".into());
            cfg.network.custom.push(crate::config::StoredNetwork {
                name: "mock".into(),
                label: "Mock".into(),
                network_id: 1337,
                chain_id: 1337,
                rpc: "http://127.0.0.1:1".into(),
                api: "http://127.0.0.1:1".into(),
                iam: Some(origin.into()),
                explorer: None,
                zap: None,
            });
            Ok(())
        })
        .unwrap();
        let vault = FileVault::at(creds_path.clone());
        let expired = TokenSet {
            access_token: refresh_jwt(origin, owner, name, now_unix() - 600, 0),
            token_type: "Bearer".into(),
            refresh_token: Some(rt.into()),
            id_token: None,
            expires_in: Some(3600),
            scope: None,
        };
        add_in(&vault, &mut c, "hanzo", &expired).unwrap();
        (cfg_path, creds_path)
    }

    /// 8 concurrent async callers on a single-threaded Tokio runtime must
    /// single-flight cleanly (no worker-thread deadlock!) and trigger exactly 1
    /// HTTP refresh against a single-use rotating token endpoint.
    #[tokio::test]
    async fn single_flight_refresh_8_concurrent_callers_single_thread_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(MockIamState {
            current_rt: "rt-0".into(),
            ..MockIamState::default()
        }));
        let origin = spawn_mock_iam(std::sync::Arc::clone(&state)).await;
        let (cfg_path, creds_path) = seed_refresh_env(dir.path(), &origin, "hanzo", "z", "rt-0");

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cfg_p = cfg_path.clone();
            let creds_p = creds_path.clone();
            tasks.push(tokio::spawn(async move {
                let mut c = Config::load(Some(cfg_p)).unwrap();
                active_token_on(FileVault::at(creds_p), &mut c, "hanzo", None).await
            }));
        }

        let mut seen_tokens = std::collections::BTreeSet::new();
        for t in tasks {
            let (id, tok) = tokio::time::timeout(std::time::Duration::from_secs(10), t)
                .await
                .expect("single-thread runtime must not deadlock on refresh lock")
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(id.to_string(), "hanzo/z");
            assert_eq!(tok.refresh_token.as_deref(), Some("rt-1"));
            assert!(!expiring(&tok.access_token, now_unix()));
            seen_tokens.insert(tok.access_token);
        }
        assert_eq!(
            seen_tokens.len(),
            1,
            "all 8 callers must observe the same rotated token"
        );
        let st = state.lock().unwrap();
        assert_eq!(
            (st.requests, st.replays),
            (1, 0),
            "expected exactly 1 refresh request and 0 replays, got ({}, {})",
            st.requests,
            st.replays
        );
    }

    /// 8 concurrent callers across multiple Tokio worker threads trigger
    /// exactly 1 HTTP refresh and all 8 succeed with the rotated token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn single_flight_refresh_8_concurrent_callers_multi_thread_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(MockIamState {
            current_rt: "rt-0".into(),
            ..MockIamState::default()
        }));
        let origin = spawn_mock_iam(std::sync::Arc::clone(&state)).await;
        let (cfg_path, creds_path) = seed_refresh_env(dir.path(), &origin, "hanzo", "z", "rt-0");

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cfg_p = cfg_path.clone();
            let creds_p = creds_path.clone();
            let b = std::sync::Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let mut c = Config::load(Some(cfg_p)).unwrap();
                b.wait().await;
                active_token_on(FileVault::at(creds_p), &mut c, "hanzo", None).await
            }));
        }

        let mut seen_tokens = std::collections::BTreeSet::new();
        for t in tasks {
            let (id, tok) = t.await.unwrap().unwrap().unwrap();
            assert_eq!(id.to_string(), "hanzo/z");
            assert_eq!(tok.refresh_token.as_deref(), Some("rt-1"));
            assert!(!expiring(&tok.access_token, now_unix()));
            seen_tokens.insert(tok.access_token);
        }
        assert_eq!(seen_tokens.len(), 1);
        let st = state.lock().unwrap();
        assert_eq!((st.requests, st.replays), (1, 0));
    }

    /// When the winning refresher follows `Adopted::Moved` (`hanzo/alice` ->
    /// `acme/alice`), waiting callers reload config + vault under the lock and
    /// immediately return `acme/alice` without replaying the consumed token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn single_flight_refresh_follows_moved_identity_without_replay() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(MockIamState {
            current_rt: "rt-0".into(),
            next_owner: Some("acme".into()),
            ..MockIamState::default()
        }));
        let origin = spawn_mock_iam(std::sync::Arc::clone(&state)).await;
        let (cfg_path, creds_path) =
            seed_refresh_env(dir.path(), &origin, "hanzo", "alice", "rt-0");

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(4));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let cfg_p = cfg_path.clone();
            let creds_p = creds_path.clone();
            let b = std::sync::Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let mut c = Config::load(Some(cfg_p)).unwrap();
                b.wait().await;
                active_token_on(FileVault::at(creds_p), &mut c, "hanzo", None).await
            }));
        }

        for t in tasks {
            let (id, tok) = t.await.unwrap().unwrap().unwrap();
            assert_eq!(id.to_string(), "acme/alice");
            assert_eq!(tok.refresh_token.as_deref(), Some("rt-1"));
            assert!(!expiring(&tok.access_token, now_unix()));
        }
        let st = state.lock().unwrap();
        assert_eq!((st.requests, st.replays), (1, 0));
    }

    /// On a transient/ambiguous failure (503 / dropped response), queued
    /// callers observe the bounded cooldown in the lock file instead of piling
    /// on 7 immediate retries with the same potentially rotated token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn single_flight_refresh_bounds_transient_outage_retries() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(MockIamState {
            current_rt: "rt-0".into(),
            mode: MockIamMode::Transient503,
            ..MockIamState::default()
        }));
        let origin = spawn_mock_iam(std::sync::Arc::clone(&state)).await;
        let (cfg_path, creds_path) = seed_refresh_env(dir.path(), &origin, "hanzo", "z", "rt-0");

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cfg_p = cfg_path.clone();
            let creds_p = creds_path.clone();
            let b = std::sync::Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let mut c = Config::load(Some(cfg_p)).unwrap();
                b.wait().await;
                active_token_on(FileVault::at(creds_p), &mut c, "hanzo", None).await
            }));
        }

        for t in tasks {
            let (id, tok) = t.await.unwrap().unwrap().unwrap();
            assert_eq!(id.to_string(), "hanzo/z");
            assert_eq!(tok.refresh_token.as_deref(), Some("rt-0"));
        }
        let st = state.lock().unwrap();
        let expected_attempts = 1 + oauth::RETRY_BACKOFF_MS.len();
        assert_eq!(
            st.requests, expected_attempts,
            "only the lock leader should run the bounded backoff ladder ({expected_attempts} tries), not all 8 callers"
        );
        // Refresh token stays preserved in the vault and surfaces a clear transient message.
        let id = Identity {
            owner: "hanzo".into(),
            name: "z".into(),
        };
        let cfg = Config::load(Some(cfg_path)).unwrap();
        let preserved = token_for_in(
            &FileVault::at(creds_path.clone()),
            &cfg,
            "hanzo",
            &id,
        )
        .unwrap()
        .expect("stored session must never be deleted on 503");
        assert_eq!(preserved.refresh_token.as_deref(), Some("rt-0"));
        let resolved_realm = realm(&cfg, "hanzo").unwrap();
        let msg = recent_transient_at(Some(&creds_path), &resolved_realm, &id, "rt-0")
            .expect("transient outcome recorded");
        assert!(msg.contains("API temporarily unreachable (503)"), "{msg}");
        assert!(msg.contains("session preserved"), "{msg}");
    }

    /// When IAM refuses a refresh token as `Spent` (`400 invalid_grant`),
    /// queued callers immediately get the clear relogin error without re-sending
    /// the dead token — and a fresh login with a new refresh token works cleanly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn single_flight_refresh_caches_spent_outcome_and_relogin_clears_it() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(MockIamState {
            current_rt: "rt-fresh".into(),
            mode: MockIamMode::SpentReplay,
            ..MockIamState::default()
        }));
        let origin = spawn_mock_iam(std::sync::Arc::clone(&state)).await;
        let (cfg_path, creds_path) = seed_refresh_env(dir.path(), &origin, "hanzo", "z", "rt-dead");

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cfg_p = cfg_path.clone();
            let creds_p = creds_path.clone();
            let b = std::sync::Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let mut c = Config::load(Some(cfg_p)).unwrap();
                b.wait().await;
                active_token_on(FileVault::at(creds_p), &mut c, "hanzo", None).await
            }));
        }

        for t in tasks {
            let err = t.await.unwrap().unwrap_err().to_string();
            assert!(err.starts_with("signed out — sign in (hanzo/z)"), "{err}");
            assert!(err.contains("hanzo auth login --account hanzo/z"), "{err}");
            assert!(
                err.contains("already rotated or a prior refresh response was lost"),
                "{err}"
            );
        }
        assert_eq!(
            state.lock().unwrap().requests,
            1,
            "spent refresh token must not be re-sent by queued callers"
        );

        // Re-login with a brand new refresh token invalidates the cached spent digest.
        state.lock().unwrap().mode = MockIamMode::Rotate;
        let mut c = Config::load(Some(cfg_path.clone())).unwrap();
        let relogged = TokenSet {
            access_token: refresh_jwt(&origin, "hanzo", "z", now_unix() - 600, 99),
            token_type: "Bearer".into(),
            refresh_token: Some("rt-fresh".into()),
            id_token: None,
            expires_in: Some(3600),
            scope: None,
        };
        add_in(
            &FileVault::at(creds_path.clone()),
            &mut c,
            "hanzo",
            &relogged,
        )
        .unwrap();

        let (id, tok) = active_token_on(FileVault::at(creds_path), &mut c, "hanzo", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(id.to_string(), "hanzo/z");
        assert_eq!(tok.refresh_token.as_deref(), Some("rt-2"));
        assert!(!expiring(&tok.access_token, now_unix()));
    }

    /// `--ttl` is a new token even while the held one is good, IAM is told how long
    /// it lasts, and the next command that needs more renews it to the usual length.
    #[tokio::test]
    async fn a_token_asked_to_be_brief_is_issued_brief() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(MockIamState {
            current_rt: "rt-0".into(),
            ..MockIamState::default()
        }));
        let origin = spawn_mock_iam(std::sync::Arc::clone(&state)).await;
        let (cfg_path, creds) = seed_refresh_env(dir.path(), &origin, "hanzo", "z", "rt-0");
        let mut c = Config::load(Some(cfg_path)).unwrap();
        let left = |t: &TokenSet| jwt_exp(&t.access_token).unwrap() - now_unix();

        for (ttl, at_least, at_most) in [
            (None, 3500, 3600),
            ("2m".parse().ok(), 60, 120),
            (None, 3500, 3600),
        ] {
            let (_, tok) = active_token_on(FileVault::at(creds.clone()), &mut c, "hanzo", ttl)
                .await
                .unwrap()
                .unwrap();
            let left = left(&tok);
            assert!((at_least..=at_most).contains(&left), "{ttl:?}: {left}s");
        }
        assert_eq!(state.lock().unwrap().requests, 3);
    }
}
