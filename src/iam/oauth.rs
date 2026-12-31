//! The OIDC Authorization-Code-with-PKCE flow against Hanzo IAM (HIP-0111).
//!
//! The client is `<org>-cli` ([`client`]), a PUBLIC client (no secret): PKCE
//! S256 is the proof. We bind
//! an ephemeral loopback port, send the browser to the brand's
//! `/v1/iam/oauth/authorize`, capture the redirect on `127.0.0.1`, then
//! exchange the code at `/v1/iam/oauth/token`. Only the explicit HIP-0111 paths
//! are ever used — no discovery, no legacy `/oauth/*`, no `/api/`.
//!
//! THE CODE COMES BACK TWO WAYS, and they race. `127.0.0.1` is only reachable
//! from the machine the CLI runs on, so a shell in a sandbox, a container or an
//! ssh session sends the browser to a loopback that belongs to a DIFFERENT
//! computer: the redirect lands on the desktop's own localhost, the tab shows a
//! connection error, and the CLI waits forever on a socket nothing will ever
//! dial. The person watching that has the code in their address bar the whole
//! time. So they can paste it — the SAME flow, the same client, the same PKCE
//! verifier, with the return leg switched from a socket to the keyboard.
//!
//! ONE command and no flag, because whichever way the code arrives it is the
//! same login and a person cannot tell in advance which will work: pressing
//! `--paste` is a decision they can only make correctly after the failure it
//! was meant to prevent.

use anyhow::{anyhow, bail, Context, Result};
use hanzo_client::shared_http_client;
use reqwest::Url;
use serde::Deserialize;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::device::DEVICE_GRANT_TYPE;
use super::identity::{self, Identity};
use super::paths::{self, APPLICATION, AUTHORIZE, LOGOUT, REVOKE, TOKEN, USERINFO};
use super::pkce;
use super::store::now_unix;
use super::token::TokenSet;
use super::ttl::{Longer, Ttl};

/// OIDC scopes — identity only.
pub const SCOPE: &str = "openid profile email";

/// The IAM client a sign-in runs through: `<org>-cli` (HIP-0111) for the org
/// `--as` names, else `hanzo-cli`. IAM signs a person in to the client's own
/// org, so this decides whose identity comes back.
pub fn client(org: Option<&str>) -> String {
    format!("{}-cli", org.unwrap_or("hanzo"))
}

/// Read the sign-in client's public descriptor before any browser opens, and
/// refuse when IAM has no such client or, under `--as <org>`, when it signs in
/// to another org. Returns whether the client permits the device grant.
pub async fn served(origin: &str, org: Option<&str>) -> Result<bool> {
    #[derive(Deserialize)]
    struct Descriptor {
        #[serde(default)]
        status: String,
        #[serde(default)]
        msg: String,
        data: Option<App>,
    }
    #[derive(Deserialize)]
    struct App {
        #[serde(default)]
        organization: String,
        #[serde(default, rename = "grantTypes")]
        grants: Vec<String>,
    }
    let id = client(org);
    let resp = shared_http_client()
        .get(paths::iam_url(origin, APPLICATION))
        .query(&[("clientId", id.as_str()), ("responseType", "code")])
        .send()
        .await
        .context("calling IAM application descriptor")?;
    let status = resp.status();
    // An origin that does not serve the descriptor (discovery does not list it)
    // has nothing to read before sign-in: the authorize and token endpoints
    // refuse an unknown client themselves, and the exchange checks the owner.
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(false);
    }
    let body = resp.text().await.unwrap_or_default();
    let found: Descriptor = serde_json::from_str(&body)
        .map_err(|_| anyhow!("IAM's descriptor for `{id}` is unreadable ({status})"))?;
    let app = match found {
        Descriptor { status, data: Some(app), .. } if status == "ok" => app,
        Descriptor { msg, .. } => match org {
            Some(org) => bail!("IAM has no `{id}` application, so `--as {org}` has no {org} sign-in to open ({msg})"),
            None => bail!("IAM has no `{id}` application ({msg})"),
        },
    };
    if let Some(org) = org.filter(|org| *org != app.organization) {
        bail!(
            "IAM's `{id}` application signs in to org `{}`, not `{org}`",
            app.organization
        );
    }
    Ok(app.grants.iter().any(|grant| grant == DEVICE_GRANT_TYPE))
}

/// A refresh IAM refused, or one no client can be named for: the session is
/// over, and only a new sign-in replaces it.
#[derive(Debug)]
pub struct Spent(String);

impl std::fmt::Display for Spent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Spent {}

/// A refresh that provably never reached IAM's token endpoint: no connection was
/// made, or IAM refused to read it (429). Only this may be sent again.
#[derive(Debug)]
pub struct Unsent(String);

impl std::fmt::Display for Unsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unsent {}

/// A transient upstream gateway or transport failure (`502`/`503`/`504`,
/// connection reset, timeout) where the user's stored session is preserved.
#[derive(Debug)]
pub struct Transient(pub(crate) String);

impl std::fmt::Display for Transient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Transient {}

/// Short jittered retry backoff ladder (ms) for transient `502`/`503`/`504`/reset failures.
pub(crate) const RETRY_BACKOFF_MS: [u64; 3] = [250, 750, 1500];

/// Canonical user-facing message when the IAM/API gateway is transiently unreachable.
pub(crate) fn unreachable_message(reason: &str) -> String {
    format!("API temporarily unreachable ({reason}) — session preserved, retry shortly")
}

/// Jittered backoff delay (`base ..= base + base/4`) to avoid thundering-herd retries.
pub(crate) fn jittered_backoff(base_ms: u64) -> std::time::Duration {
    use rand::Rng;
    let max_jitter = (base_ms / 4).max(1);
    let jitter = rand::thread_rng().gen_range(0..=max_jitter);
    std::time::Duration::from_millis(base_ms.saturating_add(jitter))
}

fn is_connection_reset_err(err: &reqwest::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(ioe) = e.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::*;
            if matches!(
                ioe.kind(),
                ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof
            ) {
                return true;
            }
        }
        let s = e.to_string().to_ascii_lowercase();
        if s.contains("connection reset")
            || s.contains("broken pipe")
            || s.contains("unexpected eof")
        {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Refuse a token outside the org `--as` named. IAM stamps `owner` with the
/// signing application's org, so another owner means another org's sign-in.
/// A refusal only: nothing is granted on this unverified read.
pub fn owned(tokens: &TokenSet, org: Option<&str>) -> Result<()> {
    let Some(org) = org else { return Ok(()) };
    let id = Identity::from_access_token(&tokens.access_token)?;
    if id.owner != org {
        bail!(
            "`--as {org}` signed in through `{}` and IAM returned {id}, which is not in {org}; nothing was stored",
            client(Some(org))
        );
    }
    Ok(())
}

/// The client `held` was issued to, which is the only one IAM accepts it from:
/// a refresh token presented by another client is refused, and a revocation
/// ends only the calling client's grants.
fn issued(held: &TokenSet) -> Result<String> {
    identity::party(&held.access_token)
        .ok_or_else(|| anyhow!("the stored credential names no client (no `azp`, no single `aud`)"))
}

/// The subset of OIDC UserInfo (§5.3) the CLI displays.
#[derive(Debug, Deserialize)]
pub struct UserInfo {
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
}

/// Resolve a realm to its IAM origin, or error with the known set.
pub fn server_url(brand: &str) -> Result<String> {
    paths::server_url_for_brand(brand).ok_or_else(|| {
        anyhow!("unknown brand '{brand}' (expected one of: hanzo, lux, zoo, pars, bootnode)")
    })
}

/// Who the signed-in page names. `label` is the address a person recognises
/// (an email, else a name); `id` is `owner/name`, the billing identity.
#[derive(Clone)]
pub(crate) struct Shown {
    pub label: String,
    pub id: String,
}

/// The loopback after the exchange, still listening, with the tab's
/// connections waiting for the page. [`finish`] writes it and closes the port.
pub(crate) struct Held {
    listener: TcpListener,
    origin: String,
    waiting: Vec<TcpStream>,
}

pub(crate) enum Done {
    Pasted(TokenSet),
    Browser(TokenSet, Held),
}

/// What a sign-in asks hanzo.ai for: the account it is for (`login_hint`), or,
/// with none named, the person's choice among the accounts signed in on that
/// browser (`prompt=select_account`). It never continues as whichever account
/// the browser signed in last: that is a guess, and a wrong one files the
/// wrong identity.
#[derive(Debug, Default)]
pub struct Ask {
    pub hint: Option<String>,
    /// How long the sign-in lasts, when shorter than IAM's own lifetimes.
    pub ttl: Option<Ttl>,
}

/// Run the full interactive login flow for `brand` and return the tokens.
/// `org` (`--as`) signs in through that org's own client and refuses a token
/// from any other org. `ask` names the account, or the chooser is shown.
/// `open` opens a browser here; without one the code arrives by paste alone.
pub async fn login(brand: &str, org: Option<&str>, open: bool, ask: &Ask) -> Result<Done> {
    if !open && !std::io::stdin().is_terminal() {
        bail!(
            "no browser opens here and `{}` permits no device grant, so the sign-in needs its \
             callback URL pasted: run this at a terminal",
            client(org)
        );
    }
    let origin = &server_url(brand)?;
    let pkce = pkce::generate_pkce();
    let state = pkce::generate_state();

    // Bind the loopback callback FIRST so the port is known for redirect_uri.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding loopback callback server")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let authorize_url =
        build_authorize_url(origin, org, &redirect_uri, &pkce.challenge, &state, ask)?;

    // Print the link BEFORE asking the OS to open it. `open` on this machine
    // can sit there until a browser answers, and that wait used to be the
    // whole of `hanzo auth login`: no line, no URL, nothing to paste.
    if open {
        println!("Opening your browser to sign in to {brand}...");
        println!("If it does not open, visit:\n  {authorize_url}\n");
    } else {
        println!("Sign in to {brand} in a browser on any machine:\n  {authorize_url}\n");
    }
    if std::io::stdin().is_terminal() {
        println!("Signed in on another machine? Paste the URL it lands on here.");
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    if open {
        let url_for_open = authorize_url.to_string();
        std::thread::spawn(move || {
            let _ = webbrowser::open(&url_for_open);
        });
    }

    // Whichever leg answers first. The socket wins on a desktop, where it
    // returns before a person could paste anything; the keyboard wins where the
    // browser was somewhere else, which is the case that used to hang.
    // The browser's document request is held until the token names the account:
    // answering before that is how the tab could only say "signed in" with no
    // one attached to it.
    let mut keyboard = Keyboard::open();
    let arrived = arrive(
        &listener,
        &state,
        origin,
        org,
        &redirect_uri,
        &pkce.verifier,
        ask.ttl,
        &mut keyboard,
    )
    .await?;
    drop(keyboard);
    let (stream, code) = match arrived {
        Arrived::Pasted(tokens) => return Ok(Done::Pasted(tokens)),
        Arrived::Browser(stream, code) => (stream, code),
    };
    let verifier = pkce.verifier;

    // The token exchange takes a network round trip. Safari does not sit on the
    // first socket for that long: it retries the redirect, and the page has to
    // land on whichever connection the tab is actually waiting on. Answering
    // the first one and then closing the port is the "Can't connect to the
    // server" page.
    let mut waiting = vec![stream];
    let mut exchange = std::pin::pin!(exchange_code(
        origin,
        org,
        &code,
        &redirect_uri,
        &verifier,
        ask.ttl
    ));
    let tokens = loop {
        tokio::select! {
            result = &mut exchange => {
                break match result {
                    Ok(tokens) => tokens,
                    Err(err) => {
                        let why = err.to_string();
                        let failure = conclusion(origin, Some(&why));
                        for stream in &mut waiting {
                            reply(stream, &failure).await;
                        }
                        return Err(err);
                    }
                };
            }
            incoming = listener.accept() => {
                let Ok((mut extra, _)) = incoming else { continue };
                if hold_for_page(&mut extra).await {
                    waiting.push(extra);
                }
            }
        }
    };
    Ok(Done::Browser(
        tokens,
        Held {
            listener,
            origin: origin.to_string(),
            waiting,
        },
    ))
}

/// Finish a browser sign-in: write the page on every connection the tab is
/// waiting on, keep answering its reloads while `work` (filing the identity)
/// runs, then close the port. `active` is the identity the terminal goes on
/// as, when that is not the one just signed in. `again` is the command that
/// signs in as a different account, which the page offers to copy. Nothing
/// listens once this returns: the loopback lives exactly as long as the
/// command that opened it.
pub(crate) async fn finish<T>(
    held: Held,
    tokens: &TokenSet,
    active: Option<&Identity>,
    again: &str,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    // Claims only. Userinfo is another round trip, and holding the document
    // for it is what made Safari abandon the tab before any byte arrived.
    let who = shown_account(tokens);
    let kept = active.map(Identity::to_string);
    let page = html_ok(&signed_in_page(
        &held.origin,
        who.as_ref(),
        kept.as_deref(),
        again,
    ));
    let Held {
        listener,
        mut waiting,
        ..
    } = held;
    for stream in &mut waiting {
        reply(stream, &page).await;
    }
    let mut work = std::pin::pin!(work);
    loop {
        tokio::select! {
            biased;
            result = &mut work => return result,
            incoming = listener.accept() => {
                let Ok((mut stream, _)) = incoming else { continue };
                answer_held(&mut stream, &page).await;
            }
        }
    }
}

async fn answer_held(stream: &mut TcpStream, page: &str) {
    let request =
        match tokio::time::timeout(std::time::Duration::from_millis(400), read_request(stream))
            .await
        {
            Ok(Ok(body)) => body,
            _ => {
                let _ = stream.shutdown().await;
                return;
            }
        };
    if request_target(&request)
        .unwrap_or("")
        .starts_with("/callback")
    {
        reply(stream, page).await;
    } else {
        reply(stream, EMPTY_OK).await;
    }
}

/// The account a token belongs to, from the token's own claims. No network:
/// the browser tab is waiting on the socket this returns for.
fn shown_account(tokens: &TokenSet) -> Option<Shown> {
    let id = Identity::from_access_token(&tokens.access_token).ok()?;
    let label = account_label(tokens, &id);
    Some(Shown {
        label,
        id: id.to_string(),
    })
}

/// What a person recognises this token as: its email, else its display name,
/// else the `owner/name` the claims themselves carry.
fn account_label(tokens: &TokenSet, id: &Identity) -> String {
    identity::email(&tokens.access_token)
        .or_else(|| identity::display(&tokens.access_token))
        .unwrap_or_else(|| id.to_string())
}

/// A socket that arrived while the token exchange was still in flight. The
/// login redirect is held so the signed-in page can be written on it. Anything
/// else (the favicon) is answered now so the tab can stop spinning.
async fn hold_for_page(stream: &mut TcpStream) -> bool {
    let request =
        match tokio::time::timeout(std::time::Duration::from_millis(400), read_request(stream))
            .await
        {
            Ok(Ok(body)) if !body.is_empty() => body,
            _ => {
                let _ = stream.shutdown().await;
                return false;
            }
        };
    let target = request_target(&request).unwrap_or("");
    if target.starts_with("/callback") {
        return true;
    }
    reply(stream, EMPTY_OK).await;
    false
}

const USERINFO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Fetch the userinfo profile for an access token.
pub async fn userinfo(brand: &str, access_token: &str) -> Result<UserInfo> {
    let origin = server_url(brand)?;
    userinfo_at(&origin, access_token).await
}

pub(crate) async fn userinfo_at(origin: &str, access_token: &str) -> Result<UserInfo> {
    let resp = shared_http_client()
        .get(paths::endpoint(origin, USERINFO))
        .timeout(USERINFO_TIMEOUT)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| {
            let reason = if e.is_timeout() {
                "timeout"
            } else if is_connection_reset_err(&e) {
                "connection reset"
            } else {
                "network error"
            };
            anyhow::Error::new(Transient(unreachable_message(reason)))
        })?;
    let status = resp.status();
    if matches!(status.as_u16(), 401 | 403) {
        bail!("userinfo failed ({status}): session may be expired — run `hanzo auth login`");
    }
    if matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504) {
        return Err(Transient(unreachable_message(&status.as_u16().to_string())).into());
    }
    if !status.is_success() {
        bail!("userinfo failed ({status})");
    }
    resp.json::<UserInfo>()
        .await
        .context("parsing userinfo response")
}

/// Build the `/v1/iam/oauth/authorize` URL with PKCE S256 query parameters.
/// Split out from [`login`] so the URL shape is unit-testable without I/O.
fn build_authorize_url(
    origin: &str,
    org: Option<&str>,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
    ask: &Ask,
) -> Result<Url> {
    let client = client(org);
    let mut q = vec![
        ("response_type", "code"),
        ("client_id", client.as_str()),
        ("redirect_uri", redirect_uri),
        ("scope", SCOPE),
        ("state", state),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ];
    match ask.hint.as_deref() {
        Some(hint) => q.push(("login_hint", hint)),
        None => q.push(("prompt", "select_account")),
    }
    Url::parse_with_params(&paths::endpoint(origin, AUTHORIZE), &q)
        .context("building authorize URL")
}

/// Exchange an authorization code for tokens (RFC 6749 §4.1.3 + PKCE §4.5),
/// through `org`'s client, refusing tokens from any other org.
async fn exchange_code(
    origin: &str,
    org: Option<&str>,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
    ttl: Option<Ttl>,
) -> Result<TokenSet> {
    let (client, lifetime) = (client(org), ttl.map(Ttl::seconds));
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client.as_str()),
        ("code_verifier", verifier),
    ];
    form.extend(lifetime.as_deref().map(|l| ("lifetime", l)));
    let resp = shared_http_client()
        .post(paths::endpoint(origin, TOKEN))
        .form(&form)
        .send()
        .await
        .context("calling IAM token endpoint")?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("token exchange failed ({status}): {body}");
    }
    let tokens = serde_json::from_str::<TokenSet>(&body).context("parsing token response")?;
    owned(&tokens, org)?;
    kept(origin, &tokens, ttl).await?;
    Ok(tokens)
}

/// Refuse a sign-in that outlives the `--ttl` it was asked for, and end it at IAM.
pub(crate) async fn kept(origin: &str, tokens: &TokenSet, ttl: Option<Ttl>) -> Result<()> {
    let Some(Err(longer)) = ttl.map(|t| t.holds(&tokens.access_token, now_unix())) else {
        return Ok(());
    };
    revoke(origin, tokens).await?;
    Err(longer)
}

/// How long one refresh may take. A connection that stalls fails here, with its
/// cause, rather than holding every command that needs a credential.
const REFRESH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Exchange a refresh token for a fresh access token (RFC 6749 §6), as the
/// client the credential was issued to.
///
/// Without this the CLI holds a refresh token it never spends, so every command
/// after the access token ends fails — and fails CONFUSINGLY, because a stale
/// token reads downstream as "X-Org-Id required" or "a validated principal is
/// required" rather than "log in again". `ttl` shortens the one access token this
/// returns; the next refresh is back to IAM's own lifetime.
pub async fn refresh(origin: &str, held: &TokenSet, ttl: Option<Ttl>) -> Result<TokenSet> {
    let refresh_token = held
        .refresh_token
        .as_deref()
        .context("the stored credential holds no refresh token")?;
    let client = issued(held).map_err(|e| Spent(e.to_string()))?;
    let lifetime = ttl.map(Ttl::seconds);
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client.as_str()),
    ];
    form.extend(lifetime.as_deref().map(|l| ("lifetime", l)));
    let resp = shared_http_client()
        .post(paths::endpoint(origin, TOKEN))
        .timeout(REFRESH_TIMEOUT)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                anyhow::Error::new(Unsent(format!(
                    "{} (calling IAM token endpoint: {e})",
                    unreachable_message("connection error")
                )))
            } else if e.is_timeout() {
                anyhow::Error::new(Transient(unreachable_message("timeout")))
            } else if is_connection_reset_err(&e) {
                anyhow::Error::new(Transient(unreachable_message("connection reset")))
            } else {
                anyhow::Error::new(e).context("calling IAM token endpoint")
            }
        })?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if matches!(status.as_u16(), 400 | 401 | 403) {
        return Err(Spent(format!("token refresh refused ({status}): {body}")).into());
    }
    if status.as_u16() == 429 {
        return Err(Unsent(unreachable_message("429")).into());
    }
    if matches!(status.as_u16(), 502..=504) {
        return Err(Transient(unreachable_message(&status.as_u16().to_string())).into());
    }
    if !status.is_success() {
        bail!("token refresh failed ({status}): {body}");
    }
    serde_json::from_str::<TokenSet>(&body).context("parsing refresh response")
}

/// [`refresh`] with short jittered backoff (`250ms`, `750ms`, `1500ms`) on
/// transient gateway/transport failures (`502`/`503`/`504`, `429`, connect
/// errors, connection reset). Never retries `Spent` (`400`/`401`/`403`) or `500`.
pub async fn spend(origin: &str, held: &TokenSet, ttl: Option<Ttl>) -> Result<TokenSet> {
    let delays: Vec<std::time::Duration> = RETRY_BACKOFF_MS
        .iter()
        .map(|&ms| jittered_backoff(ms))
        .collect();
    spend_with_delays(origin, held, ttl, &delays).await
}

async fn spend_with_delays(
    origin: &str,
    held: &TokenSet,
    ttl: Option<Ttl>,
    delays: &[std::time::Duration],
) -> Result<TokenSet> {
    let mut attempt = 0usize;
    loop {
        match refresh(origin, held, ttl).await {
            Ok(fresh) => return Ok(fresh),
            Err(e) if (e.is::<Unsent>() || e.is::<Transient>()) && attempt < delays.len() => {
                tokio::time::sleep(delays[attempt]).await;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// End the session AT THE SERVER (RFC 7009): revoking a refresh token deletes its
/// whole rotation family, so nothing can be minted from it again.
///
/// `logout` deletes the local copy; only this makes the credential stop working.
/// The distinction is not academic — the refresh token IAM issues this client
/// lives 30 days (provision `refreshExpireInHours: 720`), so a logout that only
/// forgets leaves a month of spendable access behind on a machine you signed out
/// of. Public client: `client_id` and the token are the whole request, which is
/// exactly what a client with no secret has to offer (RFC 6749 §3.2.1). The
/// client is the one the credential was issued to; a credential with no refresh
/// token holds no session at IAM, and sends nothing.
pub async fn revoke(origin: &str, held: &TokenSet) -> Result<()> {
    let Some(refresh_token) = held.refresh_token.as_deref() else {
        return Ok(());
    };
    let client = issued(held)?;
    let resp = shared_http_client()
        .post(paths::endpoint(origin, REVOKE))
        .form(&[
            ("token", refresh_token),
            ("token_type_hint", "refresh_token"),
            ("client_id", client.as_str()),
        ])
        .send()
        .await
        .context("calling IAM revocation endpoint")?;
    let status = resp.status();
    if !status.is_success() {
        bail!(
            "revocation failed ({status}): {}",
            resp.text().await.unwrap_or_default()
        );
    }
    Ok(())
}

/// The OAuth parameters carried back on the loopback redirect.
#[derive(Debug, Default)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    /// `error_description`: which of the issuer's rules refused. The code alone
    /// (`invalid_request`) names a dozen different refusals, and a person told
    /// only the code can neither act on it nor report it.
    reason: Option<String>,
}

impl Callback {
    /// The refusal as said to the person: the code, and the issuer's reason when
    /// it gave one.
    fn denied(&self) -> Option<String> {
        let err = self.error.as_deref()?;
        Some(match self.reason.as_deref().filter(|r| !r.is_empty()) {
            Some(why) => format!("authorization denied: {err} ({why})"),
            None => format!("authorization denied: {err}"),
        })
    }
}

/// Parse `code`/`state`/`error` from a redirect target like
/// `/callback?code=...&state=...` (handles percent-decoding). Pure — no I/O.
fn parse_callback(target: &str) -> Result<Callback> {
    let parsed =
        Url::parse(&format!("http://127.0.0.1{target}")).context("parsing callback URL")?;
    let mut cb = Callback::default();
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => cb.code = Some(v.into_owned()),
            "state" => cb.state = Some(v.into_owned()),
            "error" => cb.error = Some(v.into_owned()),
            "error_description" => cb.reason = Some(v.into_owned()),
            _ => {}
        }
    }
    Ok(cb)
}

/// Which leg answered: a pasted code already exchanged, or the browser's
/// redirect with its connection held for the page.
enum Arrived {
    Pasted(TokenSet),
    Browser(TcpStream, String),
}

/// Race the loopback against the keyboard until one yields a code.
///
/// A pasted code IAM refuses ends nothing. The terminal is shared with whatever
/// the person pastes next, and a sign-in that ended on the first refused line
/// closed the port the browser was about to return to — Safari's "Can't connect
/// to the server" while the real code sat in its address bar. No refusal spends
/// the verifier, so the race simply goes on.
#[allow(clippy::too_many_arguments)]
async fn arrive(
    listener: &TcpListener,
    state: &str,
    origin: &str,
    org: Option<&str>,
    redirect_uri: &str,
    verifier: &str,
    ttl: Option<Ttl>,
    keyboard: &mut Keyboard,
) -> Result<Arrived> {
    let mut browser = std::pin::pin!(capture_callback(listener, state, origin));
    loop {
        tokio::select! {
            r = &mut browser => {
                let (cb, stream) = r?;
                let code = cb
                    .code
                    .ok_or_else(|| anyhow!("no authorization code in callback"))?;
                return Ok(Arrived::Browser(stream, code));
            }
            r = keyboard.next(state) => {
                let code = r?
                    .code
                    .ok_or_else(|| anyhow!("no authorization code in callback"))?;
                match exchange_code(origin, org, &code, redirect_uri, verifier, ttl).await {
                    Ok(tokens) => return Ok(Arrived::Pasted(tokens)),
                    Err(err) if err.is::<Longer>() => return Err(err),
                    Err(err) => println!(
                        "That code was refused ({err:#}). Paste the URL the browser \
                         lands on, or finish signing in there."
                    ),
                }
            }
        }
    }
}

/// The authorization code, off the keyboard: lines typed at the terminal, for
/// as long as the sign-in lasts.
///
/// It accepts either shape a person can copy: the WHOLE redirect URL out of the
/// address bar (which is where it already is when the loopback fails), or the
/// bare `code` value. A malformed line is answered and the read continues —
/// bailing would end a login the socket might still complete, and the paste is
/// the leg that was already having a bad time.
struct Keyboard {
    lines: Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
    _stop: Stop,
}

impl Keyboard {
    fn open() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let _stop = Stop(Arc::clone(&stop));
        // A pipe is not a person. Its EOF arrives at once, and resolving this
        // side of the race on it would end the login before the browser could
        // answer, so a non-terminal stdin is never read and the socket decides.
        if !std::io::stdin().is_terminal() {
            return Keyboard { lines: None, _stop };
        }
        // THE READ ENDS WITH THE LOGIN. On a desktop the socket wins and this
        // side is dropped mid-read; `tokio::io::stdin()` left that read parked
        // on the runtime's blocking pool, and the runtime waits for its blocking
        // threads before the process can exit — so `hanzo auth login` printed "Signed
        // in" and then sat there until someone pressed Enter, and that Enter was
        // swallowed. `typed` reads only a line that is already waiting, on its
        // own thread, and `_stop` ends it the moment this is dropped.
        let (tx, lines) = tokio::sync::mpsc::unbounded_channel();
        std::thread::spawn(move || typed(&stop, &tx));
        Keyboard {
            lines: Some(lines),
            _stop,
        }
    }

    /// The next pasted callback that carries a code for this sign-in.
    async fn next(&mut self, state: &str) -> Result<Callback> {
        let Some(lines) = self.lines.as_mut() else {
            return std::future::pending().await;
        };
        while let Some(line) = lines.recv().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let cb = parse_pasted(line);
            // State rides along only when the whole URL did. Present, it MUST
            // match — that is the bind to this attempt, and a URL from another
            // sign-in is answered, not spent. Absent, the person typed a code
            // into this process by hand and PKCE is what binds the exchange: the
            // verifier never left here, so a code lifted from someone else's
            // login cannot be spent by us and ours cannot be spent by them.
            if cb.state.as_deref().is_some_and(|got| got != state) {
                println!(
                    "That URL belongs to a different sign-in. Paste the one this browser lands on."
                );
                continue;
            }
            if let Some(why) = cb.denied() {
                bail!("{why}");
            }
            if cb.code.is_some() {
                return Ok(cb);
            }
            println!("No code in that. Paste the whole URL from the browser, or just the code.");
        }
        // stdin closed under us; leave the socket to it.
        std::future::pending().await
    }
}

/// Sets its flag when dropped: the paste leg is over, whoever won.
struct Stop(Arc<AtomicBool>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Lines typed at the terminal, until `stop` is set or stdin ends.
///
/// A line is read only once the terminal says one is waiting. A canonical-mode
/// tty is readable when a whole line is, so the read returns at once, and no read
/// is ever left pending for the next thing that asks the terminal for a line.
fn typed(stop: &AtomicBool, tx: &tokio::sync::mpsc::UnboundedSender<String>) {
    let stdin = std::io::stdin();
    while !stop.load(Ordering::Relaxed) {
        if !waiting(std::time::Duration::from_millis(100)) {
            continue;
        }
        let mut line = String::new();
        match stdin.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if tx.send(line).is_err() {
                    return;
                }
            }
        }
    }
}

/// Whether stdin has a line to read within `wait`.
#[cfg(unix)]
fn waiting(wait: std::time::Duration) -> bool {
    let mut fd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd on the stack, for the length we pass.
    unsafe { libc::poll(&mut fd, 1, wait.as_millis() as libc::c_int) > 0 }
}

/// Without poll the read blocks, on this thread alone; the stop flag is seen
/// after the next line, and the runtime never waits on it.
#[cfg(not(unix))]
fn waiting(_: std::time::Duration) -> bool {
    true
}

/// Pull `code`/`state`/`error` out of whatever a person pasted: a full URL, the
/// `/callback?...` target, a bare query string, or the code alone. Pure — no I/O.
fn parse_pasted(input: &str) -> Callback {
    // Quotes come along when a URL is copied out of some terminals and chats.
    let s = input.trim().trim_matches(|c| c == '"' || c == '\'');
    let query = match s.find('?') {
        Some(i) => &s[i + 1..],
        // No `?` at all: a bare query string still has `code=`, anything else is
        // the code itself — unless it is a command or another address. A code
        // carries no space and no scheme, and a line pasted in after the login
        // command (`curl … \`) was sent to IAM as one.
        None if s.contains('=') => s,
        None if s.contains(char::is_whitespace) || s.contains("://") => return Callback::default(),
        None => {
            return Callback {
                code: Some(s.to_string()),
                ..Callback::default()
            }
        }
    };
    let mut cb = Callback::default();
    for (k, v) in Url::parse(&format!("http://127.0.0.1/?{query}"))
        .iter()
        .flat_map(|u| {
            u.query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
        })
    {
        match k.as_str() {
            "code" => cb.code = Some(v),
            "state" => cb.state = Some(v),
            "error" => cb.error = Some(v),
            "error_description" => cb.reason = Some(v),
            _ => {}
        }
    }
    cb
}

/// An empty, finished response. Anything that is not the login redirect (the
/// favicon, above all) gets this, so the tab can stop spinning.
const EMPTY_OK: &str = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Read one HTTP request, stopping at the header terminator. A browser writes
/// the request in one segment almost always; the loop is for the time it does not.
async fn read_request(stream: &mut TcpStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16_384 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn request_target(request: &str) -> Option<&str> {
    request.lines().next()?.split_whitespace().nth(1)
}

/// Accept loopback requests until the login redirect arrives, and answer that
/// redirect before returning. A favicon (or anything else) that shows up first
/// is answered and skipped: taking it for the callback is how the real
/// navigation was left hanging. Errors if the provider reported `error=...`,
/// if there is no code, or if the redirect does not carry back the `state`
/// this login sent.
async fn capture_callback(
    listener: &TcpListener,
    state: &str,
    origin: &str,
) -> Result<(Callback, TcpStream)> {
    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .context("accepting loopback callback")?;
        // A connection that never sends a request (a speculative socket) must
        // not sit here for the life of the login. Drop it and keep waiting
        // for the redirect.
        let request = match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_request(&mut stream),
        )
        .await
        {
            Ok(Ok(body)) => body,
            _ => {
                let _ = stream.shutdown().await;
                continue;
            }
        };
        let target = request_target(&request).unwrap_or("");
        if !target.starts_with("/callback") {
            reply(&mut stream, EMPTY_OK).await;
            continue;
        }

        let cb = parse_callback(target)?;

        // A browser always sends back what we put in the authorize URL, so here —
        // unlike a hand-typed code — an absent state is as wrong as a wrong one.
        let refusal = if let Some(why) = cb.denied() {
            Some(why)
        } else if cb.code.is_none() {
            Some("no authorization code in callback".to_string())
        } else if cb.state.as_deref() != Some(state) {
            Some("state mismatch — possible CSRF; aborting login".to_string())
        } else {
            None
        };
        if let Some(why) = refusal {
            reply(&mut stream, &conclusion(origin, Some(&why))).await;
            bail!(why);
        }
        // The document stays unanswered until the token says who this is.
        // The caller writes the page onto this stream.
        return Ok((cb, stream));
    }
}

/// Write one HTTP response and close. A browser that has gone away is not an
/// error the login needs to hear about.
async fn reply(stream: &mut TcpStream, response: &str) {
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    // FIN, not a drop the process gets around to later. A browser that received
    // Content-Length still keeps the tab spinning until the connection closes.
    let _ = stream.shutdown().await;
}

/// How the browser tab ends a login. Success stays on the loopback and shows
/// a finished page: the account home that used to receive this redirect renders
/// as a blank white sheet, and a person who just signed in from the terminal
/// wants confirmation they can close, not another site. Failure stays here too
/// and says why. Both are in the brand's colours. Pure — no I/O.
fn html_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn conclusion(origin: &str, failure: Option<&str>) -> String {
    let origin_trim = origin.trim_end_matches('/');
    let host = escape(origin_trim.split("://").nth(1).unwrap_or(origin_trim));
    match failure {
        None => {
            let body = signed_in_page(origin, None, None, "");
            html_ok(&body)
        }
        Some(why) => {
            let why = escape(why);
            let body = format!(
                "<!doctype html><meta charset=utf-8><meta name=color-scheme content=dark>\
                 <title>Sign-in failed — {host}</title>\
                 <body style=\"margin:0;min-height:100vh;display:grid;place-items:center;background:#000;color:#fff;\
                 font-family:Inter,ui-sans-serif,system-ui,sans-serif\">\
                 <main style=\"max-width:28rem;padding:2rem;text-align:center\">\
                 <p style=\"font-size:.875rem;letter-spacing:.08em;text-transform:uppercase;color:#a1a1aa\">{host}</p>\
                 <h1 style=\"font-size:1.5rem;font-weight:600;margin:.5rem 0 1rem\">Sign-in failed</h1>\
                 <p style=\"color:#d4d4d8;line-height:1.5\">{why}</p>\
                 <p style=\"color:#a1a1aa\">Run <code style=\"color:#fff\">hanzo auth login</code> again.</p></main></body>"
            );
            format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
    }
}

/// The Hanzo block-H at the size hanzo.ai draws it in the footer: 24px, no
/// baked-in square, so it reads white on this page's dark ground.
const HANZO_MARK: &str = concat!(
    r##"<svg width="24" height="24" viewBox="0 0 67 67" fill="#f4f4f5" aria-hidden="true">"##,
    r#"<path d="M22.21 67V44.6369H0V67H22.21Z"/>"#,
    r#"<path d="M66.7038 22.3184H22.2534L0.0878906 44.6367H44.4634L66.7038 22.3184Z"/>"#,
    r#"<path d="M22.21 0H0V22.3184H22.21V0Z"/>"#,
    r#"<path d="M66.7198 0H44.5098V22.3184H66.7198V0Z"/>"#,
    r#"<path d="M66.7198 67V44.6369H44.5098V67H66.7198Z"/>"#,
    "</svg>"
);

/// The canonical lowercase "hanzo" SVG wordmark from hanzo.ai (`viewBox="0 0 2683 722"`),
/// drawn inline so loopback pages need no webfont to match hanzo.ai pixel-for-pixel.
const HANZO_WORDMARK: &str = concat!(
    r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2683 722" style="height:0.722em;width:auto;display:block" fill="currentColor" aria-hidden="true">"##,
    r#"<path data-glyph="h" d="M0 710V0H150V240Q172 200 211.0 181.0Q250 162 298 162Q388 162 433.5 219.0Q479 276 479 365V710H329V401Q329 341 310.0 311.0Q291 281 248 281Q202 281 176.0 312.5Q150 344 150 405V710Z"/>"#,
    r#"<path data-glyph="a" d="M709 722Q625 722 573.0 683.5Q521 645 521 576Q521 505 565.5 466.5Q610 428 697 410L870 376Q870 271 779 271Q696 271 681 348L530 341Q545 253 609.5 207.5Q674 162 779 162Q899 162 959.5 219.5Q1020 277 1020 386V569Q1020 592 1027.5 599.5Q1035 607 1050 607H1065V710Q1058 712 1042.5 714.0Q1027 716 1012 716Q971 716 938.5 698.5Q906 681 896 633L894 628Q874 671 826.0 696.5Q778 722 709 722ZM745 619Q801 619 835.5 586.0Q870 553 870 496V470L748 496Q675 510 675 562Q675 619 745 619Z"/>"#,
    r#"<path data-glyph="n" d="M1109 710V174H1244L1247 263Q1269 208 1311.0 185.0Q1353 162 1406 162Q1493 162 1540.5 217.0Q1588 272 1588 365V710H1438V415Q1438 351 1420.5 316.0Q1403 281 1356 281Q1309 281 1284.0 316.0Q1259 351 1259 415V710Z"/>"#,
    r#"<path data-glyph="z" d="M1626 710V592L1921 286H1638V174H2101V292L1801 598H2109V710Z"/>"#,
    r#"<path data-glyph="o" d="M2411 722Q2329 722 2268.0 687.5Q2207 653 2173.0 590.0Q2139 527 2139 442Q2139 357 2173.0 294.5Q2207 232 2268.0 197.0Q2329 162 2411 162Q2493 162 2554.5 197.0Q2616 232 2649.5 294.5Q2683 357 2683 442Q2683 527 2649.5 590.0Q2616 653 2554.5 687.5Q2493 722 2411 722ZM2411 607Q2467 607 2498.0 563.5Q2529 520 2529 442Q2529 364 2498.0 320.5Q2467 277 2411 277Q2355 277 2324.0 320.5Q2293 364 2293 442Q2293 520 2324.0 563.5Q2355 607 2411 607Z"/>"#,
    "</svg>"
);

/// "lux.id" → "Lux ID". hanzo.ai / hanzo.id do not use this: that corner renders the canonical `hanzo` wordmark.
fn id_label(host: &str) -> String {
    let short = host.split('.').next().unwrap_or(host);
    let mut chars = short.chars();
    match chars.next() {
        Some(first) => format!("{}{} ID", first.to_uppercase(), chars.as_str()),
        None => "ID".to_string(),
    }
}

/// The corner wordmark and footer mark of a loopback page, matching hanzo.ai:
/// on hanzo.ai / hanzo.id the corner renders the canonical lowercase `hanzo` SVG wordmark
/// and both open https://hanzo.ai; another issuer gets its own "<Name> ID" and no mark.
fn chrome(host: &str) -> (String, String) {
    if host == "hanzo.ai" || host == "hanzo.id" {
        (
            format!(
                "<a href=\"https://hanzo.ai\" aria-label=\"hanzo\" data-slot=\"wordmark\" \
                 style=\"position:absolute;top:24px;left:24px;margin:0;display:inline-flex;align-items:center;\
                 font-size:28px;line-height:1;color:#f4f4f5;text-decoration:none;cursor:pointer\">{HANZO_WORDMARK}</a>"
            ),
            format!(
                "<a href=\"https://hanzo.ai\" aria-label=\"hanzo\" style=\"display:inline-flex;color:inherit;text-decoration:none;cursor:pointer\">{HANZO_MARK}</a>"
            ),
        )
    } else {
        (
            format!(
                "<p style=\"position:absolute;top:24px;left:24px;margin:0;font-size:19px;font-weight:600;\
                 letter-spacing:-0.4px;line-height:1\">{}</p>",
                id_label(host)
            ),
            String::new(),
        )
    }
}

/// One loopback page: the corner, an optional account face at the top right,
/// and a message in the middle. Self-contained; the loopback has no stylesheet.
fn page(origin: &str, title: &str, account: &str, heading: &str, detail: &str) -> String {
    let origin = origin.trim_end_matches('/');
    let host = escape(origin.split("://").nth(1).unwrap_or(origin));
    let (corner, mark) = chrome(&host);
    format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=color-scheme content=dark>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\"><title>{title} — {host}</title>\
         <style>summary{{list-style:none;cursor:pointer}}summary::-webkit-details-marker{{display:none}}\
         summary:focus-visible,button:focus-visible{{outline:2px solid #a1a1aa;outline-offset:2px}}</style>\
         <body style=\"margin:0;min-height:100vh;min-height:100dvh;background:#070709;color:#f4f4f5;position:relative;\
         display:flex;flex-direction:column;font-family:Zen,Inter,ui-sans-serif,system-ui,-apple-system,sans-serif\">\
         {corner}{account}\
         <main style=\"flex:1;display:flex;flex-direction:column;justify-content:center;align-items:center;\
         text-align:center;padding:5.5rem 1.5rem 1.5rem\">\
         <h1 style=\"margin:0 0 .75rem;font-size:1.5rem;font-weight:600;letter-spacing:-.025em\">{heading}</h1>\
         <p style=\"margin:0;color:#a1a1aa;line-height:1.55\">{detail}</p>\
         </main>\
         <footer style=\"display:flex;justify-content:center;padding:0 0 32px\">{mark}</footer>\
         </body></html>"
    )
}

/// The page a finished `hanzo auth login` leaves in the browser. It names the
/// identity that signed in, and the one the terminal goes on as: the same one,
/// or `kept` when hanzo.ai answered with an account nobody chose, or `--as`
/// signed in another org, and the active identity stays as it was. The account
/// chip at the top right opens a panel that says the same plainly and offers
/// `again`, the command that asks which account, to copy. Nothing on it
/// changes anything and it calls nothing: the port closes when the command
/// returns, and `hanzo auth switch` is the one way to switch.
fn signed_in_page(origin: &str, who: Option<&Shown>, kept: Option<&str>, again: &str) -> String {
    let account = who
        .map(|who| account_face(who, kept, again))
        .unwrap_or_default();
    let detail = match (who, kept) {
        (Some(who), Some(kept)) => format!(
            "Added {}. The terminal still uses {}.<br><code>hanzo auth switch {}</code> switches.",
            escape(&who.id),
            escape(kept),
            escape(&who.id)
        ),
        (Some(who), None) => format!(
            "The terminal continues as {}.<br>You can close this tab.",
            escape(&who.id)
        ),
        (None, _) => "Return to the terminal.<br>You can close this tab.".to_string(),
    };
    page(origin, "Signed in", &account, "You're signed in", &detail)
}

/// The page `hanzo auth logout` leaves in the browser once hanzo.ai has ended
/// that browser's sessions.
fn signed_out_page(origin: &str) -> String {
    page(
        origin,
        "Signed out",
        "",
        "You're signed out",
        "This browser is signed out too, so the next sign-in asks which account.<br>You can close this tab.",
    )
}

/// The account a page names, top right: initial, name, and owner. It opens a
/// panel (a `<details>`, so it needs no script to open) that says which
/// account signed in, which identity the terminal uses, and how to sign in as
/// a different account: `again` is shown and copied, since only the terminal
/// that holds the sign-in can ask hanzo.ai which account to continue as.
fn account_face(who: &Shown, kept: Option<&str>, again: &str) -> String {
    let letter = who
        .label
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string());
    let name = who
        .id
        .split_once('/')
        .map(|(_, name)| name)
        .unwrap_or(who.id.as_str());
    let title = if who.label == who.id {
        name
    } else {
        who.label.as_str()
    };
    let owner = who
        .id
        .split_once('/')
        .map(|(owner, _)| owner)
        .unwrap_or(who.id.as_str());
    let uses = match kept {
        Some(kept) => format!(
            "<b>{}</b><br><span style=\"color:#a1a1aa\"><code>hanzo --as {} …</code> uses {}</span>",
            escape(kept),
            escape(owner),
            escape(&who.id)
        ),
        None => format!("<b>{}</b>", escape(&who.id)),
    };
    let different = if again.is_empty() {
        String::new()
    } else {
        format!(
            "<div style=\"margin-top:12px;padding-top:12px;border-top:1px solid #2a2a2e\">\
             <button type=button data-c=\"{cmd}\" \
             onclick=\"try{{navigator.clipboard.writeText(this.dataset.c);this.textContent='Copied'}}catch(e){{}}\" \
             style=\"font:inherit;font-size:13px;font-weight:600;color:#f4f4f5;background:#27272a;\
             border:1px solid #3f3f46;border-radius:8px;padding:6px 12px;cursor:pointer\">Use a different account</button>\
             <div style=\"margin-top:8px;color:#a1a1aa\">Run <code style=\"color:#f4f4f5\">{cmd}</code> in the terminal \
             and hanzo.ai asks which account.</div></div>",
            cmd = escape(again)
        )
    };
    format!(
        "<details style=\"position:absolute;top:16px;right:16px;z-index:1\">\
         <summary style=\"display:flex;align-items:center;gap:8px;padding:4px 10px 4px 4px;\
         border:1px solid #2a2a2e;border-radius:999px;background:#101012\">\
         <span style=\"width:28px;height:28px;border-radius:999px;background:#27272a;display:inline-flex;\
         align-items:center;justify-content:center;font-size:12px;font-weight:600;flex:none\">{letter}</span>\
         <span style=\"display:flex;flex-direction:column;line-height:1.2;text-align:left\">\
         <span style=\"font-size:13px;font-weight:600\">{title}</span>\
         <span style=\"margin-top:2px;font-size:11px;color:#a1a1aa\">{owner}</span></span>\
         <span aria-hidden=true style=\"color:#a1a1aa;font-size:11px\">▾</span></summary>\
         <div style=\"position:absolute;right:0;top:calc(100% + 8px);width:19rem;max-width:calc(100vw - 32px);\
         box-sizing:border-box;padding:14px;border:1px solid #2a2a2e;border-radius:12px;background:#101012;\
         font-size:13px;line-height:1.5;text-align:left;box-shadow:0 12px 32px rgba(0,0,0,.5)\">\
         <div style=\"color:#a1a1aa\">Signed in</div><div><b>{title}</b><br>\
         <span style=\"color:#a1a1aa\">{id}</span></div>\
         <div style=\"margin-top:12px;color:#a1a1aa\">The terminal uses</div><div>{uses}</div>{different}</div></details>",
        letter = escape(&letter),
        title = escape(title),
        owner = escape(owner),
        id = escape(&who.id),
    )
}

/// The end-session URL (OIDC RP-Initiated Logout 1.0 §2) for `client`. With
/// `back`, the loopback IAM returns the browser to and the state it carries.
///
/// It names the client by `client_id` and sends no `id_token_hint`: IAM accepts
/// either to name the application, ends every session that browser holds
/// whichever it gets, and the CLI's own grant is already revoked (RFC 7009). A
/// hint would add nothing here but a signed identity assertion written into the
/// browser's history and whatever syncs it.
fn end_session_url(origin: &str, client: &str, back: Option<(&str, &str)>) -> Result<Url> {
    let mut q = vec![("client_id", client)];
    if let Some((redirect, state)) = back {
        q.push(("post_logout_redirect_uri", redirect));
        q.push(("state", state));
    }
    Url::parse_with_params(&paths::endpoint(origin, LOGOUT), &q).context("building end-session URL")
}

/// How long `hanzo auth logout` waits for the browser to come back.
const SIGN_OUT_WAIT: std::time::Duration = std::time::Duration::from_secs(90);

/// End the browser's session at the issuer, so the next `hanzo auth login`
/// asks which account rather than continuing as the one that signed out.
///
/// The session lives in a cookie only the browser holds, so only a browser
/// navigation can end it. With a browser here the CLI opens the end-session
/// URL and waits on a loopback for IAM to return the tab (the client's
/// registered `http://127.0.0.1/callback`, any port, RFC 8252 §7.3), then
/// closes the port. Without one it prints the URL. Returns whether the
/// browser confirmed.
pub async fn end_session(origin: &str, client: &str, open: bool) -> Result<bool> {
    let host = origin
        .trim_end_matches('/')
        .split("://")
        .nth(1)
        .unwrap_or(origin)
        .to_string();
    if !open {
        let url = end_session_url(origin, client, None)?;
        println!("To sign out of {host} in a browser too, open:\n  {url}");
        return Ok(false);
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding loopback sign-out server")?;
    let redirect = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );
    let state = pkce::generate_state();
    let url = end_session_url(origin, client, Some((redirect.as_str(), state.as_str())))?;
    println!("Signing out of {host} in your browser...");
    println!("If it does not open, visit:\n  {url}");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let to_open = url.to_string();
    std::thread::spawn(move || {
        let _ = webbrowser::open(&to_open);
    });
    Ok(matches!(
        tokio::time::timeout(SIGN_OUT_WAIT, signed_out(&listener, &state, origin)).await,
        Ok(true)
    ))
}

/// Accept loopback requests until IAM returns the tab with our state, answer it
/// with the signed-out page, and return. Anything else gets an empty answer:
/// a redirect with another state is some other tab, and this one may still come.
/// False only when the listener itself fails.
async fn signed_out(listener: &TcpListener, state: &str, origin: &str) -> bool {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return false;
        };
        let request = match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_request(&mut stream),
        )
        .await
        {
            Ok(Ok(body)) => body,
            _ => {
                let _ = stream.shutdown().await;
                continue;
            }
        };
        let target = request_target(&request).unwrap_or("");
        let ours = target.starts_with("/callback")
            && parse_callback(target).is_ok_and(|cb| cb.state.as_deref() == Some(state));
        if ours {
            reply(&mut stream, &html_ok(&signed_out_page(origin))).await;
            return true;
        }
        reply(&mut stream, EMPTY_OK).await;
    }
}

/// Text into HTML. The provider's `error` rides in on the query string, so it
/// is never markup.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iam::identity::testjwt::{claims_jwt, jwt};
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// A credential `client` was issued, holding `refresh_token`.
    fn issued_to(client: &str, refresh_token: &str) -> TokenSet {
        TokenSet {
            access_token: claims_jwt(&format!(
                r#"{{"owner":"admin","name":"z","azp":"{client}"}}"#
            )),
            token_type: "Bearer".into(),
            refresh_token: Some(refresh_token.into()),
            id_token: None,
            expires_in: None,
            scope: None,
        }
    }

    /// A stand-in IAM that records every request and answers from `answer`.
    async fn stand(
        answer: fn(&str) -> (&'static str, String),
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let req = read_http(&mut stream).await;
                record.lock().unwrap().push(req.clone());
                let (status, body) = answer(&req);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (origin, seen)
    }

    /// A descriptor as IAM serves it: the client's org and its grants.
    fn described(org: &str, device: bool) -> String {
        let device = if device {
            r#","urn:ietf:params:oauth:grant-type:device_code""#
        } else {
            ""
        };
        format!(
            r#"{{"status":"ok","msg":"","data":{{"organization":"{org}","grantTypes":["authorization_code","refresh_token"{device}]}}}}"#
        )
    }

    /// `--as <org>` is refused before any browser opens when IAM has no
    /// `<org>-cli`, or when that client signs in to another org; otherwise the
    /// descriptor says whether the client permits the device grant.
    #[tokio::test]
    async fn wire_an_org_without_its_own_cli_is_refused_before_sign_in() {
        let (origin, seen) = stand(|req| {
            if req.contains("clientId=admin-cli") {
                (
                    "400 Bad Request",
                    r#"{"status":"error","msg":"the application does not exist","data":null}"#
                        .into(),
                )
            } else if req.contains("clientId=lux-cli") {
                ("200 OK", described("lux", false))
            } else if req.contains("clientId=hanzo-cli") || req.contains("clientId=odd-cli") {
                ("200 OK", described("hanzo", true))
            } else {
                ("200 OK", "<!doctype html>".into())
            }
        })
        .await;

        let err = served(&origin, Some("admin"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("IAM has no `admin-cli` application"), "{err}");
        assert!(err.contains("`--as admin` has no admin sign-in"), "{err}");
        assert!(
            !served(&origin, Some("lux")).await.unwrap(),
            "lux-cli grants no device code"
        );
        assert!(
            served(&origin, None).await.unwrap(),
            "hanzo-cli grants the device code"
        );
        let err = served(&origin, Some("odd")).await.unwrap_err().to_string();
        assert!(
            err.contains("`odd-cli` application signs in to org `hanzo`, not `odd`"),
            "{err}"
        );
        let err = served(&origin, Some("html")).await.unwrap_err().to_string();
        assert!(err.contains("unreadable"), "{err}");

        let seen = seen.lock().unwrap();
        assert!(
            seen[0].starts_with("GET /v1/iam/auth/application?"),
            "{}",
            seen[0]
        );
        assert!(seen[0].contains("clientId=admin-cli") && seen[0].contains("responseType=code"));
        assert!(
            seen[1].contains("clientId=lux-cli"),
            "admin fell back to another client: {}",
            seen[1]
        );
    }

    /// `--ttl` reaches IAM with the code, and a sign-in that comes back longer is
    /// ended there rather than returned for filing.
    #[tokio::test]
    async fn wire_a_sign_in_asks_for_its_length_and_refuses_a_longer_one() {
        let (origin, seen) = stand(|req| {
            let life = if req.contains("code=short") {
                900
            } else {
                604_800
            };
            let token = claims_jwt(&format!(
                r#"{{"owner":"hanzo","name":"z","azp":"hanzo-cli","exp":{}}}"#,
                now_unix() + life
            ));
            (
                "200 OK",
                format!(
                    r#"{{"access_token":"{token}","token_type":"Bearer","refresh_token":"rt-1"}}"#
                ),
            )
        })
        .await;
        let redirect = "http://127.0.0.1:1/callback";
        let ttl = "15m".parse().ok();

        exchange_code(&origin, None, "short", redirect, "v", ttl)
            .await
            .unwrap();
        let err = exchange_code(&origin, None, "long", redirect, "v", ttl)
            .await
            .unwrap_err();
        assert!(err.is::<Longer>(), "{err}");
        exchange_code(&origin, None, "long", redirect, "v", None)
            .await
            .unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(seen[0].contains("lifetime=900") && seen[1].contains("lifetime=900"));
        assert!(
            seen[2].contains(REVOKE) && seen[2].contains("token=rt-1"),
            "{}",
            seen[2]
        );
        assert!(!seen[3].contains("lifetime="), "{}", seen[3]);
    }

    /// The code is exchanged through `--as`'s client, and a token for another
    /// org is refused rather than returned for filing.
    #[tokio::test]
    async fn wire_the_exchange_runs_as_the_orgs_client_and_checks_the_owner() {
        let (origin, seen) = stand(|req| {
            let owner = if req.contains("code=wrong") {
                "hanzo"
            } else {
                "admin"
            };
            let token = jwt(owner, "z");
            (
                "200 OK",
                format!(
                    r#"{{"access_token":"{token}","token_type":"Bearer","refresh_token":"rt-1"}}"#
                ),
            )
        })
        .await;
        let redirect = "http://127.0.0.1:1/callback";

        let tokens = exchange_code(&origin, Some("admin"), "right", redirect, "v", None)
            .await
            .unwrap();
        assert_eq!(
            Identity::from_access_token(&tokens.access_token)
                .unwrap()
                .to_string(),
            "admin/z"
        );
        let err = exchange_code(&origin, Some("admin"), "wrong", redirect, "v", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("IAM returned hanzo/z, which is not in admin"),
            "{err}"
        );

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter().all(|req| req.contains("client_id=admin-cli")),
            "{seen:?}"
        );
    }

    /// Refresh and revocation present the client the credential was issued to,
    /// read off its own `azp` (else its one `aud`), never a constant; a
    /// credential naming no client sends nothing.
    #[tokio::test]
    async fn wire_refresh_and_revoke_present_the_credentials_own_client() {
        let (origin, seen) = stand(|req| {
            if req.contains("/v1/iam/oauth/revoke") {
                return ("200 OK", String::new());
            }
            let token = jwt("admin", "z");
            (
                "200 OK",
                format!(
                    r#"{{"access_token":"{token}","token_type":"Bearer","refresh_token":"rt-2"}}"#
                ),
            )
        })
        .await;

        refresh(&origin, &issued_to("admin-cli", "rt-1"), None)
            .await
            .unwrap();
        revoke(&origin, &issued_to("admin-cli", "rt-1"))
            .await
            .unwrap();
        let aud = TokenSet {
            access_token: claims_jwt(r#"{"owner":"lux","name":"z","aud":["lux-cli"]}"#),
            ..issued_to("", "rt-lux")
        };
        refresh(&origin, &aud, None).await.unwrap();
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 3);
            assert!(
                seen[0].contains("grant_type=refresh_token")
                    && seen[0].contains("client_id=admin-cli")
            );
            assert!(
                seen[1].contains("/v1/iam/oauth/revoke") && seen[1].contains("client_id=admin-cli")
            );
            assert!(
                seen[2].contains("refresh_token=rt-lux") && seen[2].contains("client_id=lux-cli")
            );
            assert!(
                seen.iter().all(|req| !req.contains("hanzo-cli")),
                "{seen:?}"
            );
        }

        let nameless = TokenSet {
            access_token: jwt("admin", "z"),
            ..issued_to("", "rt-x")
        };
        let err = refresh(&origin, &nameless, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("names no client"), "{err}");
        let err = revoke(&origin, &nameless).await.unwrap_err().to_string();
        assert!(err.contains("names no client"), "{err}");
        revoke(
            &origin,
            &TokenSet {
                refresh_token: None,
                ..nameless
            },
        )
        .await
        .unwrap();
        assert_eq!(
            seen.lock().unwrap().len(),
            3,
            "a credential naming no client was sent anyway"
        );
    }

    /// A refresh IAM refuses is `Spent` (sign in again); one it never answered,
    /// or answered with its own failure, is not.
    #[tokio::test]
    async fn wire_a_refused_refresh_is_spent_and_an_unanswered_one_is_not() {
        let (origin, _) = stand(|req| {
            if req.contains("refresh_token=rt-down") {
                ("503 Service Unavailable", String::new())
            } else if req.contains("refresh_token=rt-busy") {
                ("429 Too Many Requests", String::new())
            } else if req.contains("refresh_token=rt-slow") {
                ("408 Request Timeout", String::new())
            } else if req.contains("refresh_token=rt-denied") {
                ("403 Forbidden", String::new())
            } else {
                (
                    "400 Bad Request",
                    r#"{"error":"invalid_grant","error_description":"refresh token expired"}"#
                        .into(),
                )
            }
        })
        .await;
        let refused = refresh(&origin, &issued_to("admin-cli", "rt-old"), None)
            .await
            .unwrap_err();
        assert!(refused.is::<Spent>(), "{refused}");
        assert!(
            refused.to_string().contains("refresh token expired"),
            "{refused}"
        );
        let nameless = TokenSet {
            access_token: jwt("admin", "z"),
            ..issued_to("", "rt-x")
        };
        assert!(refresh(&origin, &nameless, None)
            .await
            .unwrap_err()
            .is::<Spent>());
        let denied = refresh(&origin, &issued_to("admin-cli", "rt-denied"), None)
            .await
            .unwrap_err();
        assert!(denied.is::<Spent>(), "{denied}");
        for transient in ["rt-down", "rt-busy", "rt-slow"] {
            let err = refresh(&origin, &issued_to("admin-cli", transient), None)
                .await
                .unwrap_err();
            assert!(!err.is::<Spent>(), "{transient}: {err}");
        }
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gone = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        assert!(!refresh(&gone, &issued_to("admin-cli", "rt"), None)
            .await
            .unwrap_err()
            .is::<Spent>());
    }

    /// Transient gateway outages (`502`/`503`/`504`) and `429` retry with the
    /// bounded backoff ladder and preserve the session (`Transient`/`Unsent`,
    /// never `Spent`); `500` and `400`/`401`/`403` are sent once without retry.
    #[tokio::test]
    async fn wire_only_a_refresh_that_never_arrived_is_sent_again() {
        let fast = [
            std::time::Duration::from_millis(1),
            std::time::Duration::from_millis(2),
            std::time::Duration::from_millis(3),
        ];
        for (status, sent) in [
            ("502 Bad Gateway", 4),
            ("503 Service Unavailable", 4),
            ("504 Gateway Timeout", 4),
            ("429 Too Many Requests", 4),
            ("500 Internal Server Error", 1),
        ] {
            let (origin, seen) = stand(match status {
                "502 Bad Gateway" => |_| ("502 Bad Gateway", String::new()),
                "503 Service Unavailable" => |_| ("503 Service Unavailable", String::new()),
                "504 Gateway Timeout" => |_| ("504 Gateway Timeout", String::new()),
                "429 Too Many Requests" => |_| ("429 Too Many Requests", String::new()),
                _ => |_| ("500 Internal Server Error", String::new()),
            })
            .await;
            let err = spend_with_delays(&origin, &issued_to("admin-cli", "rt-once"), None, &fast)
                .await
                .unwrap_err();
            assert!(!err.is::<Spent>(), "{status}: {err}");
            if status.starts_with("502") || status.starts_with("503") || status.starts_with("504") {
                assert!(err.is::<Transient>(), "{status}: {err}");
                assert!(
                    err.to_string().contains("session preserved"),
                    "{status}: {err}"
                );
            }
            assert_eq!(
                seen.lock().unwrap().len(),
                sent,
                "{status}: the refresh token was sent {} times",
                seen.lock().unwrap().len()
            );
        }
    }

    /// A transient `502` followed by `200 OK` recovers transparently on retry,
    /// and `userinfo_at` classifies `502` as `Transient` rather than "session expired".
    #[tokio::test]
    async fn wire_transient_502_recovers_on_retry_and_userinfo_preserves_session() {
        use std::sync::atomic::AtomicUsize;
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        CALLS.store(0, Ordering::SeqCst);

        fn flaky_502(req: &str) -> (&'static str, String) {
            if req.contains("/v1/iam/oauth/userinfo") {
                return ("502 Bad Gateway", String::new());
            }
            let n = CALLS.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                ("502 Bad Gateway", String::new())
            } else {
                let token = claims_jwt(
                    r#"{"owner":"hanzo","name":"z","sub":"u-1","azp":"hanzo-cli","aud":["hanzo-cli"]}"#,
                );
                (
                    "200 OK",
                    format!(
                        r#"{{"access_token":"{token}","token_type":"Bearer","refresh_token":"rt-2"}}"#
                    ),
                )
            }
        }

        let (origin, _) = stand(flaky_502).await;

        let fast = [
            std::time::Duration::from_millis(1),
            std::time::Duration::from_millis(2),
            std::time::Duration::from_millis(3),
        ];
        let fresh = spend_with_delays(&origin, &issued_to("hanzo-cli", "rt-1"), None, &fast)
            .await
            .unwrap();
        assert_eq!(fresh.refresh_token.as_deref(), Some("rt-2"));
        assert_eq!(CALLS.load(Ordering::SeqCst), 3);

        let ui_err = userinfo_at(&origin, "tok").await.unwrap_err();
        assert!(ui_err.is::<Transient>(), "{ui_err}");
        assert!(ui_err
            .to_string()
            .contains("API temporarily unreachable (502)"));
        assert!(!ui_err.to_string().contains("session may be expired"));
    }

    fn admin(req: &str) -> (&'static str, String) {
        let token = claims_jwt(
            r#"{"owner":"admin","name":"z","sub":"u-1","azp":"admin-cli","aud":["admin-cli"]}"#,
        );
        if req.starts_with("GET /v1/iam/auth/application") {
            return ("200 OK", described("admin", false));
        }
        if req.contains("/v1/iam/oauth/revoke") {
            return ("200 OK", String::new());
        }
        (
            "200 OK",
            format!(
                r#"{{"access_token":"{token}","token_type":"Bearer","refresh_token":"rt-admin"}}"#
            ),
        )
    }

    /// `hanzo --as admin auth login` end to end over the wire, as it runs where
    /// no browser opens: the descriptor grants `admin-cli` no device code, so
    /// the sign-in is the browser flow's (authorize URL, pasted code, exchange),
    /// then the owner check, a refresh and a revocation. Every request names
    /// `admin-cli`, none `hanzo-cli`, and nothing reaches the device endpoint.
    /// (Filing it beside the default is the shipped binary's test in
    /// `tests/menu.rs`; picking the leg is `login::by_device`.)
    #[tokio::test]
    async fn wire_as_admin_signs_in_by_paste_and_renews_through_admin_cli() {
        let (origin, seen) = stand(admin).await;
        let org = Some("admin");

        assert!(
            !served(&origin, org).await.unwrap(),
            "admin-cli must not grant the device code"
        );
        let url = build_authorize_url(
            &origin,
            org,
            "http://127.0.0.1:1/callback",
            "C",
            "S",
            &Ask::default(),
        )
        .unwrap();
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "admin-cli");
        let tokens = exchange_code(
            &origin,
            org,
            "pasted",
            "http://127.0.0.1:1/callback",
            "V",
            None,
        )
        .await
        .unwrap();
        let fresh = refresh(&origin, &tokens, None).await.unwrap();
        revoke(&origin, &fresh).await.unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(seen[0].contains("clientId=admin-cli"), "{}", seen[0]);
        assert!(
            seen[1].contains("grant_type=authorization_code") && seen[1].contains("code=pasted")
        );
        assert!(
            seen[2].contains("grant_type=refresh_token")
                && seen[2].contains("refresh_token=rt-admin")
        );
        assert!(seen[3].contains("/v1/iam/oauth/revoke"));
        assert!(
            seen[1..]
                .iter()
                .all(|req| req.contains("client_id=admin-cli")),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .all(|req| !req.contains("hanzo-cli") && !req.contains("oauth/device")),
            "{seen:?}"
        );
    }

    fn lux(req: &str) -> (&'static str, String) {
        if req.starts_with("GET /v1/iam/auth/application") {
            return ("200 OK", described("lux", true));
        }
        if req.contains("/v1/iam/oauth/device") {
            return (
                "200 OK",
                r#"{"device_code":"dc-1","user_code":"ABCD-EFGH","verification_uri":"http://127.0.0.1/device","expires_in":60,"interval":1}"#.into(),
            );
        }
        let token = claims_jwt(r#"{"owner":"lux","name":"z","sub":"u-1","azp":"lux-cli"}"#);
        (
            "200 OK",
            format!(
                r#"{{"access_token":"{token}","token_type":"Bearer","refresh_token":"rt-lux"}}"#
            ),
        )
    }

    /// A client whose descriptor grants the device code signs in by it where no
    /// browser opens, and the grant and its poll both name that org's client.
    #[tokio::test]
    async fn wire_a_client_granted_the_device_code_signs_in_by_it_as_itself() {
        let (origin, seen) = stand(lux).await;
        assert!(served(&origin, Some("lux")).await.unwrap());
        let tokens = crate::iam::device::login(&origin, "hanzo", Some("lux"), None, None)
            .await
            .unwrap();
        owned(&tokens, Some("lux")).unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert!(seen[1].contains("/v1/iam/oauth/device") && seen[1].contains("client_id=lux-cli"));
        assert!(seen[2].contains("device_code=dc-1") && seen[2].contains("client_id=lux-cli"));
        assert!(
            seen.iter().all(|req| !req.contains("hanzo-cli")),
            "{seen:?}"
        );
    }

    /// Where no browser opens and stdin is not a terminal, nothing can paste
    /// the callback, so the paste leg refuses at once instead of waiting forever.
    #[tokio::test]
    async fn a_paste_leg_with_no_terminal_refuses_at_once() {
        if std::io::stdin().is_terminal() {
            return;
        }
        let err = match login("hanzo", Some("admin"), false, &Ask::default()).await {
            Err(err) => err.to_string(),
            Ok(_) => panic!("a sign-in with nothing to paste into started"),
        };
        assert!(err.contains("`admin-cli` permits no device grant"), "{err}");
        assert!(err.contains("run this at a terminal"), "{err}");
    }

    #[test]
    fn server_url_known_and_unknown() {
        assert_eq!(server_url("hanzo").unwrap(), "https://hanzo.ai");
        assert_eq!(server_url("lux").unwrap(), "https://lux.id");
        assert_eq!(server_url("zoo").unwrap(), "https://zoo.id");
        assert!(server_url("bogus").is_err());
    }

    #[test]
    fn authorize_url_is_hip0111_pkce_s256() {
        let url = build_authorize_url(
            "https://hanzo.ai",
            None,
            "http://127.0.0.1:54321/callback",
            "CHALLENGE",
            "STATE",
            &Ask::default(),
        )
        .unwrap();
        // Exact HIP-0111 path — never /api/, never legacy /oauth/authorize.
        assert_eq!(url.path(), "/v1/iam/oauth/authorize");
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], "hanzo-cli");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["code_challenge"], "CHALLENGE");
        assert_eq!(q["state"], "STATE");
        assert_eq!(q["scope"], SCOPE);
        assert_eq!(q["redirect_uri"], "http://127.0.0.1:54321/callback");
        assert_eq!(
            q["prompt"], "select_account",
            "a plain login asks which account"
        );
        assert!(!q.contains_key("login_hint"));

        let chosen = build_authorize_url(
            "https://hanzo.ai",
            Some("admin"),
            "http://127.0.0.1:1/callback",
            "C",
            "S",
            &Ask::default(),
        )
        .unwrap();
        let q: HashMap<_, _> = chosen.query_pairs().into_owned().collect();
        assert_eq!(q["prompt"], "select_account");
        assert_eq!(
            q["client_id"], "admin-cli",
            "--as admin signs in through admin's own client"
        );

        // `--account`: the hint, and no chooser, since the account is named.
        let named = build_authorize_url(
            "https://hanzo.ai",
            None,
            "http://127.0.0.1:1/callback",
            "C",
            "S",
            &Ask {
                hint: Some("z@hanzo.ai".into()),
                ttl: None,
            },
        )
        .unwrap();
        let q: HashMap<_, _> = named.query_pairs().into_owned().collect();
        assert_eq!(q["login_hint"], "z@hanzo.ai");
        assert!(!q.contains_key("prompt"));
    }

    #[test]
    fn the_client_is_the_orgs_own_cli() {
        assert_eq!(client(None), "hanzo-cli");
        assert_eq!(client(Some("admin")), "admin-cli");
        assert_eq!(client(Some("lux")), "lux-cli");
    }

    #[test]
    fn a_token_outside_the_named_org_is_refused() {
        let held = |owner: &str| TokenSet {
            access_token: jwt(owner, "z"),
            token_type: "Bearer".into(),
            refresh_token: None,
            id_token: None,
            expires_in: None,
            scope: None,
        };
        owned(&held("hanzo"), None).unwrap();
        owned(&held("admin"), Some("admin")).unwrap();
        let err = owned(&held("hanzo"), Some("admin"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("hanzo/z") && err.contains("admin-cli"),
            "{err}"
        );
        assert!(
            err.contains("not in admin") && err.contains("nothing was stored"),
            "{err}"
        );
    }

    #[test]
    fn parse_callback_decodes_code_and_state() {
        let cb = parse_callback("/callback?code=the%2Bcode&state=xyz").unwrap();
        assert_eq!(cb.code.as_deref(), Some("the+code")); // %2B -> +
        assert_eq!(cb.state.as_deref(), Some("xyz"));
        assert!(cb.error.is_none());
    }

    #[test]
    fn parse_callback_surfaces_provider_error() {
        let cb = parse_callback("/callback?error=access_denied").unwrap();
        assert_eq!(cb.error.as_deref(), Some("access_denied"));
        assert!(cb.code.is_none());
    }

    #[test]
    fn a_refusal_says_the_issuers_reason() {
        let cb = parse_callback(
            "/callback?error=invalid_request&error_description=the+identity+provider+returned+no+code&state=s",
        )
        .unwrap();
        assert_eq!(
            cb.denied().as_deref(),
            Some("authorization denied: invalid_request (the identity provider returned no code)")
        );
        let bare = parse_callback("/callback?error=access_denied").unwrap();
        assert_eq!(
            bare.denied().as_deref(),
            Some("authorization denied: access_denied")
        );
        let pasted = parse_pasted(
            "http://127.0.0.1:1/callback?error=invalid_request&error_description=PKCE+is+required",
        );
        assert_eq!(
            pasted.denied().as_deref(),
            Some("authorization denied: invalid_request (PKCE is required)")
        );
    }

    // Drive the real loopback server over a TCP socket. The redirect is answered
    // before we return, and a favicon that arrives first does not eat that
    // response — that request is what left the tab spinning.
    #[tokio::test]
    async fn loopback_captures_code_then_shows_the_signed_in_page() {
        use tokio::net::TcpStream;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (cb, mut stream) = capture_callback(&listener, "xyz", "https://hanzo.ai")
                .await
                .unwrap();
            reply(&mut stream, &conclusion("https://hanzo.ai", None)).await;
            cb
        });

        let mut favicon = TcpStream::connect(addr).await.unwrap();
        favicon
            .write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut icon = Vec::new();
        favicon.read_to_end(&mut icon).await.unwrap();
        let icon = String::from_utf8_lossy(&icon);
        assert!(icon.starts_with("HTTP/1.1 204"), "got: {icon}");

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /callback?code=abc&state=xyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let cb = server.await.unwrap();
        assert_eq!(cb.code.as_deref(), Some("abc"));
        assert_eq!(cb.state.as_deref(), Some("xyz"));

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"), "got: {response}");
        assert!(!response.contains("Location:"), "got: {response}");
        assert!(response.contains("You're signed in"), "got: {response}");
        assert!(response.contains("aria-label=\"hanzo\""), "got: {response}");
        assert!(
            response.contains("viewBox=\"0 0 2683 722\""),
            "got: {response}"
        );
        assert!(!response.contains(">Hanzo AI<"), "got: {response}");
        assert_eq!(
            response.matches("href=\"https://hanzo.ai\"").count(),
            2,
            "got: {response}"
        );
        assert!(!response.contains("Hanzo ID"), "got: {response}");
        assert!(response.contains("top:24px;left:24px"), "got: {response}");
        assert!(
            response.contains("M22.21 67V44.6369H0V67H22.21Z"),
            "got: {response}"
        );
        assert!(!response.contains("<circle"), "got: {response}");
        assert!(response.contains("background:#070709"), "got: {response}");
    }

    /// The page names who signed in and who the terminal goes on as, and
    /// offers nothing to click: switching is `hanzo auth switch`, in the terminal.
    #[test]
    fn signed_in_page_names_the_account_and_the_one_the_terminal_uses() {
        let who = Shown {
            label: "z@hanzo.ai".into(),
            id: "hanzo/z".into(),
        };
        let page = signed_in_page("https://hanzo.ai", Some(&who), None, "hanzo auth login");
        assert!(
            page.contains("The terminal continues as hanzo/z."),
            "{page}"
        );
        assert!(page.contains("z@hanzo.ai"), "{page}");
        assert!(page.contains("top:16px;right:16px"), "{page}");
        assert_eq!(
            page.matches("href=\"https://hanzo.ai\"").count(),
            2,
            "{page}"
        );
        // The chip opens a panel: who signed in, who the terminal uses, and the
        // command that asks which account. It calls nothing and switches nothing.
        assert!(
            page.contains("<details") && page.contains("<summary"),
            "{page}"
        );
        assert!(
            page.contains("The terminal uses</div><div><b>hanzo/z</b>"),
            "{page}"
        );
        assert!(page.contains("Use a different account"), "{page}");
        assert!(page.contains("data-c=\"hanzo auth login\""), "{page}");
        for gone in [
            "/switch",
            "/remove",
            "/add",
            "Add account",
            "fetch(",
            "XMLHttpRequest",
            "<form",
            "<script",
        ] {
            assert!(!page.contains(gone), "{gone}: {page}");
        }

        let kept = signed_in_page(
            "https://hanzo.ai",
            Some(&who),
            Some("hanzo/grundy"),
            "hanzo auth login",
        );
        assert!(
            kept.contains("Added hanzo/z. The terminal still uses hanzo/grundy."),
            "{kept}"
        );
        assert!(
            kept.contains("<code>hanzo auth switch hanzo/z</code>"),
            "{kept}"
        );
        assert!(
            kept.contains("The terminal uses</div><div><b>hanzo/grundy</b>"),
            "{kept}"
        );
        assert!(
            kept.contains("<code>hanzo --as hanzo …</code> uses hanzo/z"),
            "{kept}"
        );

        let bare = signed_in_page("https://hanzo.ai", None, None, "");
        assert!(
            !bare.contains("<details") && !bare.contains("Use a different account"),
            "{bare}"
        );

        let hostile = Shown {
            label: "<b>x</b>".into(),
            id: "hanzo/<i>".into(),
        };
        let page = signed_in_page(
            "https://hanzo.ai",
            Some(&hostile),
            Some("hanzo/<s>"),
            "hanzo \"<u>\"",
        );
        assert!(
            !page.contains("<b>x")
                && !page.contains("<i>")
                && !page.contains("<s>")
                && !page.contains("<u>"),
            "{page}"
        );
    }

    // The first write is not the tab's only try. Safari retries the redirect,
    // and the process has to be there for it while the identity is filed,
    // then gone: nothing listens once the command has returned.
    #[tokio::test]
    async fn finish_answers_the_tab_and_its_retry_then_closes_the_port() {
        use tokio::net::TcpStream;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut tab = TcpStream::connect(addr).await.unwrap();
        let (held_stream, _) = listener.accept().await.unwrap();
        let held = Held {
            listener,
            origin: "https://hanzo.ai".into(),
            waiting: vec![held_stream],
        };
        let tokens = TokenSet {
            access_token: jwt("hanzo", "z"),
            token_type: "Bearer".into(),
            refresh_token: None,
            id_token: None,
            expires_in: None,
            scope: None,
        };
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let finished = tokio::spawn(async move {
            finish(held, &tokens, None, "hanzo auth login", async {
                let _ = wait.await;
                Ok(7)
            })
            .await
        });

        let mut page = Vec::new();
        tab.read_to_end(&mut page).await.unwrap();
        let page = String::from_utf8_lossy(&page);
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
        assert!(
            page.contains("The terminal continues as hanzo/z."),
            "{page}"
        );

        let mut retry = TcpStream::connect(addr).await.unwrap();
        retry
            .write_all(b"GET /callback?code=abc&state=xyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut again = Vec::new();
        retry.read_to_end(&mut again).await.unwrap();
        assert!(String::from_utf8_lossy(&again).contains("You're signed in"));

        go.send(()).unwrap();
        assert_eq!(finished.await.unwrap().unwrap(), 7);
        // Closed means nothing here answers any more. The freed port is the
        // kernel's to hand out again, and the other tests of this binary bind
        // loopback ports in parallel, so a connection that opens is asked
        // rather than counted: one of theirs never serves this page.
        if let Ok(mut late) = TcpStream::connect(addr).await {
            let _ = late
                .write_all(b"GET /callback?code=abc&state=xyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await;
            let mut answer = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                late.read_to_end(&mut answer),
            )
            .await;
            assert!(
                !String::from_utf8_lossy(&answer).contains("You're signed in"),
                "the port stayed open"
            );
        }
    }

    /// RP-Initiated Logout through the CLI's own client: the loopback and state
    /// when a browser comes back here, neither when it cannot, and never an id
    /// token in a URL.
    #[test]
    fn the_end_session_url_names_the_client_and_its_loopback() {
        let url = end_session_url(
            "https://hanzo.ai",
            "hanzo-cli",
            Some(("http://127.0.0.1:5123/callback", "S-1")),
        )
        .unwrap();
        assert_eq!(url.path(), "/v1/iam/oauth/logout");
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "hanzo-cli");
        assert_eq!(
            q["post_logout_redirect_uri"],
            "http://127.0.0.1:5123/callback"
        );
        assert_eq!(q["state"], "S-1");
        assert!(!q.contains_key("id_token_hint"));

        let bare = end_session_url("https://hanzo.ai", "hanzo-cli", None).unwrap();
        let q: HashMap<_, _> = bare.query_pairs().into_owned().collect();
        assert_eq!(q.len(), 1, "{bare}");
    }

    /// The sign-out loopback answers only IAM's return with our state. Another
    /// tab's return is not it and the wait goes on.
    #[tokio::test]
    async fn the_sign_out_loopback_waits_for_its_own_state() {
        use tokio::net::TcpStream;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(async move { signed_out(&listener, "mine", "https://hanzo.ai").await });

        for target in ["/favicon.ico", "/callback?state=other", "/callback"] {
            let mut stray = TcpStream::connect(addr).await.unwrap();
            stray
                .write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut answer = Vec::new();
            stray.read_to_end(&mut answer).await.unwrap();
            assert!(
                String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 204"),
                "{target}"
            );
        }
        assert!(!server.is_finished());

        let mut tab = TcpStream::connect(addr).await.unwrap();
        tab.write_all(b"GET /callback?state=mine HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut page = Vec::new();
        tab.read_to_end(&mut page).await.unwrap();
        let page = String::from_utf8_lossy(&page);
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
        assert!(page.contains("You're signed out"), "{page}");
        assert!(server.await.unwrap());
    }

    // A browser sends back what we sent it, so on THIS leg an absent state is
    // as wrong as a wrong one — and the tab is told so on the spot.
    #[tokio::test]
    async fn loopback_refuses_a_state_that_is_not_ours() {
        use tokio::net::TcpStream;

        for target in [
            "/callback?code=abc&state=SOMEONE_ELSE",
            "/callback?code=abc",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                capture_callback(&listener, "xyz", "https://hanzo.ai").await
            });

            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut response = Vec::new();
            let _ = client.read_to_end(&mut response).await;
            let response = String::from_utf8_lossy(&response);

            assert!(server.await.unwrap().is_err(), "{target} was accepted");
            assert!(
                response.starts_with("HTTP/1.1 400 Bad Request"),
                "{target}: {response}"
            );
            assert!(response.contains("background:#000"), "{target}: {response}");
        }
    }

    // The provider's `error` comes off the query string: it is shown, never run.
    #[test]
    fn a_failure_page_shows_the_reason_as_text() {
        let page = conclusion("https://lux.id/", Some("<script>alert(1)</script> & \"x\""));
        assert!(page.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;x&quot;"));
        assert!(!page.contains("<script>"));
        assert!(page.contains("lux.id"));

        let ok = conclusion("https://lux.id/", None);
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.contains("You're signed in"));
        assert!(ok.contains("lux.id"));
        assert!(!ok.contains("Location:"));
    }

    // The four shapes a person can actually paste. The first is the one that
    // matters: it is what sits in the address bar when the loopback is on
    // another machine, which is the whole reason this leg exists.
    #[test]
    fn a_paste_is_read_from_every_shape_a_person_can_copy() {
        let whole = parse_pasted("http://127.0.0.1:51394/callback?code=abc&state=xyz");
        assert_eq!(whole.code.as_deref(), Some("abc"));
        assert_eq!(whole.state.as_deref(), Some("xyz"));

        let target = parse_pasted("/callback?code=abc&state=xyz");
        assert_eq!(target.code.as_deref(), Some("abc"));
        assert_eq!(target.state.as_deref(), Some("xyz"));

        let query = parse_pasted("code=abc&state=xyz");
        assert_eq!(query.code.as_deref(), Some("abc"));
        assert_eq!(query.state.as_deref(), Some("xyz"));

        // The code alone carries no state, and that is not an error — PKCE is
        // what binds it, and the verifier never left this process.
        let bare = parse_pasted("  abc  ");
        assert_eq!(bare.code.as_deref(), Some("abc"));
        assert!(bare.state.is_none());
    }

    /// A keyboard fed by the test instead of a terminal.
    fn keys(lines: &[&str]) -> Keyboard {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        for line in lines {
            tx.send(format!("{line}\n")).unwrap();
        }
        // The sender lives on, as a terminal does: an ended keyboard would
        // leave the race to the socket alone.
        std::mem::forget(tx);
        Keyboard {
            lines: Some(rx),
            _stop: Stop(Arc::new(AtomicBool::new(false))),
        }
    }

    fn refuses_nope(req: &str) -> (&'static str, String) {
        if req.contains("code=nope") {
            return (
                "400 Bad Request",
                r#"{"error":"invalid_grant","error_description":"invalid authorization code"}"#
                    .into(),
            );
        }
        (
            "200 OK",
            r#"{"access_token":"header.payload.sig","token_type":"Bearer","refresh_token":"rt"}"#
                .into(),
        )
    }

    /// The sign-in that ended on a pasted `curl` line: what follows the login
    /// command in a pasted block reaches the keyboard. The command never
    /// reaches IAM, the code IAM refuses ends nothing, and the next code signs in.
    #[tokio::test]
    async fn wire_a_refused_paste_leaves_the_sign_in_waiting() {
        let (origin, seen) = stand(refuses_nope).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut keyboard = keys(&[
            "  curl -s -X POST https://api.hanzo.ai/v1/provider/github/claim \\",
            "nope",
            "good",
        ]);
        let arrived = arrive(
            &listener,
            "S",
            &origin,
            None,
            "http://127.0.0.1:1/callback",
            "V",
            None,
            &mut keyboard,
        )
        .await
        .unwrap();
        assert!(matches!(arrived, Arrived::Pasted(_)));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(
            seen[0].contains("code=nope") && seen[1].contains("code=good"),
            "{seen:?}"
        );
    }

    /// After a refused paste the browser can still come home: the port stays open.
    #[tokio::test]
    async fn wire_after_a_refused_paste_the_browser_still_lands() {
        let (origin, _) = stand(refuses_nope).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut keyboard = keys(&["nope"]);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let mut tab = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tab.write_all(
                b"GET /callback?code=from-browser&state=S HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .await
            .unwrap();
            let mut sink = Vec::new();
            let _ = tab.read_to_end(&mut sink).await;
        });
        let arrived = arrive(
            &listener,
            "S",
            &origin,
            None,
            "http://127.0.0.1:1/callback",
            "V",
            None,
            &mut keyboard,
        )
        .await
        .unwrap();
        match arrived {
            Arrived::Browser(_, code) => assert_eq!(code, "from-browser"),
            Arrived::Pasted(_) => panic!("the refused paste signed in"),
        }
    }

    // What follows the login command in a pasted block reaches this leg too.
    // None of it is a code, so none of it may be spent at the token endpoint.
    #[test]
    fn a_pasted_command_or_address_is_not_a_code() {
        for line in [
            "curl -s -X POST https://api.hanzo.ai/v1/provider/github/claim \\",
            "-H \"X-Org-Id: hanzo\" \\",
            "-d '{\"accounts\":[\"hanzo-java\",\"hanzo-csharp\"]}'",
            "https://api.hanzo.ai/v1/provider/github/claim",
        ] {
            let cb = parse_pasted(line);
            assert!(cb.code.is_none(), "{line:?} was read as a code");
            assert!(cb.error.is_none() && cb.state.is_none(), "{line:?}");
        }
    }

    #[test]
    fn a_paste_decodes_and_survives_copy_noise() {
        // Quotes ride along out of terminals and chat clients.
        let quoted = parse_pasted("\"http://127.0.0.1:1/callback?code=the%2Bcode&state=xyz\"");
        assert_eq!(quoted.code.as_deref(), Some("the+code")); // %2B -> +
        assert_eq!(quoted.state.as_deref(), Some("xyz"));

        // A denial pasted back is a denial, not a code.
        let denied = parse_pasted("http://127.0.0.1:1/callback?error=access_denied");
        assert_eq!(denied.error.as_deref(), Some("access_denied"));
        assert!(denied.code.is_none());
    }

    /// The paste leg shares the runtime with the loopback. When the keyboard
    /// is not a terminal it must not take a blocking read, or `hanzo auth login`
    /// never returns after the browser already won.
    #[tokio::test]
    async fn wire_a_paste_does_not_hold_the_runtime_when_nothing_is_typed() {
        if std::io::stdin().is_terminal() {
            return;
        }
        let mut keyboard = Keyboard::open();
        let pending = keyboard.next("state");
        tokio::pin!(pending);
        let waited = tokio::time::timeout(std::time::Duration::from_millis(80), pending).await;
        assert!(waited.is_err(), "paste completed with nothing to read");
    }

    /// Exchange, refresh, and revocation talk to whatever origin they are
    /// given. A local stand-in answers every status the caller branches on.
    #[tokio::test]
    async fn wire_exchange_refresh_and_revoke_use_the_token_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let req = read_http(&mut stream).await;
                let (status, body) = iam_answer(&req);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let denied = exchange_code(
            &origin,
            None,
            "nope",
            "http://127.0.0.1/callback",
            "ver",
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(denied.contains("token exchange failed"), "{denied}");
        assert!(denied.contains("invalid_grant"), "{denied}");

        let garbled = exchange_code(
            &origin,
            None,
            "garbled",
            "http://127.0.0.1/callback",
            "ver",
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(garbled.contains("parsing token response"), "{garbled}");

        let tokens = exchange_code(
            &origin,
            None,
            "the-code",
            "http://127.0.0.1/callback",
            "the-verifier",
            None,
        )
        .await
        .unwrap();
        assert!(tokens.access_token.contains('.'), "{}", tokens.access_token);
        assert_eq!(tokens.refresh_token.as_deref(), Some("rt-next"));

        let spent = refresh(&origin, &issued_to("hanzo-cli", "nope"), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(spent.contains("token refresh refused"), "{spent}");

        let fresh = refresh(&origin, &issued_to("hanzo-cli", "rt-1"), None)
            .await
            .unwrap();
        assert_eq!(fresh.refresh_token.as_deref(), Some("rt-2"));
        assert!(!fresh.access_token.is_empty());

        let revoked = revoke(&origin, &issued_to("hanzo-cli", "nope"))
            .await
            .unwrap_err()
            .to_string();
        assert!(revoked.contains("revocation failed"), "{revoked}");
        revoke(&origin, &issued_to("hanzo-cli", "rt-1"))
            .await
            .unwrap();
    }

    /// Nothing is listening: each call fails as a transport error, before it
    /// tries to read a token.
    #[tokio::test]
    async fn wire_a_closed_token_endpoint_is_a_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);

        for err in [
            exchange_code(&origin, None, "c", "http://127.0.0.1/callback", "v", None)
                .await
                .unwrap_err()
                .to_string(),
            refresh(&origin, &issued_to("hanzo-cli", "rt"), None)
                .await
                .unwrap_err()
                .to_string(),
            revoke(&origin, &issued_to("hanzo-cli", "rt"))
                .await
                .unwrap_err()
                .to_string(),
            served(&origin, Some("admin"))
                .await
                .unwrap_err()
                .to_string(),
        ] {
            assert!(err.contains("calling IAM"), "{err}");
        }
    }

    async fn read_http(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            let Ok(n) =
                tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut tmp))
                    .await
            else {
                break;
            };
            let Ok(n) = n else { break };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&buf[..end]);
                let len = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn iam_answer(req: &str) -> (&'static str, &'static str) {
        let path_is_revoke = req.contains("/v1/iam/oauth/revoke");
        if path_is_revoke {
            return if req.contains("token=nope") {
                ("400 Bad Request", r#"{"error":"invalid_token"}"#)
            } else {
                ("200 OK", "")
            };
        }
        if req.contains("code=nope") {
            return ("400 Bad Request", r#"{"error":"invalid_grant"}"#);
        }
        if req.contains("code=garbled") {
            return ("200 OK", "nope");
        }
        if req.contains("grant_type=refresh_token") && req.contains("refresh_token=nope") {
            return ("401 Unauthorized", r#"{"error":"invalid_grant"}"#);
        }
        if req.contains("grant_type=refresh_token") {
            return (
                "200 OK",
                r#"{"access_token":"header.payload.sig","token_type":"Bearer","refresh_token":"rt-2"}"#,
            );
        }
        (
            "200 OK",
            r#"{"access_token":"header.payload.sig","token_type":"Bearer","refresh_token":"rt-next"}"#,
        )
    }
}
