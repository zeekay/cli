//! Request dispatch, stdin secret injection, authenticated Cloud seam, and output rendering.

use anyhow::{anyhow, bail, Context, Result};
use hanzo_client::{Http, Method, Reply, Request, Transport};
use serde_json::{json, Map, Value};
use std::io::{IsTerminal, Read};

use crate::commands::cloud_sessions::finished;
use crate::commands::host::{self, Origin};
use crate::config::Config;
use crate::iam::{paths, store};
use crate::zap;

use super::{
    command_words, flags_not_data, insert_path, memberships_query_ok, Field, HttpStatusError,
    LeafBody, Op, Output, Resolved, Submit,
};

pub async fn dispatch(cfg: &mut Config, resolved: Resolved) -> Result<()> {
    let Resolved::Leaf {
        op,
        values,
        body,
        query,
        output,
        submit,
    } = resolved;
    if op.product == "iam"
        && op.nodes == ["memberships"]
        && op.verb == "get"
        && !memberships_query_ok(&query)
    {
        anyhow::bail!("iam memberships get needs exactly one of --user or --org");
    }
    let owner = store::acting(cfg, paths::DEFAULT_BRAND).map(|i| i.owner);
    let path = fill_path(op.path, op.rest, owner.as_deref(), &values)?;
    let method = parse_method(op.method)?;
    let body = match body {
        // A typed body may carry a stdin-secret field, read here (the IO layer)
        // so `resolve` stays pure and the value never passes through argv.
        LeafBody::Typed(v) => Some(named(op, inject_secret(op, v)?)),
        LeafBody::Data(d) => read_body(d, &method)?,
        LeafBody::Misused => bail!("{}", flags_not_data(op)),
        LeafBody::None => None,
    };
    match submit {
        Submit::Sync => call(cfg, method, path, body, query, output).await,
        Submit::Async | Submit::Wait(..) => {
            // `agent run` has exactly one path parameter: the ref the run is of.
            let r = values.first().ok_or_else(|| anyhow!("missing agent ref"))?;
            let async_body = async_body(r, body)?;
            let seam = Seam::open(cfg, paths::DEFAULT_BRAND).await?;
            let reply = seam
                .send(Method::POST, "/v1/agent/coding", &[], Some(async_body))
                .await?;
            let id = accepted_session(reply)?;
            println!("Agent run started: {id}");
            println!(
                "Follow: hanzo agent sessions get {id}  ·  hanzo agent sessions events get {id}"
            );
            match submit {
                Submit::Wait(seconds) => follow_session(&seam, &id, seconds).await,
                _ => Ok(()),
            }
        }
    }
}

/// The async route's body: the caller's `--data` object, addressed to the SAME
/// agent, with an idempotency key when the caller gave none. A non-object body
/// is refused — the coding route takes a typed object, not an array or scalar.
pub(super) fn async_body(r: &str, body: Option<Value>) -> Result<Value> {
    let mut obj = match body {
        Some(Value::Object(m)) => m,
        Some(_) => bail!("--async needs a JSON object in --data (the /v1/agent/coding body)"),
        None => Map::new(),
    };
    if r.trim().is_empty() {
        bail!("an agent run needs a ref");
    }
    if let Some(budget) = obj.get("budget_micro_usd") {
        let valid = budget.as_u64().is_some_and(|v| v > 0);
        if !valid {
            bail!("budget_micro_usd must be a positive integer (> 0)");
        }
    }
    let idem = match obj.get("idempotency_key") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(_) => bail!("idempotency_key must be a non-empty string"),
        None => None,
    };
    obj.entry("agentRef".to_string())
        .or_insert_with(|| json!(r));
    obj.entry("requestId".to_string())
        .or_insert_with(|| json!(idem.unwrap_or_else(request_id)));
    Ok(Value::Object(obj))
}

/// Unwrap the async route's 202 the same way `call` unwraps any other answer,
/// and validate the session id BEFORE it is put into a follow-up URL.
pub(super) fn accepted_session(Reply { status, body }: Reply) -> Result<String> {
    if !(200..300).contains(&status) {
        let shown = match &body {
            Value::Null => String::new(),
            Value::String(s) => s.trim().to_string(),
            v => v.to_string(),
        };
        let hint = auth_hint(status, &shown);
        return Err(HttpStatusError {
            path: "/v1/agent/coding".to_string(),
            status,
            detail: shown,
            hint,
        }
        .into());
    }
    if let Some(msg) = envelope_error(&body) {
        bail!("/v1/agent/coding: {msg}");
    }
    let value = body.get("data").cloned().unwrap_or(body);
    let id = value.get("sessionId").and_then(Value::as_str).unwrap_or("");
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("the async route answered no usable session id: {value}");
    }
    Ok(id.to_owned())
}

/// Poll the same session GET `hanzo agent sessions get` uses until the run ends
/// or the deadline. Each request is short and independent, so losing this
/// terminal costs the FOLLOW, never the run itself.
async fn follow_session(seam: &Seam, id: &str, seconds: u64) -> Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let mut last = String::new();
    loop {
        let Reply { status: code, body } = seam
            .send(Method::GET, &format!("/v1/agent/sessions/{id}"), &[], None)
            .await?;
        if !(200..300).contains(&code) {
            return Err(HttpStatusError {
                path: format!("polling session {id}"),
                status: code,
                detail: body.to_string(),
                hint: None,
            }
            .into());
        }
        let value = body.get("data").cloned().unwrap_or(body);
        let current = value.get("status").and_then(Value::as_str).unwrap_or("");
        if current != last {
            println!("Session {id}: {current}");
            last = current.to_owned();
        }
        if finished(current) {
            if current == "error" {
                bail!("agent run {id} failed");
            }
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("agent run {id} is still {current} after {seconds}s; follow it with `hanzo agent sessions get {id}`");
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// A fresh id for one invocation: the platform answers a request that carries it once, so a request made
/// again after a failure cannot do its work twice.
pub(crate) fn request_id() -> String {
    format!("cli-{:032x}", rand::random::<u128>())
}

/// The body of an operation that declares a `requestId`, with one given when the caller gave none.
pub(super) fn named(op: &Op, mut body: Value) -> Value {
    if op.fields.iter().any(|f| f.key == "requestId" && !f.query) {
        if let Some(map) = body.as_object_mut() {
            let idem = map
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            map.entry("requestId")
                .or_insert_with(|| json!(idem.unwrap_or_else(request_id)));
        }
    }
    body
}

/// Fill a secret body field (`kms secrets create`'s `value`, `integrations
/// connect`'s `token`) through the ONE secret law (`iam::secret`). Because the
/// field has no flag and no positional, this is the ONLY way a secret enters the
/// body — it can never come from argv, and a value-bearing argv is a parse error
/// rather than a matter of discipline. A single op reads stdin at most once:
/// when an op declares a single secret field, it is read from stdin/prompt; when
/// an op declares multiple secret fields (e.g. `POST /v1/iam/applications` with
/// optional `clientSecret`, `certObj.accessSecret`, etc.), optional secret fields
/// are left omitted so callers aren't blocked when no secret is required, and the
/// single-stdin ambiguity error is only raised if more than one secret field is
/// required.
///
/// A PIPE is read; a TERMINAL is PROMPTED, hidden. It used to read stdin either
/// way, so a person running this at a terminal typed their credential in the
/// clear — the reason a hand-written `hanzo connector add` survived beside the
/// generated command for the same four routes.
pub(super) fn inject_secret(op: &Op, mut body: Value) -> Result<Value> {
    use crate::iam::secret;
    let secrets: Vec<&Field> = op.fields.iter().filter(|f| f.secret).collect();
    let f = match secrets.as_slice() {
        [] => return Ok(body),
        [only] => *only,
        many => {
            let required: Vec<&Field> = many.iter().copied().filter(|f| f.required).collect();
            match required.as_slice() {
                [] => return Ok(body),
                [only] => *only,
                _ => anyhow::bail!(
                    "{} declares more than one secret field — an op reads stdin once",
                    op.path
                ),
            }
        }
    };
    // A secret field has no flag, so `None` is the only question that can be
    // asked: nothing could have carried a literal here for the law to refuse.
    let value = match secret::secret_source(None, secret::stdin_is_tty()) {
        secret::SecretSource::Prompt => secret::prompt(&prompt_label(op, f))?,
        _ => secret::read_secret(std::io::stdin().lock())?,
    };
    let obj = body
        .as_object_mut()
        .ok_or_else(|| anyhow!("a typed body must be a JSON object"))?;
    insert_path(obj, f.key, Value::String(value));
    Ok(body)
}

/// What the hidden prompt asks for, and for which command.
pub(super) fn prompt_label(op: &Op, f: &Field) -> String {
    format!("{} for `hanzo {}`", f.flag, command_words(op))
}

/// Fill a `/v1` template: a param preceded by `orgs` is the tenant scope, bound
/// to `owner` (refused when signed out); every other param takes the next
/// positional. Values are percent-encoded so a value cannot re-address a
/// different route — the same rule `kms` uses. This mirrors the generator's
/// scope predicate; their agreement is pinned by `every_op_fills_to_a_path`.
pub(super) fn fill_path(
    template: &str,
    rest: &[&str],
    owner: Option<&str>,
    values: &[String],
) -> Result<String> {
    let raw: Vec<&str> = template.split('/').collect();
    let mut out = String::new();
    let mut it = values.iter();
    for (i, seg) in raw.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(name) => {
                let prev = if i > 0 { raw[i - 1] } else { "" };
                if prev == "orgs" {
                    let o =
                        owner.ok_or_else(|| anyhow!("not signed in — run `hanzo auth login`"))?;
                    out.push_str(&enc(o));
                } else {
                    let v = it
                        .next()
                        .ok_or_else(|| anyhow!("missing value for {{{name}}}"))?;
                    // A MULTI-SEGMENT (catch-all) param keeps its slashes raw so the
                    // server route resolves; a single-segment one `%2F`-escapes them.
                    if rest.contains(&name) {
                        out.push_str(&enc_path(v)?);
                    } else {
                        out.push_str(&enc(v));
                    }
                }
            }
            None => out.push_str(seg),
        }
    }
    Ok(out)
}

/// Encode a MULTI-SEGMENT path value whose `/` are STRUCTURAL — a server catch-all
/// (e.g. a KMS secret `sub/path/name`). Each segment is percent-encoded by [`enc`]
/// and the slashes stay raw, so the value addresses the secret the user named
/// rather than a `%2F`-mangled one the backend 404s. `.`/`..`/empty segments are
/// refused BEFORE a URL exists, so a value can never `../../` its way onto another
/// org's route — the same protection the flat case gets for free from `%2F`.
///
/// A leading `/` is refused with the spelling to use instead. KMS paths are often
/// written `/backup/AGE_IDENTITY` (a chart's `secretsPath: /backup`), and the
/// bare "invalid path segment \"\"" left the person guessing
/// (hanzo-inc/cloud#1309). It is not dropped silently: KMS stores a leading-slash
/// path where a read without one does not find it.
pub(super) fn enc_path(s: &str) -> Result<String> {
    if let Some(rel) = s.strip_prefix('/') {
        if !rel
            .split('/')
            .any(|g| g.is_empty() || g == "." || g == "..")
        {
            bail!("{s:?} starts with `/`; paths here are written without it: {rel:?}");
        }
    }
    let mut out = String::with_capacity(s.len());
    for (i, seg) in s.split('/').enumerate() {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("invalid path segment {seg:?} in {s:?}");
        }
        if i > 0 {
            out.push('/');
        }
        out.push_str(&enc(seg));
    }
    Ok(out)
}

/// Percent-encode one URL path segment: everything outside the RFC 3986
/// unreserved set becomes `%XX`, so a value with `/`, `?` or `#` addresses the
/// segment the user meant, never a different route.
pub(crate) fn enc(s: &str) -> String {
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

// ---- the ONE authenticated call into cloud (the seam the tree dispatches on) --

/// Resolve WHERE (the active network's origin) and WHO (the active identity's
/// bearer) through the one identity seam, send the request, print the `data`, and
/// explain a 403 in identity terms. The org is NEVER a header: where a route names
/// it in the PATH, the caller has already addressed it (its own `owner`), and the
/// server re-checks it against the JWT it verifies. `path` is the FINAL
/// template-filled `/v1/…` — never a fetched spec, never a user-supplied host.
pub(crate) async fn call(
    cfg: &mut Config,
    method: Method,
    path: String,
    body: Option<Value>,
    query: Vec<String>,
    output: Option<Output>,
) -> Result<()> {
    let read = method == Method::GET;
    let seam = match Seam::open(cfg, paths::DEFAULT_BRAND).await {
        Ok(seam) => seam,
        // An identity IAM ended has no credential to send, so a listing that has a
        // public form is asked for as nobody and answers 401 into it below.
        Err(e) if read && public(&path).is_some() && e.is::<store::Ended>() => {
            Seam::anonymous(cfg).await?
        }
        Err(e) => return Err(e),
    };
    let query = resolve_sentinel_project(&seam, &path, query).await?;
    let Reply { status, body: resp } = seam.send(method, &path, &query, body).await?;

    // A listing that needs a sign-in has a public one: a signed-out caller is
    // shown that, and told so, rather than refused.
    if let (401, true, Some(open)) = (status, read, public(&path)) {
        let Reply { status, body } = seam.send(Method::GET, open, &[], None).await?;
        if (200..300).contains(&status) {
            eprintln!("{SIGNED_OUT_HINT}; the public catalog follows");
            print_body_for_path(open, &body, output);
            return Ok(());
        }
    }

    if (200..300).contains(&status) {
        // A 2xx is NOT proof of success. Some planes (IAM) answer an error
        // with HTTP 200 and an `{"status":"error","msg":…}` envelope; rendering
        // only `data` then prints nothing and exits 0, silently swallowing the
        // refusal. Surface the server's own message to stderr with a non-zero exit.
        if let Some(msg) = envelope_error(&resp) {
            bail!("{path}: {msg}");
        }
        print_body_for_path(&path, &resp, output);
        return Ok(());
    }

    // Non-2xx: surface the SERVER's own body. The refusal is the server's,
    // never a client-side guess; a 403 already names who was refused and why.
    let shown = match &resp {
        Value::Null => String::new(),
        Value::String(s) => s.trim().to_string(),
        v => v.to_string(),
    };
    let hint = auth_hint(status, &shown);
    Err(HttpStatusError {
        path,
        status,
        detail: shown,
        hint,
    }
    .into())
}

/// The sentinel routes take `project` as the project's UUID, but people name a
/// project by its slug (`hanzo-cli`) or display name. Resolve a non-UUID value
/// against the caller's own project list before sending, so `--project cli`
/// works instead of answering 400 "project is not a valid uuid".
async fn resolve_sentinel_project(
    seam: &Seam,
    path: &str,
    query: Vec<String>,
) -> Result<Vec<String>> {
    if !takes_sentinel_project(path) {
        return Ok(query);
    }
    let Some(wanted) = sentinel_project_to_resolve(&query) else {
        return Ok(query);
    };
    let Reply { status, body } = seam.send(Method::GET, SENTINEL_PROJECTS, &[], None).await?;
    if !(200..300).contains(&status) {
        // Let the original call surface the server's own refusal.
        return Ok(query);
    }
    let id = match_sentinel_project(&body, &wanted)?;
    Ok(replace_project(query, &id))
}

/// The project list every sentinel name resolves against.
const SENTINEL_PROJECTS: &str = "/v1/o11y/sentinel/projects";

/// A sentinel route other than the project list itself: the routes beside
/// [`SENTINEL_PROJECTS`] under its parent.
pub(super) fn takes_sentinel_project(path: &str) -> bool {
    let parent = &SENTINEL_PROJECTS[..=SENTINEL_PROJECTS.rfind('/').expect("a path")];
    path.starts_with(parent) && !path.starts_with(SENTINEL_PROJECTS)
}

/// The `project=` value that needs resolving: present and not already a UUID.
pub(super) fn sentinel_project_to_resolve(query: &[String]) -> Option<String> {
    query
        .iter()
        .find_map(|q| q.strip_prefix("project="))
        .map(str::trim)
        .filter(|v| !v.is_empty() && !is_uuid(v))
        .map(str::to_string)
}

pub(super) fn is_uuid(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Find `wanted` by slug, then display name (case-insensitive), in a
/// `GET /v1/o11y/sentinel/projects` answer (`{data:{items:[...]}}`).
pub(super) fn match_sentinel_project(body: &Value, wanted: &str) -> Result<String> {
    let data = body.get("data").unwrap_or(body);
    let items = data
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| data.as_array())
        .cloned()
        .unwrap_or_default();
    let field = |it: &Value, k: &str| it.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    for key in ["slug", "name"] {
        if let Some(it) = items
            .iter()
            .find(|it| field(it, key).eq_ignore_ascii_case(wanted))
        {
            let id = field(it, "id");
            if !id.is_empty() {
                return Ok(id);
            }
        }
    }
    let known: Vec<String> = items
        .iter()
        .map(|it| field(it, "slug"))
        .filter(|s| !s.is_empty())
        .collect();
    let listed = if known.is_empty() {
        String::new()
    } else {
        format!(" (known: {})", known.join(", "))
    };
    bail!("no sentinel project named {wanted:?} in your org{listed}")
}

pub(super) fn replace_project(query: Vec<String>, id: &str) -> Vec<String> {
    query
        .into_iter()
        .map(|q| {
            if q.starts_with("project=") {
                format!("project={id}")
            } else {
                q
            }
        })
        .collect()
}

#[cfg(test)]
mod sentinel_project_tests {
    use super::*;

    const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    #[test]
    fn every_sentinel_route_but_the_project_list_resolves_its_project() {
        assert!(takes_sentinel_project("/v1/o11y/sentinel/logs"));
        assert!(takes_sentinel_project("/v1/o11y/sentinel/issues/abc"));
        assert!(!takes_sentinel_project("/v1/o11y/sentinel/projects"));
        assert!(!takes_sentinel_project("/v1/o11y/sentinel"));
        assert!(!takes_sentinel_project("/v1/o11y/logs"));
    }

    #[test]
    fn only_non_uuid_project_values_are_resolved() {
        assert_eq!(
            sentinel_project_to_resolve(&["project=hanzo-cli".into()]),
            Some("hanzo-cli".into())
        );
        assert_eq!(
            sentinel_project_to_resolve(&[format!("project={ID}")]),
            None
        );
        assert_eq!(
            sentinel_project_to_resolve(&["status=unresolved".into()]),
            None
        );
        assert!(is_uuid(ID));
        assert!(!is_uuid("hanzo-cli"));
    }

    #[test]
    fn matches_by_slug_then_name_and_names_known_projects_otherwise() {
        let body = json!({"status":"success","data":{"items":[
            {"id": ID, "slug": "hanzo-cli", "name": "Hanzo CLI"},
            {"id": "11111111-2222-3333-4444-555555555555", "slug": "cloud", "name": "Cloud"}
        ]}});
        assert_eq!(match_sentinel_project(&body, "HANZO-CLI").unwrap(), ID);
        assert_eq!(match_sentinel_project(&body, "Hanzo CLI").unwrap(), ID);
        let err = match_sentinel_project(&body, "nope")
            .unwrap_err()
            .to_string();
        assert!(err.contains("hanzo-cli, cloud"), "{err}");
        assert_eq!(
            replace_project(vec!["project=hanzo-cli".into(), "limit=5".into()], ID),
            vec![format!("project={ID}"), "limit=5".to_string()]
        );
    }
}

/// The public listing standing in for one that needs a sign-in: the org's skills
/// are `/v1/tool/skills`, and the catalog anyone may read is `/v1/tool/catalog`.
fn public(path: &str) -> Option<&'static str> {
    (path == "/v1/tool/skills").then_some("/v1/tool/catalog")
}

/// A 401 for any identity, said once: [`status::SIGNED_OUT`] and the one command that signs in.
pub(crate) const SIGNED_OUT_HINT: &str = "signed out — sign in: `hanzo auth login`";

/// Actionable auth guidance for 401/403 refusals caused by missing/expired
/// logins, model-only delegated tokens, or machine tokens on personal routes.
pub(crate) fn auth_hint(status: u16, detail: &str) -> Option<&'static str> {
    if status == 401 {
        return Some(SIGNED_OUT_HINT);
    }
    if status == 403 {
        let lower = detail.to_ascii_lowercase();
        if lower.contains("delegated for model calls only") {
            return Some(
                "this run credential is confined (HANZO_API_KEY); ask the run creator for an authorized science run rather than replacing its identity",
            );
        }
        if lower.contains("machine token cannot") || lower.contains("sources belong to a person") {
            return Some(
                "this endpoint requires a personal login, not a machine token (check HANZO_API_KEY); unset it or sign in with `hanzo auth login`",
            );
        }
    }
    None
}

/// WHERE and WHO, resolved ONCE — the one authenticated route into cloud, held
/// as a value so a command that reads SEVERAL surfaces (`hanzo status`) resolves
/// the origin and the credential once and then fans out concurrently, instead of
/// re-deriving them per call and drifting.
pub(crate) struct Seam {
    origin: Origin,
    /// The bearer. Cloud derives the tenant from the `owner` claim it verifies,
    /// so a request that names no org acts in the caller's own — which is every
    /// request unless [`Seam::org`] is set.
    pub(crate) token: String,
    /// Runner-owned credential file (`HANZO_API_KEY_FILE`). When set, every
    /// request re-reads this file so atomic renewals take effect and removal/
    /// truncation fails closed instead of falling back to a stale identity.
    credential_file: Option<std::path::PathBuf>,
    /// The org to act in, when the caller named one (`--org`).
    ///
    /// It rides as `X-Org-Id` and is a SELECTION, not an assertion: the gateway
    /// checks it against the IAM-signed `orgs` membership claim and discards a
    /// value outside that set, so naming an org one does not belong to is a
    /// no-op rather than an escalation. Without it an operator who belongs to
    /// several orgs could only ever see one of them.
    pub(crate) org: Option<String>,
    wire: Http,
}

impl Seam {
    /// The seam as `brand`'s active identity: the CLI's own commands speak as
    /// the default brand, and a session's meter as the brand the session runs as.
    pub(crate) async fn open(cfg: &mut Config, brand: &str) -> Result<Self> {
        // WHERE, and over WHICH WIRE. A LOCAL origin also gets a host started (or
        // reused) behind it, so the same command tree runs against a checkout with
        // no server up — over ZAP, the native transport, because the CLI is first
        // party.
        let origin = host::origin(cfg).await?;

        // Run-scoped credential file takes strict precedence and fails closed if
        // missing, unreadable, or empty — never falling back to HANZO_API_KEY or
        // a stored personal login.
        if let Some((path, token)) = crate::iam::run_credential::current_with_path()? {
            return Ok(Self {
                origin,
                token,
                credential_file: Some(path),
                org: cfg.org.clone(),
                wire: Http::default(),
            });
        }

        // A MACHINE CALLER'S KEY, read at the point of use. An API key names no
        // principal, so it is never filed as an identity (Identity::from_access_token
        // refuses one); a caller that holds only a key — a bot in a sandbox, a CI
        // step — sets HANZO_API_KEY and every cloud command speaks as that key. It
        // wins over a stored login for the reason `hanzo dev`'s provider tries it
        // first: the variable is chosen for this process, the login is the machine's
        // default. Without it a box answered `not signed in`, and a box signed in as a
        // person read none of the sessions its key had opened (404).
        if let Some(token) = machine_key(std::env::var_os("HANZO_API_KEY")) {
            return Ok(Self {
                origin,
                token,
                credential_file: None,
                org: cfg.org.clone(),
                wire: Http::default(),
            });
        }

        // WHO. Normalize `--as owner/name` pins before resolving the active
        // token so `cfg.org` carries the bare org slug and `active_in` points
        // at the pinned identity. A local host may have no IAM to sign in to,
        // so a missing credential is NOT refused here — the call goes out
        // unauthenticated and the server decides. That is the same rule this
        // module already follows for a 403: the refusal is always the server's,
        // never a client-side guess.
        store::pin(cfg, brand)?;
        let identity = store::active_token(cfg, brand).await?;
        // Public routes (`models list`, health) answer without a credential, so a
        // signed-out call goes out anonymously; a protected route answers 401 and
        // the error says how to sign in.
        let token = identity.map(|(_, t)| t.access_token).unwrap_or_default();
        Ok(Self {
            origin,
            token,
            credential_file: None,
            org: cfg.org.clone(),
            wire: Http::default(),
        })
    }

    /// Open a cloud seam that also honors `HANZO_API_TOKEN` when `HANZO_API_KEY`
    /// and a stored session are absent.
    pub(crate) async fn open_with_token_fallback(cfg: &mut Config, brand: &str) -> Result<Self> {
        let mut seam = Self::open(cfg, brand).await?;
        if seam.token.is_empty() && seam.credential_file.is_none() {
            if let Some(tok) = machine_key(std::env::var_os("HANZO_API_TOKEN")) {
                seam.token = tok;
            }
        }
        Ok(seam)
    }

    /// Resolve the live bearer token for the next request. When backed by
    /// `HANZO_API_KEY_FILE`, re-reads the file on every call and fails closed
    /// if it is missing, unreadable, or empty.
    pub(crate) fn current_token(&self) -> Result<String> {
        if let Some(path) = &self.credential_file {
            return crate::iam::run_credential::read(path);
        }
        Ok(self.token.clone())
    }

    #[cfg(test)]
    pub(crate) fn for_http_test(
        base_url: impl Into<String>,
        token: impl Into<String>,
        org: Option<String>,
    ) -> Self {
        Self {
            origin: Origin::Http(base_url.into().trim_end_matches('/').to_string()),
            token: token.into(),
            credential_file: None,
            org,
            wire: Http::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_credential_file(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.credential_file = Some(path.into());
        self
    }

    /// Send a request (honoring `HANZO_API_URL` override when set) and decode a
    /// 2xx JSON payload, surfacing envelope errors and actionable auth hints.
    pub(crate) async fn send_json(
        &self,
        method: Method,
        path: &str,
        query: &[String],
        body: Option<Value>,
        action: &str,
    ) -> Result<Value> {
        let reply = match std::env::var("HANZO_API_URL")
            .ok()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
        {
            Some(base) => self.send_at(&base, method, path, query, body).await?,
            None => self.send(method, path, query, body).await?,
        };
        if (200..300).contains(&reply.status) {
            if let Some(msg) = envelope_error(&reply.body) {
                bail!("{action} failed: {msg}");
            }
            return Ok(reply.body);
        }
        let detail = envelope_error(&reply.body)
            .or_else(|| {
                reply
                    .body
                    .get("detail")
                    .or_else(|| reply.body.get("message"))
                    .or_else(|| reply.body.get("error"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| reply.body.to_string());
        if reply.status == 401 {
            return Err(anyhow::Error::new(HttpStatusError {
                path: path.to_string(),
                status: reply.status,
                hint: auth_hint(reply.status, &detail),
                detail,
            })
            .context(action.to_string()));
        }
        Err(HttpStatusError {
            path: path.to_string(),
            status: reply.status,
            hint: auth_hint(reply.status, &detail),
            detail,
        }
        .into())
    }

    /// The seam with nobody behind it: a public route answers, any other says 401.
    pub(crate) async fn anonymous(cfg: &mut Config) -> Result<Self> {
        Ok(Self {
            origin: host::origin(cfg).await?,
            token: String::new(),
            credential_file: None,
            org: None,
            wire: Http::default(),
        })
    }

    pub(crate) fn is_http_origin(&self) -> bool {
        matches!(self.origin, Origin::Http(_))
    }

    /// Resolve the HTTP base URL for streaming endpoints (e.g. SSE `/v1/flow/events`).
    pub(crate) fn http_base_url(&self) -> String {
        if let Ok(u) = std::env::var("HANZO_API_URL") {
            let trimmed = u.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        match &self.origin {
            Origin::Http(base) => base.trim_end_matches('/').to_string(),
            Origin::Zap(ep) => ep.http_fallback_base(),
            #[cfg(unix)]
            Origin::Local(_) => format!("http://{}", host::http_addr()),
            #[cfg(not(unix))]
            Origin::Local(base) => base.trim_end_matches('/').to_string(),
        }
    }

    /// Open a live SSE response (`Accept: text/event-stream`) with the current
    /// bearer credential and optional `X-Org-Id` header.
    pub(crate) async fn open_sse(
        &self,
        path: &str,
        query: &[String],
        connect_timeout: std::time::Duration,
    ) -> Result<reqwest::Response> {
        self.open_sse_resumable(path, query, connect_timeout, None)
            .await
    }

    /// Open a live resumable SSE response (`Accept: text/event-stream`) carrying
    /// an optional `Last-Event-ID` cursor header for lossless stream resume.
    pub(crate) async fn open_sse_resumable(
        &self,
        path: &str,
        query: &[String],
        connect_timeout: std::time::Duration,
        last_event_id: Option<&str>,
    ) -> Result<reqwest::Response> {
        let tgt = target(path, query)?;
        let base = self.http_base_url();
        let url = format!("{base}{tgt}");
        let token = self.current_token()?;
        let is_loopback = base.starts_with("http://127.0.0.1")
            || base.starts_with("http://localhost")
            || base.starts_with("http://[::1]");
        let mut builder = reqwest::Client::builder().connect_timeout(connect_timeout);
        if is_loopback {
            builder = builder.no_proxy();
        }
        let client = builder.build().context("building SSE HTTP client")?;
        let mut req = client
            .get(&url)
            .header("Accept", "text/event-stream")
            .header("Cache-Control", "no-cache");
        if let Some(eid) = last_event_id.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("Last-Event-ID", eid);
        }
        if !token.is_empty() {
            req = req.bearer_auth(token);
        }
        if let Some(org) = &self.org {
            req = req.header("X-Org-Id", org);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("opening SSE stream {path}"))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let detail = resp.text().await.unwrap_or_default();
            return Err(HttpStatusError {
                path: path.to_string(),
                status,
                hint: auth_hint(status, &detail),
                detail,
            }
            .into());
        }
        Ok(resp)
    }

    /// Send one request to an explicit HTTP origin (e.g. `https://post.hanzo.ai`
    /// fallback while `/v1/channel` & `/v1/post` finish rolling onto `api.hanzo.ai`)
    /// carrying the exact same IAM bearer and `X-Org-Id` selection.
    pub(crate) async fn send_at(
        &self,
        base_url: &str,
        method: Method,
        path: &str,
        query: &[String],
        body: Option<Value>,
    ) -> Result<Reply> {
        let target = target(path, query)?;
        let base = base_url.trim_end_matches('/');
        self.over_http(&format!("{base}{target}"), method, body)
            .await
    }

    /// Send one request over whichever wire the origin named. The STATUS is
    /// handed back, never flattened: a refusal is a value the caller must read,
    /// and only a transport fault is an `Err`.
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[String],
        body: Option<Value>,
    ) -> Result<Reply> {
        let target = target(path, query)?;
        match &self.origin {
            Origin::Zap(ep) => {
                let token = self.current_token()?;
                zap::send_endpoint_with_org(
                    ep,
                    &method,
                    &target,
                    &token,
                    self.org.as_deref(),
                    body.as_ref(),
                )
                .await
            }
            #[cfg(unix)]
            Origin::Local(sock) => {
                let token = self.current_token()?;
                zap::send_with_org(
                    sock,
                    &method,
                    &target,
                    &token,
                    self.org.as_deref(),
                    body.as_ref(),
                )
                .await
            }
            #[cfg(not(unix))]
            Origin::Local(_) => {
                let token = self.current_token()?;
                zap::send_ws_addr(
                    &host::zap_ws_addr(),
                    &method,
                    &target,
                    &token,
                    self.org.as_deref(),
                    body.as_ref(),
                )
                .await
            }
            Origin::Http(base) => {
                self.over_http(&format!("{base}{target}"), method, body)
                    .await
            }
        }
    }

    /// GET `path` and hand back the body's exact bytes with the status: for an
    /// answer that is data, not text. Over the local socket the frame's body is
    /// the bytes; over HTTP it is the response body.
    pub(crate) async fn fetch_bytes(&self, path: &str) -> Result<(u16, Vec<u8>)> {
        let target = target(path, &[])?;
        let override_base = std::env::var("HANZO_API_URL")
            .ok()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        let base = match (&override_base, &self.origin) {
            (Some(base), _) => base.clone(),
            (None, Origin::Zap(ep)) => {
                let token = self.current_token()?;
                return zap::send_endpoint_bytes_with_org(
                    ep,
                    &Method::GET,
                    &target,
                    &token,
                    self.org.as_deref(),
                    None,
                )
                .await;
            }
            #[cfg(unix)]
            (None, Origin::Local(sock)) => {
                return zap::send_bytes_with_org(
                    sock,
                    &Method::GET,
                    &target,
                    &self.token,
                    self.org.as_deref(),
                    None,
                )
                .await;
            }
            #[cfg(not(unix))]
            (None, Origin::Local(_)) => {
                return zap::send_ws_bytes_with_org(
                    &host::zap_ws_addr(),
                    &Method::GET,
                    &target,
                    &self.token,
                    self.org.as_deref(),
                    None,
                )
                .await;
            }
            (None, Origin::Http(base)) => base.clone(),
        };
        let mut request = Request::new(Method::GET, format!("{base}{target}")).token(&self.token);
        if let Some(org) = &self.org {
            request = request.org(org);
        }
        Ok(self.wire.bytes(&request).await?)
    }

    async fn over_http(&self, url: &str, method: Method, body: Option<Value>) -> Result<Reply> {
        let token = self.current_token()?;
        let mut request = Request::new(method, url).token(&token);
        if let Some(org) = &self.org {
            request = request.org(org);
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        Ok(self.wire.send(request).await?)
    }
}

/// The bearer a machine caller set in `HANZO_API_KEY`, or `None` when it is unset,
/// blank or not text. Surrounding whitespace is a paste, not part of the key.
pub(super) fn machine_key(var: Option<std::ffi::OsString>) -> Option<String> {
    let key = var?.into_string().ok()?;
    let key = key.trim();
    (!key.is_empty()).then(|| key.to_string())
}

/// Map an op's method string to a `reqwest::Method`.
pub(super) fn parse_method(m: &str) -> Result<Method> {
    match m {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        "HEAD" => Ok(Method::HEAD),
        other => anyhow::bail!("unsupported method {other:?}"),
    }
}

/// `--data` is JSON; `-` reads stdin so a secret in a body never lands in argv,
/// `ps` or shell history — the same rule as `kms set`. A body on a GET/HEAD is a
/// named error, not silently sent.
pub(super) fn read_body(data: Option<String>, method: &Method) -> Result<Option<Value>> {
    let Some(d) = data else { return Ok(None) };
    if matches!(*method, Method::GET | Method::HEAD) {
        anyhow::bail!("--data is not sent on a {method} — this verb takes no body");
    }
    let raw = if d == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .context("reading --data from stdin")?;
        s
    } else {
        d
    };
    let value: Value = serde_json::from_str(raw.trim())
        .context("--data must be valid JSON (use `-` to read a JSON body from stdin)")?;
    Ok(Some(value))
}

/// The origin-form request target: `/path` plus any `--query k=v`, percent-
/// encoded. ZAP puts this in the target slot and HTTP appends it to its origin,
/// so a query is encoded exactly ONCE, here, for both wires. Values go through
/// `reqwest::Url`, so a `k=a b&c` cannot forge extra parameters.
pub(super) fn target(path: &str, query: &[String]) -> Result<String> {
    // A placeholder authority, only so the URL crate will parse an origin-form
    // path and lend its query encoder. Nothing reads it back — the host on the
    // wire comes from the transport, never from here.
    let mut url = reqwest::Url::parse(&format!("http://local{path}"))
        .with_context(|| format!("building request target {path}"))?;
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for q in query {
            let (k, v) = q
                .split_once('=')
                .ok_or_else(|| anyhow!("--query must be k=v (got {q:?})"))?;
            pairs.append_pair(k, v);
        }
    }
    Ok(match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    })
}

/// The keys a `/v1` envelope carries: `{status,msg,data}`, IAM's `sub`, `name` and
/// `data2`, and the bare `error`/`code` form.
const ENVELOPE: &[&str] = &[
    "status", "msg", "data", "data2", "sub", "name", "error", "code",
];

/// Read the cloud `/v1` envelope (`{status,msg,data}`) for an error the HTTP status
/// did not carry. Some planes (IAM) answer a refusal with HTTP 200 and
/// `{"status":"error","msg":"…"}`, so a 2xx is not proof of success. Returns the
/// server's own message when the body is an ERROR — an explicit `status:"error"`
/// (any case), or a bare `{"error":"…"}` with no `data` — and `None` otherwise, so
/// a genuine success (a success envelope, or a raw non-enveloped body) renders
/// unchanged. It never invents a message and never fires on a success that merely
/// has a `msg` with null `data`: an explicit non-error `status` wins.
///
/// Only a body made of envelope keys is an envelope. A body with any other key is a
/// resource, and its `status`/`error` are its own state: a failed coding run is
/// `{"id":…,"status":"error","error":…}`, a success to render, not a refusal.
pub(crate) fn envelope_error(body: &Value) -> Option<String> {
    let obj = body.as_object()?;
    if !obj.keys().all(|k| ENVELOPE.contains(&k.as_str())) {
        return None;
    }
    let message = || {
        obj.get("msg")
            .or_else(|| obj.get("error"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("request failed")
            .to_string()
    };
    match obj.get("status").and_then(Value::as_str) {
        // An explicit error status is a failure regardless of the HTTP code.
        Some(s) if s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("failed") => {
            Some(message())
        }
        // Any other explicit status (`ok`/`success`/…) is the server saying success.
        Some(_) => None,
        // No envelope status: a bare `{"error":"…"}` carrying no payload is still an
        // error; a raw body (an array, or an object that IS the data) is not.
        None => {
            let has_data = obj.get("data").is_some_and(|d| !d.is_null());
            let bare_error = obj
                .get("error")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            (bare_error && !has_data).then(message)
        }
    }
}

/// Whether `path` names a model catalog endpoint whose retired `enso-free`
/// entries must never be surfaced in CLI lists or pickers.
fn is_model_catalog_path(path: &str) -> bool {
    let clean = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    clean == "/v1/models" || clean.ends_with("/models")
}

/// Strip retired `enso-free` entries from a model catalog payload (preserving
/// every other model and envelope shape).
pub(super) fn sanitize_model_catalog(v: &Value) -> Value {
    let hidden = |item: &Value| {
        item.get("id")
            .and_then(Value::as_str)
            .is_some_and(hanzo_gen::enso::is_hidden_enso_model)
            || item
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(hanzo_gen::enso::is_hidden_enso_model)
    };
    match v {
        Value::Array(items) => {
            Value::Array(items.iter().filter(|it| !hidden(it)).cloned().collect())
        }
        Value::Object(map) => {
            let mut out = map.clone();
            for key in ["data", "models"] {
                if let Some(Value::Array(items)) = out.get(key) {
                    let filtered: Vec<Value> =
                        items.iter().filter(|it| !hidden(it)).cloned().collect();
                    out.insert(key.to_string(), Value::Array(filtered));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Print the response for `path`, filtering retired `enso-free` entries from
/// model catalog endpoints before rendering in table, JSON, or YAML form.
pub(super) fn print_body_for_path(path: &str, resp: &Value, output: Option<Output>) {
    if is_model_catalog_path(path) {
        let cleaned = sanitize_model_catalog(resp);
        print_body(&cleaned, output);
    } else {
        print_body(resp, output);
    }
}

/// Print the response. The cloud `/v1` envelope is `{status,msg,data}` and what is shown is `data`. A list
/// prints as a table on a terminal and as JSON anywhere else, so a pipe still gets what it can parse; `--json`
/// asks for JSON outright.
pub(super) fn print_body(resp: &Value, output: Option<Output>) {
    let shown = resp.get("data").unwrap_or(resp);
    let output = output.unwrap_or_else(|| {
        if rows(shown).is_some() && std::io::stdout().is_terminal() {
            Output::Table
        } else {
            Output::Json
        }
    });
    if let Some(text) = render(shown, output, terminal_width()) {
        println!("{text}");
    }
}

/// An answer in a format: nothing for none, a string as written.
pub(super) fn render(v: &Value, output: Output, width: usize) -> Option<String> {
    match (v, output) {
        (Value::Null, _) => None,
        (Value::String(s), _) => Some(s.clone()),
        (v, Output::Table) => Some(table(v, width)),
        (v, Output::Json) => Some(pretty(v)),
    }
}

pub(super) fn terminal_width() -> usize {
    crossterm::terminal::size()
        .map(|(w, _)| w as usize)
        .unwrap_or(usize::MAX)
}

/// The list an answer is: the array itself, or the one array an object carries (`{"models":[…]}`).
pub(super) fn rows(v: &Value) -> Option<&Vec<Value>> {
    match v {
        Value::Array(a) => Some(a),
        Value::Object(o) => {
            let mut arrays = o.values().filter_map(Value::as_array);
            let only = arrays.next()?;
            arrays.next().is_none().then_some(only)
        }
        _ => None,
    }
}

/// A scalar as a table cell: text as written, null as `-`.
pub(super) fn cell(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("-".into()),
        Value::String(s) => Some(s.replace('\n', " ")),
        Value::Bool(_) | Value::Number(_) => Some(v.to_string()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// An answer as a table: a list is one row per item, a single object one row per field. The columns are the
/// scalar keys (an object's keys are sorted, so they are), the identifying ones first, as many as fit `width`,
/// the first always; nested values are left to `--json`.
pub(super) fn table(v: &Value, width: usize) -> String {
    let (header, grid) = match (rows(v), v) {
        (Some(list), _) => match columns(list) {
            Some(shape) => shape,
            None => return pretty(v),
        },
        (None, Value::Object(o)) => fields(o),
        _ => return pretty(v),
    };
    lay(&header, &grid, width)
}

pub(super) fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

/// The keys that identify an item, which lead its row.
const LEAD: [&str; 2] = ["id", "name"];

/// A list's header and rows, or `None` when its items have nothing scalar to show.
pub(super) fn columns(list: &[Value]) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    let visible: Vec<&Value> = list
        .iter()
        .filter(|item| {
            !item
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(hanzo_gen::enso::is_hidden_enso_model)
                && !item
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(hanzo_gen::enso::is_hidden_enso_model)
        })
        .collect();
    let mut keys: Vec<&str> = Vec::new();
    for item in visible.iter().copied().filter_map(Value::as_object) {
        for (key, value) in item {
            if cell(value).is_some() && !keys.contains(&key.as_str()) {
                keys.push(key);
            }
        }
    }
    if keys.is_empty() {
        return None;
    }
    keys.sort_by_key(|key| {
        LEAD.iter()
            .position(|lead| lead == key)
            .unwrap_or(LEAD.len())
    });
    let grid = visible
        .iter()
        .map(|item| {
            let id_is_enso = item
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(hanzo_gen::enso::is_enso_model);
            keys.iter()
                .map(|key| {
                    let raw = item.get(*key).and_then(cell).unwrap_or_else(|| "-".into());
                    match *key {
                        "id" => hanzo_gen::enso::format_model_id(&raw),
                        "name" if !id_is_enso => hanzo_gen::enso::format_model_id(&raw),
                        _ => raw,
                    }
                })
                .collect()
        })
        .collect();
    Some((keys.iter().map(|key| key.to_uppercase()).collect(), grid))
}

/// One object's header and rows: a field and its value, for each field that is a scalar.
pub(super) fn fields(o: &Map<String, Value>) -> (Vec<String>, Vec<Vec<String>>) {
    let grid = o
        .iter()
        .filter_map(|(key, value)| {
            let val = cell(value)?;
            let shown = if key == "id" {
                hanzo_gen::enso::format_model_id(&val)
            } else {
                val
            };
            Some(vec![key.clone(), shown])
        })
        .collect();
    (vec!["FIELD".into(), "VALUE".into()], grid)
}

/// The text of a table: each column as wide as its widest cell, two spaces between, and the columns that fit
/// `width` (the first always; one too wide is left out and the narrower ones after it are kept).
pub(super) fn lay(header: &[String], grid: &[Vec<String>], width: usize) -> String {
    let widths: Vec<usize> = (0..header.len())
        .map(|i| {
            grid.iter()
                .map(|row| row[i].chars().count())
                .chain([header[i].chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut keep: Vec<usize> = Vec::new();
    let mut used = 0;
    for (i, w) in widths.iter().enumerate() {
        let next = used + if keep.is_empty() { 0 } else { 2 } + w;
        if keep.is_empty() || next <= width {
            used = next;
            keep.push(i);
        }
    }
    let line = |cells: &[String]| {
        let padded: Vec<String> = keep
            .iter()
            .map(|&i| format!("{:<w$}", cells[i], w = widths[i]))
            .collect();
        padded.join("  ").trim_end().to_string()
    };
    std::iter::once(line(header))
        .chain(grid.iter().map(|row| line(row.as_slice())))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod auth_hint_tests {
    use super::{auth_hint, public, SIGNED_OUT_HINT};

    #[test]
    fn the_hint_says_the_one_sentence_and_the_one_command() {
        assert!(SIGNED_OUT_HINT.starts_with(crate::commands::status::SIGNED_OUT));
        assert!(SIGNED_OUT_HINT.ends_with("`hanzo auth login`"));
    }

    #[test]
    fn only_the_orgs_skills_have_a_public_listing() {
        assert_eq!(public("/v1/tool/skills"), Some("/v1/tool/catalog"));
        assert_eq!(public("/v1/tool/skills/authored"), None);
        assert_eq!(public("/v1/tool/kit"), None);
    }

    #[test]
    fn gives_actionable_hints_for_401_and_scoped_token_403() {
        assert_eq!(
            auth_hint(401, "a validated principal is required"),
            Some("signed out — sign in: `hanzo auth login`")
        );
        assert!(auth_hint(
            403,
            "this token was delegated for model calls only; it may not reach POST /v1/agent/coding"
        )
        .unwrap()
        .contains("HANZO_API_KEY"));
        assert!(auth_hint(
            403,
            "sources belong to a person: a machine token cannot link or read one"
        )
        .unwrap()
        .contains("personal login"));
        assert_eq!(auth_hint(403, "insufficient role"), None);
        assert_eq!(auth_hint(500, "internal error"), None);
    }

    #[tokio::test]
    async fn seam_rereads_rotated_credential_file_and_fails_closed_when_removed() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_auth);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = Arc::clone(&seen_clone);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if let Some(auth) = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_string())
                    }) {
                        seen.lock().unwrap().push(auth);
                    }
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cred = dir.path().join("run.token");
        std::fs::write(&cred, "tok-v1").unwrap();

        let seam =
            super::Seam::for_http_test(format!("http://127.0.0.1:{}", addr.port()), "stale", None)
                .with_credential_file(&cred);

        // Request 1 uses tok-v1 from file (ignoring stale snapshot)
        seam.send_json(
            hanzo_client::Method::GET,
            "/v1/research/runs",
            &[],
            None,
            "first",
        )
        .await
        .unwrap();

        // Atomic rotation to tok-v2
        let next = dir.path().join("run.token.next");
        std::fs::write(&next, "tok-v2\n").unwrap();
        std::fs::rename(&next, &cred).unwrap();

        seam.send_json(
            hanzo_client::Method::GET,
            "/v1/research/runs",
            &[],
            None,
            "second",
        )
        .await
        .unwrap();

        // Remove file -> must fail closed WITHOUT sending any third request
        std::fs::remove_file(&cred).unwrap();
        assert!(seam
            .send_json(
                hanzo_client::Method::GET,
                "/v1/research/runs",
                &[],
                None,
                "third"
            )
            .await
            .is_err());

        assert_eq!(
            *seen_auth.lock().unwrap(),
            vec!["Bearer tok-v1".to_string(), "Bearer tok-v2".to_string()]
        );
    }

    #[tokio::test]
    async fn send_json_preserves_typed_403_http_status_and_never_misclassifies_as_404() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = r#"{"error":"this token was delegated for model calls only; 404 not found in message text"}"#;
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let seam =
            super::Seam::for_http_test(format!("http://127.0.0.1:{}", addr.port()), "tok", None);
        let err = seam
            .send_json(
                hanzo_client::Method::POST,
                "/v1/science/runs",
                &[],
                Some(serde_json::json!({})),
                "dispatch",
            )
            .await
            .unwrap_err();
        let http = err
            .downcast_ref::<crate::commands::product::HttpStatusError>()
            .expect("must return typed HttpStatusError");
        assert_eq!(http.status, 403);
        assert!(http.hint.unwrap().contains("HANZO_API_KEY"));
        assert!(!crate::commands::science::is_science_unavailable_error(
            &err
        ));
    }

    #[tokio::test]
    async fn send_json_preserves_typed_401_http_status_and_action_context() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = r#"{"detail":"science: upstream /v1/research/runs returned HTTP 401"}"#;
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let seam =
            super::Seam::for_http_test(format!("http://127.0.0.1:{}", addr.port()), "tok", None);
        let err = seam
            .send_json(
                hanzo_client::Method::GET,
                "/v1/science/runs",
                &[],
                None,
                "list science runs",
            )
            .await
            .unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!("list science runs: {SIGNED_OUT_HINT}")
        );
        let http = crate::commands::product::http_status_error(&err)
            .expect("must preserve typed HttpStatusError in chain on 401");
        assert_eq!(http.status, 401);
        assert_eq!(http.path, "/v1/science/runs");
        assert!(http.detail.contains("upstream /v1/research/runs"));
    }
}
