//! `hanzo cd` (alias `hanzo deploy`) — production Hanzo CD operations over `/v1/cd/*`.
//!
//! Covers the SQL-backed `/v1/cd` release engine (`status`, `gitops`, `deploy`, `releases`,
//! `adopt`, `sync`, `upgrade`, `rollback`, `canary`, `gate`, `reconcile`, `diff`) shared cleanly
//! with `hanzo universe` alongside the generated `/v1/cd/*` read commands absorbed onto `hanzo cd`
//! (`applications`, `clusters`, `health`, `live`, `projects`, `release`).
//!
//! Every control-plane request goes through `product::Seam` against `api.hanzo.ai`
//! using the caller's IAM identity — zero direct kubeconfig or `:6443` access.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use clap::{Args, ValueEnum};
use hanzo_client::{Method, Reply};
use serde::Serialize;
use serde_json::{json, Value};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::{Duration, Instant};

use crate::commands::product::{envelope_error, Seam};
use crate::commands::status::{opened, reason};
use crate::commands::universe::{cd_publish, guard, health, pin};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

const HEALTH_ROUTE: &str = "/v1/cd/health";
const PLANE_ROUTE: &str = "/v1/cd";
const DEPLOY_ROUTE: &str = "/v1/cd/deploy";

/// Arguments for `hanzo cd deploy` (and `hanzo universe deploy`).
///
/// Supports both front-door workload releases (`--kind image|fn|compose|chart|k8s` -> `POST /v1/cd/deploy`)
/// and rapid GitOps publish/sync with health wait and optional `--auto-rollback`.
#[derive(Args, Debug, Clone, Default)]
pub struct DeployArgs {
    /// Application slug (DNS-1123 label, e.g. `api`, `web`, `cloud`, `universe-cd`)
    pub name: String,
    /// Front-door workload kind: `image`, `fn`, `compose`, `chart`, or `k8s`
    #[arg(long)]
    pub kind: Option<String>,
    /// OCI container image reference (required for `image` and `fn`)
    #[arg(long)]
    pub image: Option<String>,
    /// Container HTTP port
    #[arg(long)]
    pub port: Option<u16>,
    /// Desired replica count
    #[arg(long)]
    pub replicas: Option<u32>,
    /// Minimum replica floor for autoscaling
    #[arg(long)]
    pub min_scale: Option<u32>,
    /// Maximum replica ceiling for autoscaling (>0 enables HPA)
    #[arg(long)]
    pub max_scale: Option<u32>,
    /// Active ingress hostname (repeatable)
    #[arg(long = "host")]
    pub hosts: Vec<String>,
    /// Plain environment variable `KEY=VALUE` (repeatable)
    #[arg(long = "env")]
    pub env: Vec<String>,
    /// File path: compose YAML (`compose`), Helm values YAML or `.tgz` archive (`chart`), or K8s YAML (`k8s`)
    #[arg(long, short = 'f')]
    pub file: Option<String>,
    /// Optional Helm override values YAML file when `--file` is a `.tgz` chart archive
    #[arg(long)]
    pub values: Option<String>,
    /// Function runtime label (for `--kind fn`)
    #[arg(long)]
    pub runtime: Option<String>,
    /// Function handler name (for `--kind fn`)
    #[arg(long)]
    pub handler: Option<String>,
    /// Function HTTP route path (for `--kind fn`)
    #[arg(long)]
    pub route: Option<String>,
    /// Target namespace (platform SuperAdmin only; tenants always target `tenant-<org>`)
    #[arg(long)]
    pub namespace: Option<String>,
    /// IAM project slug (defaults to `default`)
    #[arg(long)]
    pub project: Option<String>,
    /// HTTP/HTTPS health probe URL watched during rollout (repeatable)
    #[arg(long = "probe")]
    pub probes: Vec<String>,
    /// Human-readable release note
    #[arg(long)]
    pub note: Option<String>,
    /// Source Git commit SHA
    #[arg(long)]
    pub commit: Option<String>,
    /// Optional manifest or values YAML file to publish before syncing
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Optional commit SHA or release revision to deploy
    #[arg(long)]
    pub revision: Option<String>,
    /// Wait for `Synced` + `Healthy` after triggering sync
    #[arg(long)]
    pub wait: bool,
    /// Health wait timeout in seconds
    #[arg(long, default_value_t = 180)]
    pub timeout: u64,
    /// Automatically call `POST /v1/cd/applications/<app>/rollback` on health/timeout failure
    #[arg(long)]
    pub auto_rollback: bool,
    /// Print as JSON
    #[arg(long)]
    pub json: bool,
}

impl DeployArgs {
    fn is_workload_release(&self) -> bool {
        self.kind.is_some()
            || self.image.is_some()
            || self.file.is_some()
            || self.values.is_some()
            || self.port.is_some()
            || self.replicas.is_some()
            || self.min_scale.is_some()
            || self.max_scale.is_some()
            || !self.hosts.is_empty()
            || !self.env.is_empty()
            || self.runtime.is_some()
            || self.handler.is_some()
            || self.route.is_some()
            || self.namespace.is_some()
            || self.project.is_some()
            || !self.probes.is_empty()
            || self.note.is_some()
            || self.commit.is_some()
    }
}

/// Arguments for `hanzo cd adopt` (`POST /v1/cd/applications/{name}/adopt`).
#[derive(Args, Debug, Clone)]
pub(crate) struct AdoptArgs {
    /// Application name (DNS-1123 label, e.g. `cloud`)
    pub name: String,
    /// Kubernetes namespace where the live objects run
    #[arg(long)]
    pub namespace: String,
    /// Live object ref as `apiVersion:Kind:Name` (repeatable, e.g. `apps/v1:Deployment:cloud`)
    #[arg(long = "object", required = true)]
    pub objects: Vec<String>,
    /// HTTP/HTTPS health probe URL watched during future rollouts (repeatable)
    #[arg(long = "probe")]
    pub probes: Vec<String>,
    /// Print as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct UpgradeArgs {
    /// Application name (DNS-1123 label)
    pub app: String,
    /// Target immutable image reference (`repo:tag@sha256:...` or semver tag)
    #[arg(long)]
    pub image: Option<String>,
    /// Target commit SHA or release revision
    #[arg(long)]
    pub revision: Option<String>,
    /// Run native canary gate BEFORE rolling out (and after if `--canary-url` is set)
    #[arg(long)]
    pub canary: bool,
    /// Optional live HTTP canary probe URL
    #[arg(long)]
    pub canary_url: Option<String>,
    /// Wait for `Synced` + `Healthy` after rollout
    #[arg(long)]
    pub wait: bool,
    /// Health wait timeout in seconds
    #[arg(long, default_value_t = 180)]
    pub timeout: u64,
    /// Automatically roll back to previous healthy revision on first failure
    #[arg(long)]
    pub auto_rollback: bool,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CanaryArgs {
    /// Application name (DNS-1123 label)
    pub app: String,
    /// Optional live HTTP probe URL (must return 2xx/3xx with non-empty body)
    #[arg(long)]
    pub url: Option<String>,
    /// HTTP probe timeout in seconds
    #[arg(long, default_value_t = 15)]
    pub timeout: u64,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GateMode {
    Pre,
    Post,
    Netpol,
    All,
}

#[derive(Args, Debug, Clone)]
pub struct GateArgs {
    /// Repository root directory for static/pre/netpol/pin checks
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
    /// Gate mode: `pre` (security + creds + pins), `post` (live health), `netpol` (isolation), or `all`
    #[arg(long, value_enum, default_value_t = GateMode::Pre)]
    pub mode: GateMode,
    /// Per-probe HTTP timeout in seconds for `post`/`all` live health checks
    #[arg(long, default_value_t = 15)]
    pub timeout: u64,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployOutcome {
    pub app: String,
    pub revision: Option<String>,
    pub published: bool,
    pub synced: bool,
    pub healthy: bool,
    pub rolled_back: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CanaryOutcome {
    pub app: String,
    pub ok: bool,
    pub cd_sync: String,
    pub cd_health: String,
    pub has_drift: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_latency_ms: Option<u128>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GateCheckResult {
    pub name: String,
    pub ok: bool,
    pub errors: usize,
    pub warnings: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GateReport {
    pub mode: GateMode,
    pub ok: bool,
    pub checks: Vec<GateCheckResult>,
}

/// Validate a Kubernetes DNS-1123 application label (matches cloud's `appNameRE`).
pub(crate) fn validate_app_name(raw: &str) -> Result<&str> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 63 {
        bail!("application name must be 1..=63 characters (DNS-1123 label)");
    }
    let bytes = name.as_bytes();
    let edge_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !edge_ok(bytes[0]) || !edge_ok(bytes[bytes.len() - 1]) {
        bail!("invalid application name `{name}`: must start and end with lowercase alphanumeric");
    }
    if !bytes.iter().all(|&b| edge_ok(b) || b == b'-') {
        bail!("invalid application name `{name}`: only lowercase letters, digits, and `-` allowed");
    }
    Ok(name)
}

/// Validate a revision string (release number / commit SHA) before sending.
pub(crate) fn validate_revision(raw: &str) -> Result<&str> {
    let rev = raw.trim();
    if rev.is_empty() || rev.len() > 128 {
        bail!("revision must be 1..=128 characters");
    }
    if rev.contains('/')
        || rev.contains('\\')
        || rev.contains("..")
        || rev.contains('?')
        || rev.contains('#')
        || rev.chars().any(char::is_whitespace)
    {
        bail!("invalid revision `{rev}`");
    }
    Ok(rev)
}

fn app_path(name: &str) -> Result<String> {
    Ok(format!("/v1/cd/applications/{}", validate_app_name(name)?))
}

fn sync_path(name: &str) -> Result<String> {
    Ok(format!(
        "/v1/cd/applications/{}/sync",
        validate_app_name(name)?
    ))
}

fn rollback_path(name: &str) -> Result<String> {
    Ok(format!(
        "/v1/cd/applications/{}/rollback",
        validate_app_name(name)?
    ))
}

fn releases_path(name: &str) -> Result<String> {
    Ok(format!(
        "/v1/cd/applications/{}/releases",
        validate_app_name(name)?
    ))
}

fn adopt_path(name: &str) -> Result<String> {
    Ok(format!(
        "/v1/cd/applications/{}/adopt",
        validate_app_name(name)?
    ))
}
fn diff_path(app: &str) -> Result<String> {
    Ok(format!("/v1/platform/apps/{}/diff", validate_app_name(app)?))
}

fn parse_object_ref(raw: &str) -> Result<Value> {
    let parts: Vec<&str> = raw.split(':').map(str::trim).collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        bail!("invalid --object `{raw}`: expected `apiVersion:Kind:Name` (e.g. `apps/v1:Deployment:cloud`)");
    }
    Ok(json!({
        "apiVersion": parts[0],
        "kind": parts[1],
        "name": validate_app_name(parts[2])?,
    }))
}

fn parse_env_pairs(pairs: &[String]) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(pairs.len());
    for raw in pairs {
        let Some((k, v)) = raw.split_once('=') else {
            bail!("invalid --env `{raw}`: expected `KEY=VALUE`");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("invalid --env `{raw}`: empty key");
        }
        out.push(json!({ "name": key, "value": v }));
    }
    Ok(out)
}

fn build_deploy_payload(args: &DeployArgs) -> Result<Value> {
    let name = validate_app_name(&args.name)?;
    let kind = args
        .kind
        .as_deref()
        .unwrap_or("image")
        .trim()
        .to_ascii_lowercase();
    let mut body = json!({
        "app": name,
        "kind": kind,
    });
    let obj = body.as_object_mut().expect("json object");
    if let Some(ns) = args.namespace.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("namespace".into(), json!(validate_app_name(ns)?));
    }
    if let Some(proj) = args.project.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("project".into(), json!(proj));
    }
    if !args.probes.is_empty() {
        obj.insert("probe".into(), json!(args.probes));
    }
    if let Some(note) = args.note.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("note".into(), json!(note));
    }
    if let Some(commit) = args.commit.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("commit".into(), json!(commit));
    }

    match kind.as_str() {
        "image" => {
            let image = args
                .image
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("--image is required for --kind image"))?;
            let mut spec = json!({ "image": image });
            let sm = spec.as_object_mut().expect("object");
            if let Some(p) = args.port {
                sm.insert("port".into(), json!(p));
            }
            if let Some(r) = args.replicas {
                sm.insert("replicas".into(), json!(r));
            }
            if let Some(min_s) = args.min_scale {
                sm.insert("minScale".into(), json!(min_s));
            }
            if let Some(max_s) = args.max_scale {
                sm.insert("maxScale".into(), json!(max_s));
            }
            if !args.hosts.is_empty() {
                sm.insert("hosts".into(), json!(args.hosts));
            }
            if !args.env.is_empty() {
                sm.insert("env".into(), json!(parse_env_pairs(&args.env)?));
            }
            obj.insert("image".into(), spec);
        }
        "fn" => {
            let image = args
                .image
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("--image is required for --kind fn"))?;
            let mut spec = json!({ "image": image });
            let sm = spec.as_object_mut().expect("object");
            if let Some(p) = args.port {
                sm.insert("port".into(), json!(p));
            }
            if let Some(min_s) = args.min_scale {
                sm.insert("minScale".into(), json!(min_s));
            }
            if let Some(max_s) = args.max_scale {
                sm.insert("maxScale".into(), json!(max_s));
            }
            if let Some(rt) = &args.runtime {
                sm.insert("runtime".into(), json!(rt));
            }
            if let Some(h) = &args.handler {
                sm.insert("handler".into(), json!(h));
            }
            if let Some(r) = &args.route {
                sm.insert("route".into(), json!(r));
            }
            if !args.hosts.is_empty() {
                sm.insert("hosts".into(), json!(args.hosts));
            }
            if !args.env.is_empty() {
                sm.insert("env".into(), json!(parse_env_pairs(&args.env)?));
            }
            obj.insert("fn".into(), spec);
        }
        "compose" => {
            let path = args
                .file
                .as_deref()
                .ok_or_else(|| anyhow!("--file <compose.yml> is required for --kind compose"))?;
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("read compose file `{path}`"))?;
            obj.insert("compose".into(), json!(raw));
        }
        "chart" => {
            let mut chart = serde_json::Map::new();
            if let Some(path) = args.file.as_deref() {
                if path.ends_with(".tgz") || path.ends_with(".tar.gz") {
                    let bytes = std::fs::read(path)
                        .with_context(|| format!("read chart archive `{path}`"))?;
                    chart.insert(
                        "archive".into(),
                        json!(base64::engine::general_purpose::STANDARD.encode(bytes)),
                    );
                } else {
                    let raw = std::fs::read_to_string(path)
                        .with_context(|| format!("read chart values `{path}`"))?;
                    chart.insert("values".into(), json!(raw));
                }
            }
            if let Some(vpath) = args.values.as_deref() {
                let raw = std::fs::read_to_string(vpath)
                    .with_context(|| format!("read override values `{vpath}`"))?;
                chart.insert("values".into(), json!(raw));
            }
            if chart.is_empty() {
                bail!("--file <values.yaml|chart.tgz> or --values <values.yaml> is required for --kind chart");
            }
            obj.insert("chart".into(), Value::Object(chart));
        }
        "k8s" => {
            let path = args
                .file
                .as_deref()
                .ok_or_else(|| anyhow!("--file <manifest.yaml> is required for --kind k8s"))?;
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("read Kubernetes manifest `{path}`"))?;
            obj.insert("manifests".into(), json!(raw));
        }
        other => bail!(
            "unsupported --kind `{other}`: expected one of image, fn, compose, chart, k8s"
        ),
    }

    Ok(body)
}

async fn open(cfg: &mut Config) -> Result<Seam> {
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND)
        .await
        .map_err(|e| anyhow!(opened(&e)))?;
    if seam.token.is_empty() {
        bail!("{}", crate::commands::status::SIGNED_OUT);
    }
    Ok(seam)
}

async fn call(
    seam: &Seam,
    method: Method,
    path: &str,
    query: &[String],
    body: Option<Value>,
) -> std::result::Result<Value, String> {
    let Reply { status, body } = seam
        .send(method, path, query, body)
        .await
        .map_err(|e| format!("{e:#}"))?;
    if !(200..300).contains(&status) {
        return Err(reason(status, &body));
    }
    match envelope_error(&body) {
        Some(msg) => Err(msg),
        None => Ok(body),
    }
}

/// Abstract async transport so `deploy`, `upgrade`, and `canary` are 100% unit-testable
/// without live network calls while sharing the exact production state machine.
pub(crate) trait CdTransport: Send + Sync {
    fn request<'a>(
        &'a self,
        method: Method,
        path: &'a str,
        body: Option<Value>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<Value, String>> + Send + 'a>>;
}

struct SeamTransport<'s>(&'s Seam);

impl CdTransport for SeamTransport<'_> {
    fn request<'a>(
        &'a self,
        method: Method,
        path: &'a str,
        body: Option<Value>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<Value, String>> + Send + 'a>> {
        Box::pin(async move { call(self.0, method, path, &[], body).await })
    }
}

fn short_rev(rev: &str) -> &str {
    if rev.len() > 9 {
        &rev[..9]
    } else if rev.is_empty() {
        "-"
    } else {
        rev
    }
}

fn render_gitops_lines(plane: &Value) -> Vec<String> {
    // Support explicit legacy `installed: false` responses if ever encountered.
    if plane.get("installed").and_then(Value::as_bool) == Some(false) {
        let why = plane
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("CD plane unavailable");
        return vec![format!("CD not installed: {why}")];
    }
    let apps = plane
        .get("applications")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if apps.is_empty() {
        return vec!["No Hanzo CD applications registered.".to_string()];
    }
    let mut lines = Vec::with_capacity(apps.len() + 1);
    lines.push(format!(
        "{:<24} {:<18} {:<8} {:<10} {:<12} {:<20} {}",
        "NAME", "NAMESPACE", "RELEASE", "SYNC", "HEALTH", "CHECKED", "REASON"
    ));
    for app in &apps {
        let s = |k: &str| app.get(k).and_then(Value::as_str).unwrap_or("");
        let ns = match s("namespace") {
            "" => match s("project") {
                "" => "-",
                v => v,
            },
            v => v,
        };
        let release = app
            .get("release")
            .and_then(Value::as_i64)
            .map(|n| format!("r{n}"))
            .unwrap_or_else(|| short_rev(s("revision")).to_string());
        let sync = match s("sync") {
            "" => "-",
            v => v,
        };
        let health = match s("health") {
            "" => "-",
            v => v,
        };
        let checked = match s("checkedAt") {
            "" => match s("reconciledAt") {
                "" => "-",
                v => v,
            },
            v => v,
        };
        let reason_str = s("reason");
        lines.push(format!(
            "{:<24} {:<18} {:<8} {:<10} {:<12} {:<20} {}",
            s("name"),
            ns,
            release,
            sync,
            health,
            checked,
            reason_str,
        ));
    }
    lines
}

fn render_releases_lines(doc: &Value) -> Vec<String> {
    let releases = doc
        .get("releases")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if releases.is_empty() {
        return vec!["No releases recorded.".to_string()];
    }
    let mut lines = Vec::with_capacity(releases.len() + 1);
    lines.push(format!(
        "{:<8} {:<11} {:<8} {:<14} {:<10} {:<20} {}",
        "RELEASE", "STATE", "CURRENT", "AUTHOR", "COMMIT", "CREATED", "NOTE"
    ));
    for rel in &releases {
        let s = |k: &str| rel.get(k).and_then(Value::as_str).unwrap_or("");
        let num = rel.get("number").and_then(Value::as_i64).unwrap_or(0);
        let cur = if rel.get("current").and_then(Value::as_bool).unwrap_or(false) {
            "*"
        } else {
            ""
        };
        let note = match (s("note"), s("reason")) {
            (n, "") => n.to_string(),
            ("", r) => r.to_string(),
            (n, r) => format!("{n} ({r})"),
        };
        lines.push(format!(
            "{:<8} {:<11} {:<8} {:<14} {:<10} {:<20} {}",
            format!("r{num}"),
            s("state"),
            cur,
            s("author"),
            short_rev(s("commit")),
            s("createdAt"),
            note,
        ));
    }
    lines
}

/// `hanzo cd status [--json]` — delivery plane health + SQL-backed `/v1/cd` application inventory.
pub async fn status(cfg: &mut Config, json_out: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let (health, plane) = tokio::join!(
        call(&seam, Method::GET, HEALTH_ROUTE, &[], None),
        call(&seam, Method::GET, PLANE_ROUTE, &[], None),
    );
    let doc = json!({
        "health": match &health {
            Ok(v) => v.clone(),
            Err(e) => json!({ "error": e }),
        },
        "cd": match &plane {
            Ok(v) => v.clone(),
            Err(e) => json!({ "error": e }),
        },
    });
    if json_out {
        println!("{}", serde_json::to_string_pretty(&doc)?);
        if health.is_err() && plane.is_err() {
            bail!("delivery plane unreachable");
        }
        return Ok(());
    }
    match &health {
        Ok(h) => println!(
            "cd health: {} (k8s={} crd={})",
            h.get("status").and_then(Value::as_str).unwrap_or("unknown"),
            h.get("k8s")
                .and_then(Value::as_bool)
                .map(|b| b.to_string())
                .unwrap_or_else(|| "?".into()),
            h.get("crd")
                .and_then(Value::as_bool)
                .map(|b| b.to_string())
                .unwrap_or_else(|| "?".into()),
        ),
        Err(e) => println!("cd health: unavailable ({e})"),
    }
    match &plane {
        Ok(g) => {
            for line in render_gitops_lines(g) {
                println!("{line}");
            }
        }
        Err(e) => bail!("GET {PLANE_ROUTE}: {e}"),
    }
    Ok(())
}

/// `hanzo cd gitops [--json]` — list Hanzo CD applications from `GET /v1/cd`.
pub async fn gitops(cfg: &mut Config, json_out: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let data = call(&seam, Method::GET, PLANE_ROUTE, &[], None)
        .await
        .map_err(|e| anyhow!("GET {PLANE_ROUTE}: {e}"))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        for line in render_gitops_lines(&data) {
            println!("{line}");
        }
    }
    Ok(())
}

/// `hanzo cd deploy <name> ...` (and `hanzo universe deploy`) — front-door workload deploy
/// (`POST /v1/cd/deploy`) or rapid GitOps publish + sync + health wait + optional auto-rollback.
pub async fn deploy(cfg: &mut Config, args: DeployArgs) -> Result<()> {
    if args.is_workload_release() {
        let body = build_deploy_payload(&args)?;
        let seam = open(cfg).await?;
        let data = call(&seam, Method::POST, DEPLOY_ROUTE, &[], Some(body))
            .await
            .map_err(|e| anyhow!("POST {DEPLOY_ROUTE}: {e}"))?;
        if args.wait || args.auto_rollback {
            let transport = SeamTransport(&seam);
            let app = validate_app_name(&args.name)?;
            if let Err(wait_err) = wait_for_app_healthy(
                &transport,
                app,
                Duration::from_secs(args.timeout),
                Duration::from_secs(2),
            )
            .await
            {
                let mut rolled_back = false;
                if args.auto_rollback {
                    let rb_path = rollback_path(app)?;
                    if transport
                        .request(Method::POST, &rb_path, Some(json!({})))
                        .await
                        .is_ok()
                    {
                        rolled_back = true;
                    }
                }
                bail!(
                    "deploy health gate failed ({wait_err}){}",
                    if rolled_back {
                        " — automatic rollback triggered"
                    } else {
                        ""
                    }
                );
            }
        }
        if args.json {
            println!("{}", serde_json::to_string_pretty(&data)?);
        } else {
            let app = data.get("app").and_then(Value::as_str).unwrap_or(&args.name);
            let ns = data.get("namespace").and_then(Value::as_str).unwrap_or("-");
            let kind = data
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or(args.kind.as_deref().unwrap_or("image"));
            let rel = data.get("release").and_then(Value::as_i64).unwrap_or(0);
            let state = data.get("state").and_then(Value::as_str).unwrap_or("pending");
            let objs = data.get("objects").and_then(Value::as_i64).unwrap_or(0);
            println!("queued release r{rel} for {app} in {ns} (kind={kind} state={state} objects={objs})");
        }
        return Ok(());
    }

    let seam = open(cfg).await?;
    let transport = SeamTransport(&seam);
    let outcome = deploy_with_transport(&transport, &args, Duration::from_secs(2)).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "deploy {}: status={} published={} synced={} healthy={} rolled_back={}",
            outcome.app,
            outcome.status,
            outcome.published,
            outcome.synced,
            outcome.healthy,
            outcome.rolled_back
        );
    }
    if let Some(err) = outcome.error {
        bail!("{err}");
    }
    Ok(())
}

/// `hanzo cd releases <name> [--json]` — list release history from `GET /v1/cd/applications/{name}/releases`.
pub async fn releases(cfg: &mut Config, name: &str, json_out: bool) -> Result<()> {
    let path = releases_path(name)?;
    let seam = open(cfg).await?;
    let data = call(&seam, Method::GET, &path, &[], None)
        .await
        .map_err(|e| anyhow!("GET {path}: {e}"))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        for line in render_releases_lines(&data) {
            println!("{line}");
        }
    }
    Ok(())
}

/// `hanzo cd adopt <name> --namespace <ns> --object <apiVersion:Kind:Name>...` — adopt live objects into `/v1/cd`.
pub async fn adopt(cfg: &mut Config, args: AdoptArgs) -> Result<()> {
    let path = adopt_path(&args.name)?;
    let ns = validate_app_name(&args.namespace)?;
    let objects: Vec<Value> = args
        .objects
        .iter()
        .map(|s| parse_object_ref(s))
        .collect::<Result<_>>()?;
    let mut body = json!({
        "namespace": ns,
        "objects": objects,
    });
    if !args.probes.is_empty() {
        body.as_object_mut()
            .expect("object")
            .insert("probe".into(), json!(args.probes));
    }
    let seam = open(cfg).await?;
    let data = call(&seam, Method::POST, &path, &[], Some(body))
        .await
        .map_err(|e| anyhow!("POST {path}: {e}"))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        let num = data.get("number").and_then(Value::as_i64).unwrap_or(1);
        let state = data.get("state").and_then(Value::as_str).unwrap_or("live");
        println!("adopted {} in {ns} as release r{num} ({state})", args.name);
    }
    Ok(())
}

/// `hanzo cd sync <name> [--revision <rev>] [--json]` — trigger a sync (or rollback when `--revision` is set).
pub async fn sync(
    cfg: &mut Config,
    name: &str,
    revision: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let path = sync_path(name)?;
    let body = match revision {
        Some(r) => json!({ "revision": validate_revision(r)? }),
        None => json!({}),
    };
    let seam = open(cfg).await?;
    let data = call(&seam, Method::POST, &path, &[], Some(body))
        .await
        .map_err(|e| anyhow!("POST {path}: {e}"))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        let sync_status = data
            .pointer("/status/sync/status")
            .and_then(Value::as_str)
            .unwrap_or("queued");
        let rev = data
            .pointer("/status/sync/revision")
            .and_then(Value::as_str)
            .unwrap_or("");
        let health = data
            .pointer("/status/health/status")
            .and_then(Value::as_str)
            .unwrap_or("-");
        println!(
            "sync requested: {name} (sync={sync_status} health={health} rev={})",
            short_rev(rev)
        );
    }
    Ok(())
}

/// `hanzo cd rollback <name> [revision] [--json]` — roll back via `POST /v1/cd/applications/<app>/rollback`.
pub async fn rollback(
    cfg: &mut Config,
    name: &str,
    revision: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let path = rollback_path(name)?;
    let body = match revision {
        Some(r) => json!({ "revision": validate_revision(r)? }),
        None => json!({}),
    };
    let seam = open(cfg).await?;
    let data = call(&seam, Method::POST, &path, &[], Some(body))
        .await
        .map_err(|e| anyhow!("POST {path}: {e}"))?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        let rev = data
            .pointer("/status/sync/revision")
            .or_else(|| data.get("revision"))
            .and_then(Value::as_str)
            .or(revision)
            .unwrap_or("-");
        println!("rollback requested: {name} (rev={})", short_rev(rev));
    }
    Ok(())
}

/// `hanzo cd reconcile [--source <name>] [--json]` — nudge `/v1/cd` reconciliation via `POST /v1/cd/applications/{name}/sync`.
pub async fn reconcile(cfg: &mut Config, source: Option<&str>, json_out: bool) -> Result<()> {
    if let Some(name) = source {
        return sync(cfg, name, None, json_out).await;
    }
    let seam = open(cfg).await?;
    let plane = call(&seam, Method::GET, PLANE_ROUTE, &[], None)
        .await
        .map_err(|e| anyhow!("GET {PLANE_ROUTE}: {e}"))?;
    let apps: Vec<String> = plane
        .get("applications")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| a.get("name").and_then(Value::as_str).map(ToString::to_string))
        .collect();
    if apps.is_empty() {
        if json_out {
            println!("{}", serde_json::to_string_pretty(&json!({ "reconciled": [] }))?);
        } else {
            println!("No Hanzo CD applications to reconcile.");
        }
        return Ok(());
    }
    let mut results = Vec::with_capacity(apps.len());
    for app in &apps {
        let path = sync_path(app)?;
        match call(&seam, Method::POST, &path, &[], Some(json!({}))).await {
            Ok(v) => results.push(json!({ "app": app, "ok": true, "status": v.pointer("/status/sync/status").unwrap_or(&Value::Null) })),
            Err(e) => results.push(json!({ "app": app, "ok": false, "error": e })),
        }
    }
    if json_out {
        println!("{}", serde_json::to_string_pretty(&json!({ "reconciled": results }))?);
    } else {
        let ok = results.iter().filter(|r| r.get("ok").and_then(Value::as_bool) == Some(true)).count();
        println!("nudged /v1/cd leader for {ok}/{} application(s)", apps.len());
    }
    Ok(())
}

/// `hanzo cd diff <app> [--json]` — inspect live vs desired manifest drift for a CD Application.
pub async fn diff(cfg: &mut Config, app: &str, json_out: bool) -> Result<()> {
    let path = diff_path(app)?;
    let seam = open(cfg).await?;
    let data = call(&seam, Method::GET, &path, &[], None)
        .await
        .map_err(|e| anyhow!("GET {path}: {e}"))?;
    if json_out || !data.is_string() {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else if let Some(text) = data.as_str() {
        println!("{text}");
    }
    Ok(())
}

// ── Rapid Deploy, Zero-Downtime Upgrade, Canary, and Unified CI/CD Gate ──────

pub(crate) async fn deploy_with_transport(
    transport: &dyn CdTransport,
    args: &DeployArgs,
    poll_interval: Duration,
) -> Result<DeployOutcome> {
    let app = validate_app_name(&args.name)?.to_string();
    let rev = args
        .revision
        .as_deref()
        .map(validate_revision)
        .transpose()?
        .map(str::to_string);

    let mut published = false;
    if let Some(ref manifest_path) = args.manifest {
        let text = std::fs::read_to_string(manifest_path)
            .with_context(|| format!("reading manifest {}", manifest_path.display()))?;
        let r_path = releases_path(&app)?;
        let body = json!({
            "application": app,
            "revision": rev.as_deref().unwrap_or("HEAD"),
            "manifest": text,
            "manifestSha256": cd_publish::sha256_hex(text.as_bytes()),
        });
        transport
            .request(Method::POST, &r_path, Some(body))
            .await
            .map_err(|e| anyhow!("POST {r_path}: {e}"))?;
        published = true;
    }

    let s_path = sync_path(&app)?;
    let sync_body = match rev.as_deref() {
        Some(r) => json!({ "revision": r }),
        None => json!({}),
    };
    transport
        .request(Method::POST, &s_path, Some(sync_body))
        .await
        .map_err(|e| anyhow!("POST {s_path}: {e}"))?;

    let should_wait = args.wait || args.auto_rollback;
    if !should_wait {
        return Ok(DeployOutcome {
            app,
            revision: rev,
            published,
            synced: true,
            healthy: false,
            rolled_back: false,
            status: "sync-requested".to_string(),
            error: None,
        });
    }

    match wait_for_app_healthy(transport, &app, Duration::from_secs(args.timeout), poll_interval).await {
        Ok(()) => Ok(DeployOutcome {
            app,
            revision: rev,
            published,
            synced: true,
            healthy: true,
            rolled_back: false,
            status: "healthy".to_string(),
            error: None,
        }),
        Err(wait_err) => {
            let mut rolled_back = false;
            if args.auto_rollback {
                let rb_path = rollback_path(&app)?;
                if transport
                    .request(Method::POST, &rb_path, Some(json!({})))
                    .await
                    .is_ok()
                {
                    rolled_back = true;
                }
            }
            Ok(DeployOutcome {
                app,
                revision: rev,
                published,
                synced: true,
                healthy: false,
                rolled_back,
                status: if rolled_back {
                    "rolled-back".to_string()
                } else {
                    "failed".to_string()
                },
                error: Some(format!(
                    "deploy health gate failed ({wait_err}){}",
                    if rolled_back {
                        " — automatic rollback triggered"
                    } else {
                        ""
                    }
                )),
            })
        }
    }
}

/// `hanzo cd upgrade` (and `hanzo universe upgrade`) — canary gate -> rollout -> health wait -> automatic rollback.
pub async fn upgrade(cfg: &mut Config, args: UpgradeArgs) -> Result<()> {
    let seam = open(cfg).await?;
    let transport = SeamTransport(&seam);
    let outcome = upgrade_with_transport(&transport, &args, Duration::from_secs(2)).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "upgrade {}: status={} healthy={} rolled_back={}",
            outcome.app, outcome.status, outcome.healthy, outcome.rolled_back
        );
    }
    if let Some(err) = outcome.error {
        bail!("{err}");
    }
    Ok(())
}

pub(crate) async fn upgrade_with_transport(
    transport: &dyn CdTransport,
    args: &UpgradeArgs,
    poll_interval: Duration,
) -> Result<DeployOutcome> {
    let app = validate_app_name(&args.app)?.to_string();
    let rev = args
        .revision
        .as_deref()
        .map(validate_revision)
        .transpose()?
        .map(str::to_string);

    // 1. Pre-rollout canary gate (fail fast before touching production).
    if args.canary || args.canary_url.is_some() {
        let canary_res = canary_with_transport(
            transport,
            &CanaryArgs {
                app: app.clone(),
                url: args.canary_url.clone(),
                timeout: 15,
                json: false,
            },
        )
        .await?;
        if !canary_res.ok {
            return Ok(DeployOutcome {
                app,
                revision: rev,
                published: false,
                synced: false,
                healthy: false,
                rolled_back: false,
                status: "canary-blocked".to_string(),
                error: Some(format!(
                    "pre-upgrade canary gate refused rollout: {}",
                    canary_res.detail
                )),
            });
        }
    }

    // 2. Capture previous healthy revision before rollout for explicit rollback target.
    let a_path = app_path(&app)?;
    let prev_rev = transport
        .request(Method::GET, &a_path, None)
        .await
        .ok()
        .and_then(|v| {
            v.pointer("/status/sync/revision")
                .or_else(|| v.get("revision"))
                .and_then(Value::as_str)
                .map(str::to_string)
        });

    // 3. Publish release artifact if `--image` was provided.
    let mut published = false;
    if let Some(ref img) = args.image {
        let r_path = releases_path(&app)?;
        let body = json!({
            "application": app,
            "image": img,
            "revision": rev.as_deref().unwrap_or("HEAD"),
        });
        transport
            .request(Method::POST, &r_path, Some(body))
            .await
            .map_err(|e| anyhow!("POST {r_path}: {e}"))?;
        published = true;
    }

    // 4. Trigger sync rollout.
    let s_path = sync_path(&app)?;
    let sync_body = match rev.as_deref() {
        Some(r) => json!({ "revision": r }),
        None => json!({}),
    };
    transport
        .request(Method::POST, &s_path, Some(sync_body))
        .await
        .map_err(|e| anyhow!("POST {s_path}: {e}"))?;

    // 5. Health wait + post-rollout canary + automatic rollback on first failure.
    let should_wait = args.wait || args.auto_rollback || args.canary;
    if !should_wait {
        return Ok(DeployOutcome {
            app,
            revision: rev,
            published,
            synced: true,
            healthy: false,
            rolled_back: false,
            status: "upgrade-requested".to_string(),
            error: None,
        });
    }

    let health_res = wait_for_app_healthy(
        transport,
        &app,
        Duration::from_secs(args.timeout),
        poll_interval,
    )
    .await;

    let post_canary_err = if health_res.is_ok() {
        if let Some(ref url) = args.canary_url {
            match probe_http_canary(url, Duration::from_secs(15)).await {
                Ok((code, _)) if (200..400).contains(&code) => None,
                Ok((code, _)) => Some(format!("post-upgrade canary probe returned HTTP {code}")),
                Err(e) => Some(format!("post-upgrade canary probe failed: {e}")),
            }
        } else {
            None
        }
    } else {
        None
    };

    if health_res.is_ok() && post_canary_err.is_none() {
        return Ok(DeployOutcome {
            app,
            revision: rev,
            published,
            synced: true,
            healthy: true,
            rolled_back: false,
            status: "upgraded".to_string(),
            error: None,
        });
    }

    let failure_msg = health_res
        .err()
        .map(|e| e.to_string())
        .or(post_canary_err)
        .unwrap_or_else(|| "upgrade health verification failed".to_string());

    let mut rolled_back = false;
    if args.auto_rollback {
        let rb_path = rollback_path(&app)?;
        let rb_body = match prev_rev.as_deref() {
            Some(r) if !r.is_empty() => json!({ "revision": r }),
            _ => json!({}),
        };
        if transport
            .request(Method::POST, &rb_path, Some(rb_body))
            .await
            .is_ok()
        {
            rolled_back = true;
        }
    }

    Ok(DeployOutcome {
        app,
        revision: rev,
        published,
        synced: true,
        healthy: false,
        rolled_back,
        status: if rolled_back {
            "rolled-back".to_string()
        } else {
            "failed".to_string()
        },
        error: Some(format!(
            "upgrade failed ({failure_msg}){}",
            if rolled_back {
                " — automatic rollback triggered"
            } else {
                ""
            }
        )),
    })
}

/// `hanzo cd canary` (and `hanzo universe canary`) — native canary HTTP probe + CD health/diff check.
pub async fn canary(cfg: &mut Config, args: CanaryArgs) -> Result<()> {
    let seam = open(cfg).await?;
    let transport = SeamTransport(&seam);
    let outcome = canary_with_transport(&transport, &args).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "canary {}: ok={} sync={} health={} drift={} ({})",
            outcome.app,
            outcome.ok,
            outcome.cd_sync,
            outcome.cd_health,
            outcome.has_drift,
            outcome.detail
        );
    }
    if !outcome.ok {
        bail!("canary gate failed for {}: {}", outcome.app, outcome.detail);
    }
    Ok(())
}

pub(crate) async fn canary_with_transport(
    transport: &dyn CdTransport,
    args: &CanaryArgs,
) -> Result<CanaryOutcome> {
    let app = validate_app_name(&args.app)?.to_string();
    let a_path = app_path(&app)?;
    let d_path = diff_path(&app)?;

    let state = transport
        .request(Method::GET, &a_path, None)
        .await
        .map_err(|e| anyhow!("GET {a_path}: {e}"))?;
    let (cd_sync, cd_health) = extract_sync_health(&state);

    let has_drift = match transport.request(Method::GET, &d_path, None).await {
        Ok(Value::String(s)) => !s.trim().is_empty(),
        Ok(Value::Object(m)) => m
            .get("drifted")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        _ => false,
    };

    let mut probe_status = None;
    let mut probe_latency_ms = None;
    let mut reasons = Vec::new();

    if !cd_health.eq_ignore_ascii_case("healthy") {
        reasons.push(format!("CD health is `{cd_health}` (want Healthy)"));
    }
    if cd_sync.eq_ignore_ascii_case("outofsync") {
        reasons.push("CD sync status is OutOfSync".to_string());
    }
    if has_drift {
        reasons.push("live vs desired manifest drift detected".to_string());
    }

    if let Some(ref url) = args.url {
        match probe_http_canary(url, Duration::from_secs(args.timeout)).await {
            Ok((code, ms)) => {
                probe_status = Some(code);
                probe_latency_ms = Some(ms);
                if !(200..400).contains(&code) {
                    reasons.push(format!("probe {url} returned HTTP {code}"));
                }
            }
            Err(e) => {
                probe_status = Some(0);
                reasons.push(format!("probe {url} error: {e}"));
            }
        }
    }

    let ok = reasons.is_empty();
    Ok(CanaryOutcome {
        app,
        ok,
        cd_sync,
        cd_health,
        has_drift,
        probe_url: args.url.clone(),
        probe_status,
        probe_latency_ms,
        detail: if ok {
            "healthy".to_string()
        } else {
            reasons.join("; ")
        },
    })
}

async fn probe_http_canary(url: &str, timeout: Duration) -> Result<(u16, u128)> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let started = Instant::now();
    let resp = client.get(url).send().await?;
    let status = resp.status().as_u16();
    let _ = resp.bytes().await?;
    Ok((status, started.elapsed().as_millis()))
}

fn extract_sync_health(v: &Value) -> (String, String) {
    let sync = v
        .pointer("/status/sync/status")
        .or_else(|| v.get("sync"))
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_string();
    let health = v
        .pointer("/status/health/status")
        .or_else(|| v.get("health"))
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_string();
    (sync, health)
}

async fn wait_for_app_healthy(
    transport: &dyn CdTransport,
    app: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<()> {
    let a_path = app_path(app)?;
    let deadline = Instant::now() + timeout;
    loop {
        let state = transport
            .request(Method::GET, &a_path, None)
            .await
            .map_err(|e| anyhow!("GET {a_path}: {e}"))?;
        let (sync, health) = extract_sync_health(&state);
        if sync.eq_ignore_ascii_case("synced") && health.eq_ignore_ascii_case("healthy") {
            return Ok(());
        }
        if health.eq_ignore_ascii_case("degraded") || health.eq_ignore_ascii_case("missing") {
            bail!("application `{app}` entered {health} state (sync={sync})");
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out after {}s waiting for `{app}` to become Synced+Healthy (last sync={sync}, health={health})",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(poll_interval).await;
    }
}

/// `hanzo cd gate` (and `hanzo universe gate`) — unified native Rust pre/post/netpol CI/CD gate.
pub async fn gate(args: GateArgs) -> Result<()> {
    let report = run_gate(&args).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== Hanzo CI/CD Gate ({:?}) ===", report.mode);
        for c in &report.checks {
            let status = if c.ok { "PASS" } else { "FAIL" };
            println!(
                "  {:<20} {:<4} errors={} warnings={} ({})",
                c.name, status, c.errors, c.warnings, c.detail
            );
        }
    }
    if !report.ok {
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|c| !c.ok)
            .map(|c| c.name.as_str())
            .collect();
        bail!("CI/CD gate failed: {}", failed.join(", "));
    }
    Ok(())
}

pub async fn run_gate(args: &GateArgs) -> Result<GateReport> {
    let mut checks = Vec::new();
    let run_pre = matches!(args.mode, GateMode::Pre | GateMode::All);
    let run_netpol = matches!(args.mode, GateMode::Netpol | GateMode::All);
    let run_post = matches!(args.mode, GateMode::Post | GateMode::All);

    if run_pre {
        let g = guard::scan_repo(&args.root, false)?;
        checks.push(GateCheckResult {
            name: "security-guard".to_string(),
            ok: g.passed,
            errors: g.errors,
            warnings: g.warnings,
            detail: format!("{} files scanned in {}ms", g.scanned_files, g.duration_ms),
        });

        let p = pin::verify_pins(&args.root, "charts/app/values", None, &[], true).await?;
        checks.push(GateCheckResult {
            name: "digest-pins".to_string(),
            ok: p.ok,
            errors: p.failed,
            warnings: 0,
            detail: format!("{} pins/lockfile entries verified", p.checked),
        });
    }

    if run_netpol {
        let np = guard::scan_netpol_isolation(&args.root)?;
        checks.push(GateCheckResult {
            name: "netpol-isolation".to_string(),
            ok: np.passed,
            errors: np.errors,
            warnings: np.warnings,
            detail: format!("{} files audited", np.scanned_files),
        });
    }

    if run_post {
        let h = health::check_probes(
            health::DEFAULT_PROBES,
            Duration::from_secs(args.timeout),
        )
        .await?;
        checks.push(GateCheckResult {
            name: "live-health".to_string(),
            ok: h.ok,
            errors: h.failed,
            warnings: 0,
            detail: format!("{}/{} surfaces healthy", h.passed, h.total),
        });
    }

    let ok = checks.iter().all(|c| c.ok);
    Ok(GateReport {
        mode: args.mode,
        ok,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct MockCdTransport {
        calls: Arc<Mutex<Vec<(String, String)>>>,
        app_states: Arc<Mutex<Vec<Value>>>,
    }

    impl MockCdTransport {
        fn new(states: Vec<Value>) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                app_states: Arc::new(Mutex::new(states)),
            }
        }
    }

    impl CdTransport for MockCdTransport {
        fn request<'a>(
            &'a self,
            method: Method,
            path: &'a str,
            _body: Option<Value>,
        ) -> Pin<Box<dyn Future<Output = std::result::Result<Value, String>> + Send + 'a>> {
            let calls = self.calls.clone();
            let states = self.app_states.clone();
            let m = format!("{method:?}");
            let p = path.to_string();
            Box::pin(async move {
                calls.lock().unwrap().push((m.clone(), p.clone()));
                if p.starts_with("/v1/platform/apps/") && p.ends_with("/diff") {
                    return Ok(json!({ "drifted": false }));
                }
                if m == "GET" && p.starts_with("/v1/cd/applications/") {
                    let mut q = states.lock().unwrap();
                    if q.len() > 1 {
                        return Ok(q.remove(0));
                    }
                    return Ok(q
                        .first()
                        .cloned()
                        .unwrap_or_else(|| json!({"status":{"sync":{"status":"Synced"},"health":{"status":"Healthy"}}})));
                }
                Ok(json!({ "ok": true }))
            })
        }
    }

    #[test]
    fn app_name_validation_matches_dns_1123() {
        for good in ["cloud", "universe-cd", "backup-lan", "site-my-app", "a", "a0"] {
            assert_eq!(validate_app_name(good).unwrap(), good);
        }
        for bad in ["", "-bad", "bad-", "Bad", "a/b", "../x", "a b", "a_b"] {
            assert!(validate_app_name(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn revision_validation_blocks_traversal() {
        assert_eq!(
            validate_revision("e8137ffb902c3df217864d251cb8cf2e8aff43a0").unwrap(),
            "e8137ffb902c3df217864d251cb8cf2e8aff43a0"
        );
        assert_eq!(validate_revision("3").unwrap(), "3");
        for bad in ["", "a/b", "..", "rev?x=1", "rev#1", "a b"] {
            assert!(validate_revision(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn paths_format_cleanly() {
        assert_eq!(
            sync_path("universe-cd").unwrap(),
            "/v1/cd/applications/universe-cd/sync"
        );
        assert_eq!(
            releases_path("cloud").unwrap(),
            "/v1/cd/applications/cloud/releases"
        );
        assert_eq!(
            adopt_path("cloud").unwrap(),
            "/v1/cd/applications/cloud/adopt"
        );
        assert_eq!(
            rollback_path("universe-cd").unwrap(),
            "/v1/cd/applications/universe-cd/rollback"
        );
        assert_eq!(
            diff_path("cloud").unwrap(),
            "/v1/platform/apps/cloud/diff"
        );
    }

    #[test]
    fn render_gitops_formats_sql_cd_plane_and_empty() {
        // Real SQL-backed GET /v1/cd empty plane must NOT claim "CD not installed".
        let empty = render_gitops_lines(&json!({ "applications": [] }));
        assert_eq!(empty, vec!["No Hanzo CD applications registered."]);

        // Legacy explicit uninstalled shape still handled cleanly.
        let uninstalled =
            render_gitops_lines(&json!({ "installed": false, "reason": "no CRD", "applications": [] }));
        assert_eq!(uninstalled, vec!["CD not installed: no CRD"]);

        // Real SQL-backed GET /v1/cd CDPlane rows.
        let rows = render_gitops_lines(&json!({
            "applications": [{
                "name": "cloud",
                "namespace": "hanzo",
                "release": 4,
                "sync": "Synced",
                "health": "Healthy",
                "checkedAt": "2026-12-28T17:00:00Z",
                "probe": ["https://api.hanzo.ai/health"],
                "releases": []
            }]
        }));
        assert_eq!(rows.len(), 2);
        assert!(rows[0].contains("NAME") && rows[0].contains("NAMESPACE") && rows[0].contains("RELEASE"));
        assert!(rows[1].contains("cloud") && rows[1].contains("hanzo") && rows[1].contains("r4") && rows[1].contains("Synced"));
    }

    #[test]
    fn render_releases_formats_history() {
        let rows = render_releases_lines(&json!({
            "name": "cloud",
            "releases": [{
                "number": 2,
                "state": "live",
                "current": true,
                "author": "z",
                "commit": "44cefd58b9abcdef",
                "createdAt": "2026-12-28T17:00:00Z",
                "note": "deploy (image)"
            }]
        }));
        assert_eq!(rows.len(), 2);
        assert!(rows[0].contains("RELEASE") && rows[0].contains("STATE"));
        assert!(rows[1].contains("r2") && rows[1].contains("live") && rows[1].contains('*') && rows[1].contains("44cefd58b"));
    }

    #[test]
    fn build_deploy_payload_handles_image_and_fn_and_rejects_bad_kind() {
        let img = build_deploy_payload(&DeployArgs {
            name: "api".into(),
            kind: Some("image".into()),
            image: Some("ghcr.io/acme/api:v1".into()),
            port: Some(8080),
            replicas: Some(2),
            hosts: vec!["api.acme.dev".into()],
            env: vec!["LOG_LEVEL=info".into()],
            project: Some("web".into()),
            probes: vec!["https://api.acme.dev/health".into()],
            note: Some("release v1".into()),
            commit: Some("deadbeef".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(img["app"], "api");
        assert_eq!(img["kind"], "image");
        assert_eq!(img["image"]["image"], "ghcr.io/acme/api:v1");
        assert_eq!(img["image"]["port"], 8080);
        assert_eq!(img["image"]["env"][0]["name"], "LOG_LEVEL");

        let fn_doc = build_deploy_payload(&DeployArgs {
            name: "hello".into(),
            kind: Some("fn".into()),
            image: Some("ghcr.io/acme/hello:v1".into()),
            port: Some(8080),
            min_scale: Some(1),
            max_scale: Some(5),
            runtime: Some("go".into()),
            handler: Some("Handle".into()),
            route: Some("/v1/functions/hello/invoke".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(fn_doc["kind"], "fn");
        assert_eq!(fn_doc["fn"]["handler"], "Handle");

        assert!(build_deploy_payload(&DeployArgs {
            name: "bad".into(),
            kind: Some("nomad".into()),
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn parse_object_ref_validates_triple() {
        let obj = parse_object_ref("apps/v1:Deployment:cloud").unwrap();
        assert_eq!(obj["apiVersion"], "apps/v1");
        assert_eq!(obj["kind"], "Deployment");
        assert_eq!(obj["name"], "cloud");
        assert!(parse_object_ref("bad").is_err());
        assert!(parse_object_ref("apps/v1:Deployment:Bad_Name").is_err());
    }

    #[tokio::test]
    async fn deploy_auto_rollback_triggers_on_degraded_health() {
        let mock = MockCdTransport::new(vec![json!({
            "status": {
                "sync": { "status": "Synced", "revision": "abc1234" },
                "health": { "status": "Degraded" }
            }
        })]);
        let args = DeployArgs {
            name: "cloud".to_string(),
            revision: Some("abc1234".to_string()),
            wait: true,
            timeout: 5,
            auto_rollback: true,
            ..Default::default()
        };
        let out = deploy_with_transport(&mock, &args, Duration::from_millis(10))
            .await
            .unwrap();
        assert!(!out.healthy);
        assert!(out.rolled_back);
        assert_eq!(out.status, "rolled-back");
        assert!(out.error.is_some());
        let calls = mock.calls.lock().unwrap();
        assert!(calls
            .iter()
            .any(|(m, p)| m == "POST" && p == "/v1/cd/applications/cloud/sync"));
        assert!(calls
            .iter()
            .any(|(m, p)| m == "POST" && p == "/v1/cd/applications/cloud/rollback"));
    }

    #[tokio::test]
    async fn upgrade_canary_blocks_unhealthy_before_rollout_and_rolls_back_on_failure() {
        // Case 1: Canary fails before rollout -> sync is NEVER called.
        let unhealthy_canary = MockCdTransport::new(vec![json!({
            "status": {
                "sync": { "status": "Synced" },
                "health": { "status": "Degraded" }
            }
        })]);
        let args = UpgradeArgs {
            app: "iam".to_string(),
            image: Some("oci.hanzo.ai/hanzoai/iam:v1.20.0".to_string()),
            revision: None,
            canary: true,
            canary_url: None,
            wait: true,
            timeout: 5,
            auto_rollback: true,
            json: false,
        };
        let out = upgrade_with_transport(&unhealthy_canary, &args, Duration::from_millis(10))
            .await
            .unwrap();
        assert_eq!(out.status, "canary-blocked");
        assert!(!out.synced);
        assert!(unhealthy_canary
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|(_, p)| !p.ends_with("/sync")));

        // Case 2: Canary passes -> rollout degrades -> auto-rollback fires.
        let degrades_after = MockCdTransport::new(vec![
            // Pre-canary GET
            json!({"status":{"sync":{"status":"Synced","revision":"oldrev"},"health":{"status":"Healthy"}}}),
            // Capture prev revision GET
            json!({"status":{"sync":{"status":"Synced","revision":"oldrev"},"health":{"status":"Healthy"}}}),
            // Wait loop GET -> Degraded!
            json!({"status":{"sync":{"status":"Synced","revision":"newrev"},"health":{"status":"Degraded"}}}),
        ]);
        let out2 = upgrade_with_transport(&degrades_after, &args, Duration::from_millis(10))
            .await
            .unwrap();
        assert_eq!(out2.status, "rolled-back");
        assert!(out2.rolled_back);
        assert!(degrades_after
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, p)| m == "POST" && p == "/v1/cd/applications/iam/rollback"));
    }

    #[tokio::test]
    async fn gate_pre_and_netpol_modes_validate_clean_and_dirty_repos() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("charts/app/values/hanzo")).unwrap();
        std::fs::write(
            dir.path().join("charts/app/values/hanzo/cloud.yaml"),
            "image:\n  repository: oci.hanzo.ai/hanzo-inc/cloud\n  tag: v1.0.0\n  digest: sha256:e988d4b5d226f4ffceeb23a20d7e1666422af79ec9378dedc76146e96f7cb4b4\n",
        )
        .unwrap();

        let clean = run_gate(&GateArgs {
            root: dir.path().to_path_buf(),
            mode: GateMode::Pre,
            timeout: 5,
            json: false,
        })
        .await
        .unwrap();
        assert!(clean.ok, "clean repo must pass pre gate: {:?}", clean.checks);

        std::fs::write(
            dir.path().join("charts/app/values/hanzo/bad.yaml"),
            "hostNetwork: true\nprivileged: true\n",
        )
        .unwrap();
        let dirty_np = run_gate(&GateArgs {
            root: dir.path().to_path_buf(),
            mode: GateMode::Netpol,
            timeout: 5,
            json: false,
        })
        .await
        .unwrap();
        assert!(!dirty_np.ok);
    }
}
