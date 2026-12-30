//! Local `hanzod` AI engine lifecycle control: `status`, `load`, `unload`, `swap`.
//!
//! Resolves the active `hanzod` ZAP socket across both `~/.hanzo/node/hanzod.zap.sock`
//! and `~/.hanzo/hanzod.zap.sock` (plus legacy XDG data dir), and falls back cleanly
//! to local HTTP (`http://<host::http_addr()>`, default `http://127.0.0.1:3690`) when
//! the Unix socket is absent.

use anyhow::{anyhow, bail, Context, Result};
use hanzo_client::Method;
use serde_json::{json, Value};
#[cfg(any(unix, test))]
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::Config;

const SOCKET_FILE: &str = "hanzod.zap.sock";

/// What `hanzo model swap` asks hanzod for.
pub struct Swap {
    pub version: Option<String>,
    pub checkpoint: Option<String>,
    pub sha256: Option<String>,
    pub drain: Option<u64>,
    pub wait_memory: Option<u64>,
}

impl Swap {
    /// The body of `POST /v1/ai/swap`: only what was asked for.
    pub(crate) fn body(&self) -> Result<Value> {
        if self.version.is_none() && self.checkpoint.is_none() {
            bail!("name what to swap to: --version, --checkpoint, or both");
        }
        let mut body = serde_json::Map::new();
        if let Some(v) = &self.version {
            body.insert("version".into(), json!(v));
        }
        if let Some(c) = &self.checkpoint {
            // hanzod resolves nothing relative to its own directory.
            let abs = std::path::absolute(c).with_context(|| format!("--checkpoint {c}"))?;
            body.insert("checkpoint".into(), json!(abs));
        }
        if let Some(s) = &self.sha256 {
            body.insert("sha256".into(), json!(s));
        }
        if let Some(n) = self.drain {
            body.insert("drain_secs".into(), json!(n));
        }
        if let Some(n) = self.wait_memory {
            body.insert("admit_secs".into(), json!(n));
        }
        Ok(Value::Object(body))
    }

    /// How long the call may take: the drain, the memory wait, and a start that can take
    /// minutes, twice over for a swap that has to put the old engine back.
    pub(crate) fn limit(&self) -> Duration {
        let start = Duration::from_secs(900);
        let held = Duration::from_secs(self.drain.unwrap_or(900) + self.wait_memory.unwrap_or(0));
        (held + start) * 2
    }
}

/// Candidate `hanzod.zap.sock` locations ordered by precedence:
/// 1. `~/.hanzo/node/hanzod.zap.sock` (or `$HANZO_DATA_DIR/hanzod.zap.sock`)
/// 2. `~/.hanzo/hanzod.zap.sock` (root binding used on macOS / `ra` daemons)
/// 3. Legacy XDG data directories (`~/.local/share/hanzo/hanzod.zap.sock`)
#[cfg(any(unix, test))]
pub(crate) fn resolve_hanzod_socket_in(
    node_dir: &Path,
    hanzo_home: &Path,
    legacy_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let mut candidates = vec![node_dir.join(SOCKET_FILE)];
    let root_sock = hanzo_home.join(SOCKET_FILE);
    if !candidates.contains(&root_sock) {
        candidates.push(root_sock);
    }
    for dir in legacy_dirs {
        let cand = dir.join(SOCKET_FILE);
        if !candidates.contains(&cand) {
            candidates.push(cand);
        }
    }

    #[cfg(unix)]
    {
        // Prefer an actively listening Unix socket when multiple files exist
        // (e.g. a stale file in `~/.hanzo/node/` while live `hanzod` binds `~/.hanzo/`).
        for cand in &candidates {
            if std::fs::symlink_metadata(cand).is_ok()
                && std::os::unix::net::UnixStream::connect(cand).is_ok()
            {
                return Some(cand.clone());
            }
        }
    }

    candidates
        .into_iter()
        .find(|p| std::fs::symlink_metadata(p).is_ok())
}

#[cfg(any(unix, test))]
fn active_hanzod_socket() -> Option<PathBuf> {
    let node_dir = crate::paths::node_dir_path();
    let home = crate::paths::hanzo_home();
    let legacy = if crate::paths::is_custom_home() || crate::paths::is_custom_data_dir() {
        Vec::new()
    } else {
        crate::paths::legacy_data_dirs()
    };
    resolve_hanzod_socket_in(&node_dir, &home, &legacy)
}

/// Send one request to `hanzod`'s local loopback HTTP listener (default `http://127.0.0.1:3690`).
pub(crate) async fn hanzod_http_call(
    base_url: &str,
    method: &Method,
    path: &str,
    token: &str,
    body: Option<&Value>,
    limit: Duration,
) -> Result<(u16, Value)> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(limit)
        .build()
        .context("initializing loopback hanzod HTTP client")?;
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .context("invalid HTTP method for hanzod fallback")?;
    let mut req = client.request(req_method, &url);
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("calling hanzod HTTP fallback at {url}"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let parsed = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }))
    };
    Ok((status, parsed))
}

/// One call to this machine's `hanzod`: prefers the active Unix ZAP socket
/// (`~/.hanzo/node/hanzod.zap.sock` or `~/.hanzo/hanzod.zap.sock`), and falls
/// back to local loopback HTTP (`http://<host::http_addr()>`, default `:3690`)
/// if no live socket is present.
async fn hanzod(
    cfg: &mut Config,
    method: Method,
    path: &str,
    body: Option<Value>,
    limit: Duration,
) -> Result<(u16, Value)> {
    let token = crate::commands::daemon::bearer(cfg)
        .await
        .unwrap_or_default();

    #[cfg(unix)]
    if let Some(sock) = active_hanzod_socket() {
        let sent = crate::zap::send(&sock, &method, path, &token, body.as_ref());
        match tokio::time::timeout(limit, sent).await {
            Ok(Ok(reply)) => return Ok((reply.status, reply.body)),
            Ok(Err(_)) => {
                // Socket may be stale; fall through to loopback `:3690` HTTP fallback.
            }
            Err(_) => {
                bail!("hanzod did not answer {path} within {}s", limit.as_secs());
            }
        }
    }

    let addr = crate::commands::host::http_addr();
    let base_url = format!("http://{addr}");
    hanzod_http_call(&base_url, &method, path, &token, body.as_ref(), limit)
        .await
        .map_err(|http_err| {
            let primary = crate::paths::node_dir_path().join(SOCKET_FILE);
            let root = crate::paths::hanzo_home().join(SOCKET_FILE);
            anyhow!(
                "hanzod is not running (checked {}, {}, and {base_url}: {http_err}); start it with `hanzo cloud up`",
                primary.display(),
                root.display()
            )
        })
}

/// The error of a non-2xx answer, as the daemon said it.
fn refusal(path: &str, status: u16, body: &Value) -> anyhow::Error {
    let why = body
        .get("error")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| body.to_string());
    let state = body
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("refused");
    anyhow!("{path} {state} ({status}): {why}")
}

/// `hanzo model status` — the engine this machine's hanzod runs.
pub async fn status(cfg: &mut Config, json_out: bool) -> Result<()> {
    let limit = Duration::from_secs(30);
    let (code, status) = hanzod(cfg, Method::GET, "/v1/ai/status", None, limit).await?;
    if code != 200 {
        return Err(refusal("/v1/ai/status", code, &status));
    }
    let identity = match hanzod(cfg, Method::GET, "/v1/ai/identity", None, limit).await {
        Ok((200, v)) => v,
        _ => Value::Null,
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "status": status, "identity": identity }))?
        );
        return Ok(());
    }
    print!("{}", render_status(&status, &identity));
    Ok(())
}

pub(crate) fn render_status(status: &Value, identity: &Value) -> String {
    let text = |v: &Value, p: &str| {
        v.pointer(p)
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string()
    };
    let mut out = String::new();
    let running = status["engine_running"].as_bool().unwrap_or(false);
    let model = text(status, "/active_model");
    out.push_str(&format!(
        "engine   {}   {}   generation {}\n",
        if running { "running" } else { "stopped" },
        model,
        status["generation"].as_u64().unwrap_or(0),
    ));
    out.push_str(&format!("binary   {}\n", text(status, "/lease/bin")));
    if let Some(cfg) = status
        .pointer("/lease/config_file")
        .and_then(Value::as_str)
    {
        out.push_str(&format!("config   {cfg}\n"));
    }
    if identity.is_object() {
        out.push_str(&format!(
            "weights  {}\n",
            text(identity, "/base_model_sha256")
        ));
        if let Some(b) = identity.get("binary_sha256").and_then(Value::as_str) {
            out.push_str(&format!("build    {b}\n"));
        }
    }
    let lease = &status["lease"];
    match lease.get("holder").filter(|h| h.is_object()) {
        Some(h) => out.push_str(&format!(
            "lease    {} by {} ({}), {} waiting\n",
            text(h, "/what"),
            text(h, "/who"),
            text(h, "/phase"),
            lease["waiting"].as_u64().unwrap_or(0),
        )),
        None => out.push_str("lease    free\n"),
    }
    out.push_str(&format!(
        "serving  {} request(s){}\n",
        lease["serving"].as_u64().unwrap_or(0),
        if lease["closed"].as_bool().unwrap_or(false) {
            ", admitting none"
        } else {
            ""
        },
    ));
    if let Some(last) = lease.get("last_swap").filter(|l| l.is_object()) {
        out.push_str(&format!("last     {}\n", last));
    }
    out
}

/// `hanzo model load [MODEL]`
pub async fn load(cfg: &mut Config, model: Option<String>) -> Result<()> {
    let body = model.map(|m| json!({ "model": m }));
    let (code, reply) =
        hanzod(cfg, Method::POST, "/v1/ai/load", body, Duration::from_secs(1800)).await?;
    if code != 200 {
        return Err(refusal("/v1/ai/load", code, &reply));
    }
    println!(
        "loaded {} on :{}",
        reply["model"].as_str().unwrap_or("-"),
        reply["port"].as_u64().unwrap_or(0)
    );
    Ok(())
}

/// `hanzo model unload`
pub async fn unload(cfg: &mut Config) -> Result<()> {
    let (code, reply) =
        hanzod(cfg, Method::POST, "/v1/ai/unload", None, Duration::from_secs(120)).await?;
    if code != 200 {
        return Err(refusal("/v1/ai/unload", code, &reply));
    }
    println!("unloaded");
    Ok(())
}

/// `hanzo model swap` — drain, stop, start, verify, release; hanzod puts the old engine back
/// when the new one does not come up as asked.
pub async fn swap(cfg: &mut Config, swap: Swap) -> Result<()> {
    let body = swap.body()?;
    let (code, reply) =
        hanzod(cfg, Method::POST, "/v1/ai/swap", Some(body), swap.limit()).await?;
    if code != 200 {
        return Err(refusal("/v1/ai/swap", code, &reply));
    }
    let sha = |side: &str| {
        reply
            .pointer(&format!("/{side}/base_model_sha256"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string()
    };
    let version = |side: &str| {
        reply
            .pointer(&format!("/{side}/engine_version"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string()
    };
    println!("swapped   engine {} -> {}", version("from"), version("to"));
    println!("before    {}", sha("from"));
    println!("after     {}", sha("to"));
    Ok(())
}
