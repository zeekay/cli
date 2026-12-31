//! `hanzo factory` — the Hanzo Factory (git.hanzo.ai) as one noun: its runners,
//! its queue, its runs, and the images it builds.
//!
//! Every verb is a route cloud already serves, sent as the person signed in
//! (`product::Seam`): no token to paste, no org to name, no host to configure.
//!
//! | verb     | routes                                                  |
//! |----------|---------------------------------------------------------|
//! | `status` | `GET /v1/git/runners`, `GET /v1/ci/runs`                |
//! | `runs`   | `GET /v1/ci/runs`                                       |
//! | `cancel` | `POST /v1/git/runs/{id}/cancel`                         |
//! | `rerun`  | `POST /v1/git/runs/{id}/rerun`                          |
//! | `build`  | `POST /v1/build`, then `GET /v1/build/{id}` to its end  |
//! | `watch`  | `GET /v1/build/{id}` until the accepted build finishes |
//!
//! `status` is a view, and its law is the one `hanzo status` keeps: what is
//! broken leads, and a surface that did not answer is UNAVAILABLE, never zero. A
//! pool with jobs queued and no runner online is named before anything else, and
//! a Factory instance that could not be read says so instead of reporting no runners.

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use colored::*;
use hanzo_client::{Method, Reply};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::commands::product::{envelope_error, Seam};
use crate::commands::status::{opened, reason};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

const RUNNERS_ROUTE: &str = "/v1/git/runners";
const RUNS_ROUTE: &str = "/v1/ci/runs";
const BUILD_ROUTE: &str = "/v1/build";

/// How often a build is asked how it is doing.
const POLL: Duration = Duration::from_secs(3);

#[derive(Subcommand)]
pub enum FactoryCommands {
    /// Runners, the queue, and the latest run of each repository
    Status {
        /// Print the composed document as JSON
        #[arg(long)]
        json: bool,
    },
    /// Recent runs, newest first
    Runs {
        /// Only this repository, owner/name
        #[arg(long)]
        repo: Option<String>,
        /// How many runs to show
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Print the runs as JSON
        #[arg(long)]
        json: bool,
    },
    /// Resume tracking an accepted image build without submitting another build
    Watch {
        /// Build job ID printed by factory build
        id: String,
        /// Print the finished build as JSON
        #[arg(long)]
        json: bool,
    },
    /// Stop a run that has not finished
    Cancel {
        /// The repository, owner/name
        repo: String,
        /// The run's id
        run: u64,
        /// Print the run as JSON
        #[arg(long)]
        json: bool,
    },
    /// Start a finished run again
    Rerun {
        /// The repository, owner/name
        repo: String,
        /// The run's id
        run: u64,
        /// Print the run as JSON
        #[arg(long)]
        json: bool,
    },
    /// Build the checked-out commit on the Factory's runners and print the image digest
    Build {
        /// A checkout of the repository to build; its commit must be pushed
        #[arg(default_value = ".")]
        context: PathBuf,
        /// The Dockerfile [default: Dockerfile]
        #[arg(short, long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// The image to push, registry/repository:tag
        #[arg(short = 't', long = "tag", value_name = "REF")]
        tag: String,
        /// Target platform such as linux/amd64. Multiple platforms require a supported Factory lane.
        #[arg(long, value_delimiter = ',')]
        platform: Vec<String>,
        /// Print the finished build as JSON
        #[arg(long)]
        json: bool,
    },
}

pub async fn run(cmd: FactoryCommands, cfg: &mut Config) -> Result<()> {
    match cmd {
        FactoryCommands::Watch { id, json } => {
            validate_build_id(&id)?;
            watch(&open(cfg).await?, &id, None, json).await
        }
        FactoryCommands::Status { json } => status(cfg, json).await,
        FactoryCommands::Runs { repo, limit, json } => {
            runs(cfg, repo.as_deref(), limit, json).await
        }
        FactoryCommands::Cancel { repo, run, json } => act(cfg, "cancel", &repo, run, json).await,
        FactoryCommands::Rerun { repo, run, json } => act(cfg, "rerun", &repo, run, json).await,
        FactoryCommands::Build {
            context,
            file,
            tag,
            platform,
            json,
        } => build(cfg, &context, file.as_deref(), &tag, &platform, json).await,
    }
}

/// The seam as the person signed in, or as the run's own identity inside one.
async fn open(cfg: &mut Config) -> Result<Seam> {
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND)
        .await
        .map_err(|e| anyhow!(opened(&e)))?;
    if seam.token.is_empty() {
        bail!("{}", crate::commands::status::SIGNED_OUT);
    }
    Ok(seam)
}

fn transient(status: u16) -> bool {
    matches!(status, 408 | 502 | 503 | 504)
}

/// One answer, or why there is none: the status and the server's own words.
async fn get(seam: &Seam, path: &str, query: &[String]) -> std::result::Result<Value, String> {
    // Only reads can be replayed. A lost POST response may already have queued work.
    let mut retries = 0;
    let Reply { status, body } = loop {
        let response = tokio::time::timeout(
            Duration::from_secs(20),
            seam.send(Method::GET, path, query, None),
        )
        .await;
        let failure = match response {
            Ok(Ok(reply)) if !transient(reply.status) || retries == 2 => break reply,
            Ok(Ok(reply)) => format!("HTTP {}", reply.status),
            Ok(Err(e)) => format!("{e:#}"),
            Err(_) => "request timed out".into(),
        };
        if retries == 2 {
            return Err(failure);
        }
        retries += 1;
        eprintln!("Factory GET {path} failed ({failure}). Retrying {retries}/2");
        tokio::time::sleep(Duration::from_millis(500 * retries)).await;
    };
    if !(200..300).contains(&status) {
        return Err(reason(status, &body));
    }
    match envelope_error(&body) {
        Some(msg) => Err(msg),
        None => Ok(body),
    }
}

// ---- status -----------------------------------------------------------------
// Retain enough information to identify a stale answer without printing upstream
// response bodies, which may include internal routing or authentication details.
fn snapshot(body: &Value) -> Value {
    let p = payload(body);
    let err = p["sourceErr"].as_str().unwrap_or("");
    let stale = p["stale"].as_bool().unwrap_or(false) || !err.is_empty();
    json!({"stale": stale, "fetchedAt": p["fetchedAt"],
        "refreshError": if err.is_empty(){None} else if err.contains("401 Unauthorized"){Some("Factory authentication failed (401)")}else{Some("Factory refresh failed")}})
}

fn warn_stale(meta: &Value) {
    if meta["stale"] == true {
        eprintln!(
            "Warning: cached runs from {}. {}. Newer runs may be missing.",
            meta["fetchedAt"].as_str().unwrap_or("an unknown time"),
            meta["refreshError"].as_str().unwrap_or("Refresh pending")
        );
    }
}

pub(crate) async fn status(cfg: &mut Config, json: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let (runners, runs) = tokio::join!(get(&seam, RUNNERS_ROUTE, &[]), get(&seam, RUNS_ROUTE, &[]));
    let meta = runs.as_ref().ok().map(snapshot);
    let mut doc = compose(runners.and_then(|b| pools(&b)), runs.and_then(|b| rows(&b)));
    if let Some(meta) = meta {
        warn_stale(&meta);
        doc["runSnapshot"] = meta;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        for line in render(&doc) {
            println!("{line}");
        }
    }
    Ok(())
}

/// The payload of an answer: the `/v1` envelope's `data` when it is an object,
/// else the answer itself. `/v1/git/runners` carries its own `data` list.
fn payload(body: &Value) -> &Value {
    match body.get("data") {
        Some(d) if d.is_object() => d,
        _ => body,
    }
}

/// What Factory's runners answered: each pool, and a fault when Factory
/// could not be read.
fn pools(body: &Value) -> std::result::Result<Value, String> {
    let p = payload(body);
    let list = p
        .get("pools")
        .and_then(Value::as_array)
        .ok_or("unreadable — the answer carried no `pools` list")?;
    let pools: Vec<Value> = list
        .iter()
        .map(|r| {
            let n = |k: &str| r.get(k).and_then(Value::as_i64).unwrap_or(0);
            json!({
                "pool": r.get("pool").and_then(Value::as_str).unwrap_or(""),
                "runners": n("runners"),
                "online": n("online"),
                "busy": n("busy"),
                "queued": n("queued"),
                // Legacy JSON flag for a queue without an online runner.
                // On-demand workers may still be starting.
                "dead": n("queued") > 0 && n("online") == 0,
            })
        })
        .collect();
    let fault = p
        .get("fault")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    Ok(json!({ "pools": pools, "fault": fault }))
}

/// The runs an answer carried.
fn rows(body: &Value) -> std::result::Result<Value, String> {
    payload(body)
        .get("runs")
        .filter(|r| r.is_array())
        .cloned()
        .ok_or_else(|| "unreadable — the answer carried no `runs` list".to_string())
}

/// `org/repo` of a run row.
fn repo_of(run: &Value) -> String {
    let s = |k: &str| run.get(k).and_then(Value::as_str).unwrap_or("");
    format!("{}/{}", s("org"), s("repo"))
}

/// How a run ended, or where it is: its conclusion once finished, its status before.
fn verdict_of(run: &Value) -> &str {
    let s = |k: &str| run.get(k).and_then(Value::as_str).unwrap_or("");
    match (s("status"), s("conclusion")) {
        ("completed", c) if !c.is_empty() => c,
        ("", c) if !c.is_empty() => c,
        (st, _) if !st.is_empty() => st,
        _ => "unknown",
    }
}

// Start times are unset for queued runs and can be out of order after a long wait.
fn stamp(r: &Value) -> (i64, &str) {
    (
        r["id"].as_i64().unwrap_or(0),
        r["startedAt"].as_str().unwrap_or(""),
    )
}

/// The newest run of each repository, broken ones first.
fn latest(runs: &[Value]) -> Vec<Value> {
    let mut index: std::collections::HashMap<(&str, &str), usize> =
        std::collections::HashMap::with_capacity(runs.len().min(64));
    let mut newest: Vec<&Value> = Vec::new();
    for r in runs {
        let key = (
            r.get("org").and_then(Value::as_str).unwrap_or(""),
            r.get("repo").and_then(Value::as_str).unwrap_or(""),
        );
        match index.get(&key).copied() {
            Some(pos) => {
                if stamp(r) > stamp(newest[pos]) {
                    newest[pos] = r;
                }
            }
            None => {
                index.insert(key, newest.len());
                newest.push(r);
            }
        }
    }
    let rank = |r: &Value| match verdict_of(r) {
        "failure" | "cancelled" | "timed_out" | "error" => 0,
        "queued" | "waiting" | "in_progress" | "running" => 1,
        _ => 2,
    };
    newest.sort_by_key(|r| rank(r));
    newest.into_iter().cloned().collect()
}

/// The page: each surface's answer or why it has none. Never a zero for a
/// surface that did not answer.
fn compose(
    runners: std::result::Result<Value, String>,
    runs: std::result::Result<Value, String>,
) -> Value {
    let runners = match runners {
        Ok(v) => {
            let queued: i64 = v["pools"]
                .as_array()
                .map_or(0, |p| p.iter().filter_map(|r| r["queued"].as_i64()).sum());
            json!({ "pools": v["pools"], "queued": queued, "fault": v["fault"] })
        }
        Err(why) => json!({ "unavailable": why }),
    };
    let repos = match runs {
        Ok(v) => json!(latest(v.as_array().map_or(&[][..], Vec::as_slice))),
        Err(why) => json!({ "unavailable": why }),
    };
    json!({ "runners": runners, "repos": repos })
}

fn render(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let r = &doc["runners"];
    out.push("runners".bold().to_string());
    if let Some(why) = r["unavailable"].as_str() {
        out.push(format!("  {} ({why})", "unavailable".yellow()));
    } else {
        let pools = r["pools"].as_array().map_or(&[][..], Vec::as_slice);
        if let Some(fault) = r["fault"].as_str() {
            out.push(format!(
                "  {} ({fault})",
                "Factory runners unreadable".yellow()
            ));
        } else if pools.is_empty() {
            out.push("  none registered, nothing queued".to_string());
        }
        // Show queues without an online runner first.
        let mut sorted: Vec<&Value> = pools.iter().collect();
        sorted.sort_by_key(|p| !p["dead"].as_bool().unwrap_or(false));
        for p in sorted {
            let n = |k: &str| p[k].as_i64().unwrap_or(0);
            let line = format!(
                "{:<36} {} online, {} busy, {} queued, {} registered",
                p["pool"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("(unlabelled)"),
                n("online"),
                n("busy"),
                n("queued"),
                n("runners")
            );
            if p["dead"].as_bool().unwrap_or(false) {
                out.push(format!("  {} {line} — awaiting runner", "•".yellow()));
            } else {
                out.push(format!("  {line}"));
            }
        }
        if r["fault"].is_null() {
            out.push(format!(
                "  queue: {} waiting",
                r["queued"].as_i64().unwrap_or(0)
            ));
        }
    }
    out.push(String::new());
    out.push("latest run of each repository".bold().to_string());
    match doc["repos"].as_array() {
        None => out.push(format!(
            "  {} ({})",
            "unavailable".yellow(),
            doc["repos"]["unavailable"].as_str().unwrap_or("unreadable")
        )),
        Some(rows) if rows.is_empty() => out.push("  none reported".to_string()),
        Some(rows) => {
            for run in rows {
                out.push(format!("  {}", run_line(run)));
            }
        }
    }
    out
}

/// One run on one line: how it ended, whose, which commit, when.
fn run_line(run: &Value) -> String {
    let s = |k: &str| run.get(k).and_then(Value::as_str).unwrap_or("");
    let verdict = verdict_of(run);
    let shown = match verdict {
        "success" => verdict.green().to_string(),
        "failure" | "cancelled" | "timed_out" | "error" => verdict.red().to_string(),
        _ => verdict.yellow().to_string(),
    };
    let sha: String = s("sha").chars().take(7).collect();
    let when = if s("endedAt").is_empty() || s("endedAt").starts_with("0001-") {
        s("startedAt")
    } else {
        s("endedAt")
    };
    let when = if when.is_empty() || when.starts_with("0001-") {
        if matches!(verdict, "queued" | "waiting") {
            "awaiting runner"
        } else {
            "—"
        }
    } else {
        when
    };
    format!(
        "{:<32} {:<11} #{:<7} {:<10} {:<8} {}  {}",
        repo_of(run),
        shown,
        run.get("id").and_then(Value::as_i64).unwrap_or(0),
        s("branch"),
        sha,
        when.get(..16).unwrap_or(when).replace('T', " "),
        format_args!("{}  {}", s("workflow"), s("title"))
    )
}

// ---- runs -------------------------------------------------------------------

async fn runs(cfg: &mut Config, repo: Option<&str>, limit: usize, json: bool) -> Result<()> {
    let repo = repo.map(owner_name).transpose()?;
    let seam = open(cfg).await?;
    let mut query = vec![format!("limit={}", limit.clamp(20, 200))];
    if let Some((owner, name)) = &repo {
        query.push(format!("repo={owner}/{name}"));
    }
    let body = get(&seam, RUNS_ROUTE, &query)
        .await
        .map_err(|e| anyhow!("{RUNS_ROUTE}: {e}"))?;
    let mut list = rows(&body)
        .map_err(|e| anyhow!("{RUNS_ROUTE}: {e}"))?
        .as_array()
        .cloned()
        .unwrap_or_default();
    if let Some((owner, name)) = &repo {
        list.retain(|r| {
            r.get("org").and_then(Value::as_str).unwrap_or("") == owner.as_str()
                && r.get("repo").and_then(Value::as_str).unwrap_or("") == name.as_str()
        });
    }
    list.sort_by(|a, b| stamp(b).cmp(&stamp(a)));
    list.truncate(limit);
    let meta = snapshot(&body);
    warn_stale(&meta);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "runs": list, "runSnapshot": meta }))?
        );
    } else if list.is_empty() {
        println!("no runs");
    } else {
        for run in &list {
            println!("{}", run_line(run));
        }
    }
    Ok(())
}

// ---- cancel, rerun ----------------------------------------------------------

/// `owner/name` split into its two segments, or why it is not one.
fn owner_name(repo: &str) -> Result<(String, String)> {
    match repo.split_once('/') {
        Some((o, n))
            if !o.is_empty()
                && !n.is_empty()
                && !n.contains('/')
                && !repo.chars().any(char::is_whitespace)
                && o != ".."
                && n != ".." =>
        {
            Ok((o.to_string(), n.trim_end_matches(".git").to_string()))
        }
        _ => bail!("a repository is owner/name, got `{repo}`"),
    }
}

pub(crate) async fn act(
    cfg: &mut Config,
    verb: &str,
    repo: &str,
    run: u64,
    json: bool,
) -> Result<()> {
    let (owner, name) = owner_name(repo)?;
    let seam = open(cfg).await?;
    let path = format!("/v1/git/runs/{run}/{verb}");
    let Reply { status, body } = seam
        .send(
            Method::POST,
            &path,
            &[],
            Some(json!({ "repo": format!("{owner}/{name}") })),
        )
        .await?;
    if !(200..300).contains(&status) {
        bail!("{path}: {}", reason(status, &body));
    }
    if let Some(msg) = envelope_error(&body) {
        bail!("{path}: {msg}");
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&body)?);
    } else {
        let now = payload(&body)
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        println!("{verb} {owner}/{name} #{run}: {now}");
    }
    Ok(())
}

// ---- build ------------------------------------------------------------------

/// Where a build stands, read from `GET /v1/build/{id}`.
#[derive(Debug, PartialEq)]
enum Standing {
    /// Queued or building: ask again.
    Going(String),
    /// Pushed, with the digest the registry holds.
    Done(String),
    /// Failed, and the reason the cluster gave.
    Failed(String),
}

fn standing(body: &Value) -> Result<Standing> {
    let p = payload(body);
    let status = p.get("status").and_then(Value::as_str).unwrap_or("");
    match status {
        "succeeded" => match p.get("digest").and_then(Value::as_str).filter(|d| {
            d.strip_prefix("sha256:")
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        }) {
            Some(d) => Ok(Standing::Done(d.to_string())),
            None => bail!("the build succeeded but the door reported no digest"),
        },
        "failed" => Ok(Standing::Failed(
            p.get("reason")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty())
                .unwrap_or("no reason given")
                .to_string(),
        )),
        "queued" | "building" => Ok(Standing::Going(status.to_string())),
        other => bail!("the build door answered an unknown status `{other}`"),
    }
}

/// The https clone URL of a git remote: scp-style `git@host:owner/name`,
/// `ssh://git@host/owner/name`, or `https://host/owner/name`. Credentials in the
/// URL never go further than this function.
fn clone_url(remote: &str) -> Result<String> {
    let remote = remote.trim();
    let (authority, path) = if let Some(rest) = remote.strip_prefix("https://") {
        rest.split_once('/')
    } else if let Some(rest) = remote.strip_prefix("ssh://") {
        rest.split_once('/')
    } else if !remote.contains("://") {
        remote.split_once(':')
    } else {
        None
    }
    .ok_or_else(|| anyhow!("unsupported git remote `{}`", redact(remote)))?;
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = if remote.starts_with("https://") {
        host
    } else {
        host.split(':').next().unwrap_or(host)
    };
    let path = path.trim_matches('/').trim_end_matches(".git");
    if host.is_empty() || path.is_empty() || path.split('/').any(|s| s.is_empty() || s == "..") {
        bail!("unsupported git remote `{}`", redact(remote));
    }
    Ok(format!("https://{host}/{path}"))
}

/// A remote with any userinfo cut out, for an error message.
fn redact(remote: &str) -> String {
    match (remote.find("://"), remote.rfind('@')) {
        (Some(i), Some(at)) if at > i => format!("{}{}", &remote[..i + 3], &remote[at + 1..]),
        _ => remote.to_string(),
    }
}

fn git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .context("running git")?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

pub(crate) async fn build(
    cfg: &mut Config,
    context: &Path,
    file: Option<&Path>,
    tag: &str,
    platforms: &[String],
    json: bool,
) -> Result<()> {
    let origin = git(context, &["remote", "get-url", "origin"])
        .context("`hanzo factory build` needs a git `origin` remote")?;
    let repo = clone_url(&origin)?;
    let branch = git(context, &["symbolic-ref", "--quiet", "--short", "HEAD"]).unwrap_or_default();
    let sha = git(context, &["rev-parse", "HEAD"])?;
    let mut body = json!({
        "repo": repo,
        "sha": sha,
        "image": tag,
        "dockerfile": file.and_then(Path::to_str).unwrap_or("Dockerfile"),
    });
    if !branch.is_empty() {
        body["branch"] = json!(branch);
    }
    if !platforms.is_empty() {
        body["platforms"] = json!(platforms);
    }

    let seam = open(cfg).await?;
    let Reply {
        status,
        body: accepted,
    } = seam
        .send(Method::POST, BUILD_ROUTE, &[], Some(body))
        .await.with_context(||format!("Factory lost the submission response for {tag}. Check the build queue before resubmitting"))?;
    if !(200..300).contains(&status) {
        if transient(status) || status >= 500 {
            bail!("Factory returned HTTP {status} for {tag}. Submission is unconfirmed. Check the build queue before resubmitting");
        }
        bail!("{BUILD_ROUTE}: {}", reason(status, &accepted));
    }
    let id = payload(&accepted)
        .get("buildJobId")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow!("{BUILD_ROUTE} accepted the build and named no id"))?
        .to_string();
    validate_build_id(&id)?;
    eprintln!("build {id} queued for {tag}. Resume with `hanzo factory watch {id}`");
    watch(&seam, &id, Some((tag, &accepted)), json).await
}

fn validate_build_id(id: &str) -> Result<()> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        bail!("invalid Factory build ID")
    }
    Ok(())
}

async fn watch(seam: &Seam, id: &str, submitted: Option<(&str, &Value)>, json: bool) -> Result<()> {
    let mut last = String::new();
    let path = format!("{BUILD_ROUTE}/{id}");
    let mut interval = POLL;
    loop {
        let answer = get(seam, &path, &[]).await.map_err(|e| {
            anyhow!("Could not read build {id} ({e}). Resume with `hanzo factory watch {id}`")
        })?;
        match standing(&answer).with_context(|| format!("build {id}"))? {
            Standing::Going(s) => {
                if s != last {
                    eprintln!("build {id} {s}");
                    last = s;
                    interval = POLL;
                }
                tokio::time::sleep(interval).await;
                interval = (interval * 2).min(Duration::from_secs(15));
            }
            Standing::Done(digest) => {
                let (tag, record) = submitted
                    .unwrap_or_else(|| (payload(&answer)["image"].as_str().unwrap_or(""), &answer));
                if tag.is_empty() {
                    bail!("build {id} returned no image name");
                }
                let repo = tag
                    .rsplit_once(':')
                    .filter(|(_, suffix)| !suffix.contains('/'))
                    .map_or(tag, |(r, _)| r);
                let pushed = format!("{repo}@{digest}");
                if json {
                    let mut done = payload(record).clone();
                    done["status"] = json!("succeeded");
                    done["digest"] = json!(digest);
                    done["pushed"] = json!(pushed);
                    println!("{}", serde_json::to_string_pretty(&done)?);
                } else {
                    println!("{pushed}");
                }
                return Ok(());
            }
            Standing::Failed(why) => bail!("build {id} failed: {why} (GET {path}/logs)"),
        }
    }
}

/// Read a Factory Git/CI JSON surface (`GET /v1/git/runners`, `/v1/git/pools`, `/v1/git/workflows`).
pub(crate) async fn fetch_surface(cfg: &mut Config, path: &str, as_json: bool) -> Result<()> {
    let seam = open(cfg).await?;
    let body = get(&seam, path, &[])
        .await
        .map_err(|e| anyhow!("{path}: {e}"))?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&body)?);
    } else {
        println!("{}", serde_json::to_string_pretty(payload(&body))?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn stale_snapshot_retains_age_without_leaking_upstream_body() {
        let m = snapshot(
            &json!({"data":{"sourceErr":"internal endpoint: 401 Unauthorized","fetchedAt":"now"}}),
        );
        assert_eq!(m["stale"], true);
        assert_eq!(m["fetchedAt"], "now");
        assert!(!m.to_string().contains("internal endpoint"));
        assert_eq!(snapshot(&json!({"stale":true}))["stale"], true);
    }
    #[tokio::test]
    async fn watch_recovers_from_gateway_errors_without_resubmitting() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let seam = Seam::for_http_test(
            format!("http://{}", socket.local_addr().unwrap()),
            "test",
            None,
        );
        let server = tokio::spawn(async move {
            for status in ["502 Bad Gateway", "503 Service Unavailable", "200 OK"] {
                let (stream, _) = socket.accept().await.unwrap();
                let mut s = BufReader::new(stream);
                let mut line = String::new();
                s.read_line(&mut line).await.unwrap();
                assert!(line.starts_with("GET /v1/build/bld_test "));
                loop {
                    line.clear();
                    assert_ne!(s.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = if status == "200 OK" {
                    json!({"status":"succeeded","image":"oci.hanzo.ai/hanzoai/test:sha-1","digest":format!("sha256:{}", "a".repeat(64))}).to_string()
                } else {
                    "{}".to_owned()
                };
                s.get_mut().write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
        });
        tokio::time::timeout(
            Duration::from_secs(10),
            watch(&seam, "bld_test", None, true),
        )
        .await
        .unwrap()
        .unwrap();
        server.await.unwrap();
    }
    use super::*;

    fn run(org: &str, repo: &str, id: i64, started: &str, status: &str, conclusion: &str) -> Value {
        json!({"org": org, "repo": repo, "id": id, "startedAt": started, "status": status,
               "conclusion": conclusion, "branch": "main", "sha": "90389d7aaaa", "title": "t"})
    }

    fn pool(name: &str, runners: i64, online: i64, busy: i64, queued: i64) -> Value {
        json!({"pool": name, "runners": runners, "online": online, "busy": busy, "queued": queued})
    }

    #[test]
    fn on_demand_queue_distinguishes_registrations_from_live_workers() {
        let body = json!({"pools": [pool("linux-amd64", 287, 0, 0, 3)]});
        let doc = compose(pools(&body), Ok(json!([])));
        let text = render(&doc).join("\n");
        assert!(
            text.contains("0 online, 0 busy, 3 queued, 287 registered"),
            "{text}"
        );
        assert!(text.contains("awaiting runner"), "{text}");
        assert!(!text.contains("✗") && !text.contains("idle"), "{text}");
        assert_eq!(doc["runners"]["pools"][0]["runners"], 287);
        assert_eq!(doc["runners"]["queued"], 3);
    }

    #[test]
    fn a_pool_with_work_and_no_runner_online_is_dead() {
        let body = json!({"data": [], "pools": [pool("linux-amd64", 2, 0, 0, 3), pool("linux-arm64", 1, 1, 0, 0)]});
        let p = pools(&body).unwrap();
        assert_eq!(p["pools"][0]["dead"], json!(true));
        assert_eq!(p["pools"][1]["dead"], json!(false));
        assert!(p["fault"].is_null());
    }

    /// Factory that could not be read is not a fleet of none: the fault is carried.
    #[test]
    fn a_factory_that_could_not_be_read_carries_its_fault_and_never_reads_as_zero_runners() {
        let body =
            json!({"data": [], "pools": [], "fault": "Factory's runners could not be read"});
        let doc = compose(pools(&body), Ok(json!([])));
        assert_eq!(
            doc["runners"]["fault"],
            json!("Factory's runners could not be read")
        );
        let text = render(&doc).join("\n");
        assert!(text.contains("Factory runners unreadable"), "{text}");
        assert!(!text.contains("none registered"), "{text}");
        assert!(!text.contains("queue: 0"), "{text}");
    }

    /// An answer with no pools list is unreadable, not empty.
    #[test]
    fn an_answer_with_no_pools_is_unreadable_not_empty() {
        assert!(pools(&json!({"data": []}))
            .unwrap_err()
            .contains("no `pools` list"));
        assert!(rows(&json!({"orgs": []}))
            .unwrap_err()
            .contains("no `runs` list"));
    }

    #[test]
    fn the_envelope_data_object_is_read_through() {
        let body = json!({"status": "ok", "data": {"pools": [pool("p", 1, 1, 1, 0)], "fault": ""}});
        assert_eq!(pools(&body).unwrap()["pools"][0]["busy"], json!(1));
    }

    #[test]
    fn each_repository_shows_its_newest_run_and_broken_ones_lead() {
        let runs = vec![
            run(
                "hanzoai",
                "cli",
                3,
                "2026-12-20T06:08:00Z",
                "completed",
                "success",
            ),
            run(
                "hanzoai",
                "cli",
                2,
                "2026-12-20T05:00:00Z",
                "completed",
                "failure",
            ),
            run(
                "hanzoai",
                "dns",
                9,
                "2026-12-20T06:03:00Z",
                "completed",
                "failure",
            ),
            run(
                "hanzoai",
                "static",
                7,
                "2026-12-20T06:06:00Z",
                "in_progress",
                "",
            ),
        ];
        let l = latest(&runs);
        let names: Vec<String> = l.iter().map(repo_of).collect();
        assert_eq!(names, ["hanzoai/dns", "hanzoai/static", "hanzoai/cli"]);
        assert_eq!(
            l[2]["id"],
            json!(3),
            "an older failure does not outrank the newest run"
        );
    }

    #[test]
    fn a_run_reads_as_its_conclusion_once_finished_and_its_status_before() {
        assert_eq!(
            verdict_of(&run("o", "r", 1, "", "completed", "failure")),
            "failure"
        );
        assert_eq!(verdict_of(&run("o", "r", 1, "", "queued", "")), "queued");
        assert_eq!(verdict_of(&json!({})), "unknown");
    }

    #[test]
    fn a_surface_that_did_not_answer_is_unavailable_with_its_reason() {
        let doc = compose(
            Err("403 Factory refused this read for you".into()),
            Err("401 x".into()),
        );
        let text = render(&doc).join("\n");
        assert!(
            text.contains("Factory refused this read for you"),
            "{text}"
        );
        assert!(
            !text.contains("none reported") && !text.contains("queue: 0"),
            "{text}"
        );
        assert!(doc["repos"]["unavailable"].is_string());
    }

    #[test]
    fn the_queue_is_the_sum_of_the_pools() {
        let body = json!({"pools": [pool("a", 1, 1, 0, 2), pool("b", 0, 0, 0, 1)]});
        let doc = compose(pools(&body), Ok(json!([])));
        assert_eq!(doc["runners"]["queued"], json!(3));
        assert!(render(&doc).join("\n").contains("queue: 3 waiting"));
    }

    #[test]
    fn a_repository_is_owner_slash_name() {
        assert_eq!(
            owner_name("hanzoai/cli").unwrap(),
            ("hanzoai".into(), "cli".into())
        );
        assert_eq!(owner_name("hanzoai/cli.git").unwrap().1, "cli");
        for bad in [
            "cli",
            "/cli",
            "hanzoai/",
            "a/b/c",
            "a b/c",
            "../cli",
            "hanzoai/..",
        ] {
            assert!(owner_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn queued_submission_is_newer_than_late_start() {
        let prior = run(
            "org",
            "repo",
            41,
            "2026-12-28T22:00:00Z",
            "completed",
            "failure",
        );
        let mut pending = run("org", "repo", 42, "0001-01-01T00:00:00Z", "queued", "");
        pending["endedAt"] = json!("0001-01-01T00:00:00Z");
        assert_eq!(latest(&[prior, pending.clone()]), vec![pending.clone()]);
        assert!(run_line(&pending).contains("awaiting runner"));
        assert!(!run_line(&pending).contains("0001-"));
    }

    #[test]
    fn only_transient_read_responses_retry() {
        for code in [408, 502, 503, 504] {
            assert!(transient(code));
        }
        for code in [200, 400, 401, 403, 404, 409, 422, 429] {
            assert!(!transient(code));
        }
    }

    #[test]
    fn watch_requires_one_build_id() {
        validate_build_id("bld_AB-42").unwrap();
        for id in ["", "../logs", "x?y", "id#", "foo/bar"] {
            assert!(validate_build_id(id).is_err());
        }
    }

    #[test]
    fn a_build_is_done_only_with_a_digest() {
        for bad in [
            "sha256:",
            "sha256:ab",
            &format!("sha256:{}", "z".repeat(64)),
        ] {
            assert!(standing(&json!({"status":"succeeded","digest":bad})).is_err());
        }
        let digest = format!("sha256:{}", "ab".repeat(32));
        assert_eq!(
            standing(&json!({"status": "succeeded", "digest": digest})).unwrap(),
            Standing::Done(digest.clone())
        );
        assert!(standing(&json!({"status": "succeeded"}))
            .unwrap_err()
            .to_string()
            .contains("no digest"));
        assert!(standing(&json!({"status": "succeeded", "digest": "latest"})).is_err());
        assert_eq!(
            standing(&json!({"status": "failed", "reason": "error: failed to solve"})).unwrap(),
            Standing::Failed("error: failed to solve".into())
        );
        assert_eq!(
            standing(&json!({"status": "queued"})).unwrap(),
            Standing::Going("queued".into())
        );
        assert_eq!(
            standing(&json!({"status": "building"})).unwrap(),
            Standing::Going("building".into())
        );
        assert!(
            standing(&json!({"status": "done"})).is_err(),
            "an unknown status is not a pass"
        );
    }

    #[test]
    fn a_remote_becomes_its_https_clone_url_without_credentials() {
        for (remote, want) in [
            (
                "git@github.com:example/repo.git",
                "https://github.com/example/repo",
            ),
            (
                "ssh://git@git.hanzo.ai/hanzoai/cloud.git",
                "https://git.hanzo.ai/hanzoai/cloud",
            ),
            (
                "ssh://git@git.hanzo.ai:2222/hanzoai/cloud.git",
                "https://git.hanzo.ai/hanzoai/cloud",
            ),
            (
                "https://git.hanzo.ai/hanzoai/cloud.git",
                "https://git.hanzo.ai/hanzoai/cloud",
            ),
            (
                "https://u:tok@git.hanzo.ai/hanzoai/cloud",
                "https://git.hanzo.ai/hanzoai/cloud",
            ),
        ] {
            assert_eq!(clone_url(remote).unwrap(), want, "{remote}");
        }
        for bad in [
            "/tmp/repo",
            "file:///x/y",
            "https://host",
            "https://host/a/../b",
        ] {
            assert!(clone_url(bad).is_err(), "{bad}");
        }
        let err = clone_url("https://u:tok@host").unwrap_err().to_string();
        assert!(!err.contains("tok"), "{err}");
    }
}
