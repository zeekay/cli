//! `hanzo pr` and `hanzo issue` — ergonomic first-class `/v1/git` pull request,
//! issue, and remote ref control-plane commands backed by Hanzo Factory.
//!
//! Every subcommand authenticates through the active IAM session (`product::Seam`)
//! and auto-detects the target repository from local git remotes (and the head
//! branch for `hanzo pr open`) when `--repo` / `--head` are omitted.

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand};
use colored::*;
use hanzo_client::Method;
use serde_json::{json, Map, Value};
use std::path::Path;
use std::process::Command;

use crate::commands::product::Seam;
use crate::commands::status::{opened, SIGNED_OUT};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

/// Top-level `hanzo pr` wrapper (boxed in `Commands` to keep stack frames compact).
#[derive(Args, Debug, Clone)]
pub struct PrArgs {
    #[command(subcommand)]
    pub command: PrCommands,
}

/// Top-level `hanzo issue` wrapper (boxed in `Commands` to keep stack frames compact).
#[derive(Args, Debug, Clone)]
pub struct IssueArgs {
    #[command(subcommand)]
    pub command: IssueCommands,
}

/// `hanzo pr <action>` — pull requests, reviews, comments, diffs, and remote ref deletion.
#[derive(Subcommand, Debug, Clone)]
pub enum PrCommands {
    /// List pull requests (`GET /v1/git/repos/{repo}/pulls`)
    List {
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Filter by state (`open`, `closed`, `merged`, `all`)
        #[arg(long, value_parser = ["open", "closed", "merged", "all"])]
        state: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Show one pull request (`GET /v1/git/repos/{repo}/pulls/{number}`)
    Get {
        /// Pull request number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Open a pull request (`POST /v1/git/repos/{repo}/pulls`)
    Open {
        /// Pull request title
        #[arg(long)]
        title: String,
        /// Pull request description body
        #[arg(long)]
        body: Option<String>,
        /// Source branch (defaults to current checked-out git branch)
        #[arg(long)]
        head: Option<String>,
        /// Target base branch (defaults to repository default branch)
        #[arg(long)]
        base: Option<String>,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Update a pull request's title, body, base branch, or state (`PATCH /v1/git/repos/{repo}/pulls/{number}`)
    Update {
        /// Pull request number
        number: u64,
        /// New pull request title
        #[arg(long)]
        title: Option<String>,
        /// New pull request body
        #[arg(long)]
        body: Option<String>,
        /// Retarget base branch
        #[arg(long)]
        base: Option<String>,
        /// Transition state (`open` or `closed`)
        #[arg(long, value_parser = ["open", "closed"])]
        state: Option<String>,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Close an open pull request (`POST /v1/git/repos/{repo}/pulls/{number}/close`)
    Close {
        /// Pull request number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Reopen a closed pull request (`POST /v1/git/repos/{repo}/pulls/{number}/reopen`)
    Reopen {
        /// Pull request number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Merge an open pull request (`POST /v1/git/repos/{repo}/pulls/{number}/merge`)
    Merge {
        /// Pull request number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the unified diff of a pull request (`GET /v1/git/repos/{repo}/pulls/{number}/diff`)
    Diff {
        /// Pull request number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Post a comment on a pull request (`POST /v1/git/repos/{repo}/pulls/{number}/comments`)
    Comment {
        /// Pull request number
        number: u64,
        /// Comment body text
        #[arg(long)]
        body: String,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// List comments on a pull request (`GET /v1/git/repos/{repo}/pulls/{number}/comments`)
    Comments {
        /// Pull request number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Submit a review on a pull request (`POST /v1/git/repos/{repo}/pulls/{number}/reviews`)
    Review {
        /// Pull request number
        number: u64,
        /// Review decision (`approved`, `changes_requested`, `commented`)
        #[arg(long, value_parser = ["approved", "changes_requested", "commented"])]
        state: String,
        /// Optional review note
        #[arg(long)]
        body: Option<String>,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// List reviews on a pull request (`GET /v1/git/repos/{repo}/pulls/{number}/reviews`)
    Reviews {
        /// Pull request number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage remote branch and tag refs (`hanzo pr ref delete <ref>`)
    Ref {
        #[command(subcommand)]
        command: RefCommands,
    },
}

/// `hanzo pr ref <action>` — remote ref management.
#[derive(Subcommand, Debug, Clone)]
pub enum RefCommands {
    /// Delete a remote branch or tag ref (`DELETE /v1/git/repos/{repo}/refs?ref={ref}`)
    Delete {
        /// Branch name (e.g. `feat/foo`) or full ref (`refs/heads/feat/foo`, `refs/tags/v1.0.0`)
        #[arg(value_name = "REF")]
        git_ref: String,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
}

/// `hanzo issue <action>` — repository issue tracking and discussion comments.
#[derive(Subcommand, Debug, Clone)]
pub enum IssueCommands {
    /// List repository issues (`GET /v1/git/repos/{repo}/issues`)
    List {
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Filter by state (`open`, `closed`, `all`)
        #[arg(long, value_parser = ["open", "closed", "all"])]
        state: Option<String>,
        /// Filter by exact label
        #[arg(long)]
        label: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Show one issue (`GET /v1/git/repos/{repo}/issues/{number}`)
    Get {
        /// Issue number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Open a new issue (`POST /v1/git/repos/{repo}/issues`)
    Open {
        /// Issue title
        #[arg(long)]
        title: String,
        /// Issue description body
        #[arg(long)]
        body: Option<String>,
        /// Label to attach (repeatable)
        #[arg(long = "label")]
        labels: Vec<String>,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Update an issue's title, body, state, or labels (`PATCH /v1/git/repos/{repo}/issues/{number}`)
    Update {
        /// Issue number
        number: u64,
        /// New issue title
        #[arg(long)]
        title: Option<String>,
        /// New issue body
        #[arg(long)]
        body: Option<String>,
        /// Transition state (`open` or `closed`)
        #[arg(long, value_parser = ["open", "closed"])]
        state: Option<String>,
        /// Replace issue labels (repeatable)
        #[arg(long = "label")]
        labels: Option<Vec<String>>,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Close an open issue (`POST /v1/git/repos/{repo}/issues/{number}/close`)
    Close {
        /// Issue number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Reopen a closed issue (`POST /v1/git/repos/{repo}/issues/{number}/reopen`)
    Reopen {
        /// Issue number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Post a comment on an issue (`POST /v1/git/repos/{repo}/issues/{number}/comments`)
    Comment {
        /// Issue number
        number: u64,
        /// Comment body text
        #[arg(long)]
        body: String,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
    /// List comments on an issue (`GET /v1/git/repos/{repo}/issues/{number}/comments`)
    Comments {
        /// Issue number
        number: u64,
        /// Repository name (defaults to current git remote)
        #[arg(long)]
        repo: Option<String>,
        /// Emit structured JSON
        #[arg(long)]
        json: bool,
    },
}

/// Pure wire request built from a CLI subcommand before transport dispatch.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ApiRequest {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) query: Vec<String>,
    pub(crate) body: Option<Value>,
    pub(crate) action: &'static str,
    pub(crate) repo: String,
}

pub async fn run_pr(cmd: PrCommands, cfg: &mut Config) -> Result<()> {
    let cwd = std::env::current_dir().context("reading current directory")?;
    let req = build_pr_request(
        &cmd,
        &|| detect_repo_name(&cwd),
        &|| detect_current_branch(&cwd),
    )?;
    let seam = open_seam(cfg).await?;
    execute_pr(&seam, &cmd, &req).await
}

pub async fn run_issue(cmd: IssueCommands, cfg: &mut Config) -> Result<()> {
    let cwd = std::env::current_dir().context("reading current directory")?;
    let req = build_issue_request(&cmd, &|| detect_repo_name(&cwd))?;
    let seam = open_seam(cfg).await?;
    execute_issue(&seam, &cmd, &req).await
}

async fn open_seam(cfg: &mut Config) -> Result<Seam> {
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND)
        .await
        .map_err(|e| anyhow!(opened(&e)))?;
    if seam.token.is_empty() {
        bail!("{SIGNED_OUT}");
    }
    Ok(seam)
}

async fn execute_pr(seam: &Seam, cmd: &PrCommands, req: &ApiRequest) -> Result<()> {
    let resp = seam
        .send_json(
            req.method.clone(),
            &req.path,
            &req.query,
            req.body.clone(),
            req.action,
        )
        .await?;
    match cmd {
        PrCommands::List { json: true, .. }
        | PrCommands::Get { json: true, .. }
        | PrCommands::Open { json: true, .. }
        | PrCommands::Update { json: true, .. }
        | PrCommands::Close { json: true, .. }
        | PrCommands::Reopen { json: true, .. }
        | PrCommands::Merge { json: true, .. }
        | PrCommands::Diff { json: true, .. }
        | PrCommands::Comment { json: true, .. }
        | PrCommands::Comments { json: true, .. }
        | PrCommands::Review { json: true, .. }
        | PrCommands::Reviews { json: true, .. } => {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        PrCommands::Ref {
            command:
                RefCommands::Delete {
                    git_ref,
                    json: true,
                    ..
                },
        } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "repo": req.repo,
                    "ref": git_ref.trim(),
                    "deleted": true,
                }))?
            );
        }
        PrCommands::List { .. } => render_pr_list(&resp),
        PrCommands::Get { .. }
        | PrCommands::Open { .. }
        | PrCommands::Update { .. }
        | PrCommands::Close { .. }
        | PrCommands::Reopen { .. }
        | PrCommands::Merge { .. } => render_pr_detail(&resp),
        PrCommands::Diff { .. } => render_pr_diff(&resp),
        PrCommands::Comment { .. } => render_comment_created(&resp, "pullNumber"),
        PrCommands::Comments { .. } => render_comments(&resp),
        PrCommands::Review { .. } => render_review_created(&resp),
        PrCommands::Reviews { .. } => render_reviews(&resp),
        PrCommands::Ref {
            command: RefCommands::Delete { git_ref, .. },
        } => {
            println!("deleted ref {} in {}", git_ref.trim(), req.repo);
        }
    }
    Ok(())
}

async fn execute_issue(seam: &Seam, cmd: &IssueCommands, req: &ApiRequest) -> Result<()> {
    let resp = seam
        .send_json(
            req.method.clone(),
            &req.path,
            &req.query,
            req.body.clone(),
            req.action,
        )
        .await?;
    match cmd {
        IssueCommands::List { json: true, .. }
        | IssueCommands::Get { json: true, .. }
        | IssueCommands::Open { json: true, .. }
        | IssueCommands::Update { json: true, .. }
        | IssueCommands::Close { json: true, .. }
        | IssueCommands::Reopen { json: true, .. }
        | IssueCommands::Comment { json: true, .. }
        | IssueCommands::Comments { json: true, .. } => {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        IssueCommands::List { .. } => render_issue_list(&resp),
        IssueCommands::Get { .. }
        | IssueCommands::Open { .. }
        | IssueCommands::Update { .. }
        | IssueCommands::Close { .. }
        | IssueCommands::Reopen { .. } => render_issue_detail(&resp),
        IssueCommands::Comment { .. } => render_comment_created(&resp, "issueNumber"),
        IssueCommands::Comments { .. } => render_comments(&resp),
    }
    Ok(())
}

// ── request builders ─────────────────────────────────────────────────────────

pub(crate) fn build_pr_request(
    cmd: &PrCommands,
    detect_repo: &dyn Fn() -> Result<String>,
    detect_branch: &dyn Fn() -> Result<String>,
) -> Result<ApiRequest> {
    match cmd {
        PrCommands::List { repo, state, .. } => {
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            let mut query = Vec::new();
            if let Some(st) = state {
                query.push(format!("state={st}"));
            }
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/pulls"),
                query,
                body: None,
                action: "list pull requests",
                repo,
            })
        }
        PrCommands::Get { number, repo, .. } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/pulls/{number}"),
                query: Vec::new(),
                body: None,
                action: "get pull request",
                repo,
            })
        }
        PrCommands::Open {
            title,
            body,
            head,
            base,
            repo,
            ..
        } => {
            let title = require_non_empty(title, "title")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            let head = match head.as_deref() {
                Some(h) => require_non_empty(h, "head")?.to_string(),
                None => detect_branch()?,
            };
            let mut payload = Map::new();
            payload.insert("title".into(), json!(title));
            payload.insert("head".into(), json!(head));
            if let Some(b) = body {
                payload.insert("body".into(), json!(b));
            }
            if let Some(b) = base.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                payload.insert("base".into(), json!(b));
            }
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/pulls"),
                query: Vec::new(),
                body: Some(Value::Object(payload)),
                action: "open pull request",
                repo,
            })
        }
        PrCommands::Update {
            number,
            title,
            body,
            base,
            state,
            repo,
            ..
        } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            let mut payload = Map::new();
            if let Some(t) = title {
                payload.insert("title".into(), json!(require_non_empty(t, "title")?));
            }
            if let Some(b) = body {
                payload.insert("body".into(), json!(b));
            }
            if let Some(b) = base {
                payload.insert("base".into(), json!(require_non_empty(b, "base")?));
            }
            if let Some(s) = state {
                payload.insert("state".into(), json!(s));
            }
            if payload.is_empty() {
                bail!("nothing to update — pass at least one of --title, --body, --base, --state");
            }
            Ok(ApiRequest {
                method: Method::PATCH,
                path: format!("/v1/git/repos/{repo}/pulls/{number}"),
                query: Vec::new(),
                body: Some(Value::Object(payload)),
                action: "update pull request",
                repo,
            })
        }
        PrCommands::Close { number, repo, .. } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/close"),
                query: Vec::new(),
                body: None,
                action: "close pull request",
                repo,
            })
        }
        PrCommands::Reopen { number, repo, .. } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/reopen"),
                query: Vec::new(),
                body: None,
                action: "reopen pull request",
                repo,
            })
        }
        PrCommands::Merge { number, repo, .. } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/merge"),
                query: Vec::new(),
                body: None,
                action: "merge pull request",
                repo,
            })
        }
        PrCommands::Diff { number, repo, .. } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/diff"),
                query: Vec::new(),
                body: None,
                action: "get pull request diff",
                repo,
            })
        }
        PrCommands::Comment {
            number, body, repo, ..
        } => {
            let number = require_positive_number(*number, "pull request")?;
            let body = require_non_empty(body, "body")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/comments"),
                query: Vec::new(),
                body: Some(json!({ "body": body })),
                action: "comment on pull request",
                repo,
            })
        }
        PrCommands::Comments { number, repo, .. } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/comments"),
                query: Vec::new(),
                body: None,
                action: "list pull request comments",
                repo,
            })
        }
        PrCommands::Review {
            number,
            state,
            body,
            repo,
            ..
        } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            let mut payload = Map::new();
            payload.insert("state".into(), json!(state));
            if let Some(b) = body {
                payload.insert("body".into(), json!(b));
            }
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/reviews"),
                query: Vec::new(),
                body: Some(Value::Object(payload)),
                action: "review pull request",
                repo,
            })
        }
        PrCommands::Reviews { number, repo, .. } => {
            let number = require_positive_number(*number, "pull request")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/pulls/{number}/reviews"),
                query: Vec::new(),
                body: None,
                action: "list pull request reviews",
                repo,
            })
        }
        PrCommands::Ref {
            command: RefCommands::Delete { git_ref, repo, .. },
        } => {
            let git_ref = require_non_empty(git_ref, "ref")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::DELETE,
                path: format!("/v1/git/repos/{repo}/refs"),
                query: vec![format!("ref={git_ref}")],
                body: None,
                action: "delete remote ref",
                repo,
            })
        }
    }
}

pub(crate) fn build_issue_request(
    cmd: &IssueCommands,
    detect_repo: &dyn Fn() -> Result<String>,
) -> Result<ApiRequest> {
    match cmd {
        IssueCommands::List {
            repo, state, label, ..
        } => {
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            let mut query = Vec::new();
            if let Some(st) = state {
                query.push(format!("state={st}"));
            }
            if let Some(lbl) = label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query.push(format!("label={lbl}"));
            }
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/issues"),
                query,
                body: None,
                action: "list issues",
                repo,
            })
        }
        IssueCommands::Get { number, repo, .. } => {
            let number = require_positive_number(*number, "issue")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/issues/{number}"),
                query: Vec::new(),
                body: None,
                action: "get issue",
                repo,
            })
        }
        IssueCommands::Open {
            title,
            body,
            labels,
            repo,
            ..
        } => {
            let title = require_non_empty(title, "title")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            let mut payload = Map::new();
            payload.insert("title".into(), json!(title));
            if let Some(b) = body {
                payload.insert("body".into(), json!(b));
            }
            if !labels.is_empty() {
                payload.insert("labels".into(), json!(labels));
            }
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/issues"),
                query: Vec::new(),
                body: Some(Value::Object(payload)),
                action: "open issue",
                repo,
            })
        }
        IssueCommands::Update {
            number,
            title,
            body,
            state,
            labels,
            repo,
            ..
        } => {
            let number = require_positive_number(*number, "issue")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            let mut payload = Map::new();
            if let Some(t) = title {
                payload.insert("title".into(), json!(require_non_empty(t, "title")?));
            }
            if let Some(b) = body {
                payload.insert("body".into(), json!(b));
            }
            if let Some(s) = state {
                payload.insert("state".into(), json!(s));
            }
            if let Some(l) = labels {
                payload.insert("labels".into(), json!(l));
            }
            if payload.is_empty() {
                bail!(
                    "nothing to update — pass at least one of --title, --body, --state, --label"
                );
            }
            Ok(ApiRequest {
                method: Method::PATCH,
                path: format!("/v1/git/repos/{repo}/issues/{number}"),
                query: Vec::new(),
                body: Some(Value::Object(payload)),
                action: "update issue",
                repo,
            })
        }
        IssueCommands::Close { number, repo, .. } => {
            let number = require_positive_number(*number, "issue")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/issues/{number}/close"),
                query: Vec::new(),
                body: None,
                action: "close issue",
                repo,
            })
        }
        IssueCommands::Reopen { number, repo, .. } => {
            let number = require_positive_number(*number, "issue")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/issues/{number}/reopen"),
                query: Vec::new(),
                body: None,
                action: "reopen issue",
                repo,
            })
        }
        IssueCommands::Comment {
            number, body, repo, ..
        } => {
            let number = require_positive_number(*number, "issue")?;
            let body = require_non_empty(body, "body")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::POST,
                path: format!("/v1/git/repos/{repo}/issues/{number}/comments"),
                query: Vec::new(),
                body: Some(json!({ "body": body })),
                action: "comment on issue",
                repo,
            })
        }
        IssueCommands::Comments { number, repo, .. } => {
            let number = require_positive_number(*number, "issue")?;
            let repo = resolve_repo_name(repo.as_deref(), detect_repo)?;
            Ok(ApiRequest {
                method: Method::GET,
                path: format!("/v1/git/repos/{repo}/issues/{number}/comments"),
                query: Vec::new(),
                body: None,
                action: "list issue comments",
                repo,
            })
        }
    }
}

// ── repo & branch detection ──────────────────────────────────────────────────

fn require_positive_number(n: u64, kind: &str) -> Result<u64> {
    if n == 0 {
        bail!("{kind} number must be a positive integer");
    }
    Ok(n)
}

fn require_non_empty<'a>(raw: &'a str, field: &str) -> Result<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{field} must not be empty");
    }
    Ok(trimmed)
}

/// Validates a `/v1/git/repos/{name}` segment against the server's `nameRE`
/// (`^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}|\.[A-Za-z0-9][A-Za-z0-9._-]{0,62})$`).
pub(crate) fn validate_repo_name(raw: &str) -> Result<String> {
    let name = raw.trim().trim_end_matches(".git");
    if name.is_empty() || name.len() > 64 {
        bail!("invalid repository name `{raw}`");
    }
    let bytes = name.as_bytes();
    let valid_start = match bytes {
        [first, ..] if first.is_ascii_alphanumeric() => true,
        [b'.', second, ..] if second.is_ascii_alphanumeric() => true,
        _ => false,
    };
    let valid_chars = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_start || !valid_chars || name == "." || name == ".." {
        bail!("invalid repository name `{raw}`");
    }
    Ok(name.to_string())
}

/// Resolve an explicit `--repo` override (accepting either `repo` or `org/repo`)
/// or auto-detect from local git remotes.
pub(crate) fn resolve_repo_name(
    explicit: Option<&str>,
    detect: &dyn Fn() -> Result<String>,
) -> Result<String> {
    let Some(raw) = explicit else {
        return detect();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--repo must not be empty");
    }
    if let Some((owner, name)) = trimmed.split_once('/') {
        if owner.is_empty()
            || name.contains('/')
            || owner == "."
            || owner == ".."
            || owner.chars().any(char::is_whitespace)
        {
            bail!("invalid repository `{raw}` — expected `<name>` or `<org>/<name>`");
        }
        return validate_repo_name(name);
    }
    validate_repo_name(trimmed)
}

/// Extract the repository name from any git remote URL:
/// - `git@git.zt:hanzoai/cli.git`
/// - `ssh://git@git.hanzo.zt:2222/hanzoai/cli.git`
/// - `https://factory.hanzo.ai/hanzoai/cli.git`
/// - `https://api.hanzo.ai/v1/git/hanzoai/project/cli.git`
pub(crate) fn parse_repo_from_remote_url(remote: &str) -> Result<String> {
    let trimmed = remote.trim();
    if trimmed.is_empty() {
        bail!("empty git remote URL");
    }
    let without_query = trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let path_part = if let Some(idx) = without_query.find("://") {
        let after_scheme = &without_query[idx + 3..];
        let Some((_, path)) = after_scheme.split_once('/') else {
            bail!("git remote URL has no repository path");
        };
        path
    } else if let Some((_, path)) = without_query.split_once(':') {
        path
    } else {
        without_query
    };
    let segment = path_part
        .trim_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("could not extract repository name from remote URL"))?;
    validate_repo_name(segment)
}

fn git_output(dir: &Path, args: &[&str]) -> Result<String> {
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

pub(crate) fn detect_repo_name(dir: &Path) -> Result<String> {
    for remote in ["factory", "origin", "forge"] {
        if let Ok(url) = git_output(dir, &["remote", "get-url", remote]) {
            if let Ok(name) = parse_repo_from_remote_url(&url) {
                return Ok(name);
            }
        }
    }
    if let Ok(remotes) = git_output(dir, &["remote"]) {
        for remote in remotes.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(url) = git_output(dir, &["remote", "get-url", remote]) {
                if let Ok(name) = parse_repo_from_remote_url(&url) {
                    return Ok(name);
                }
            }
        }
    }
    bail!("could not detect repository from git remotes — pass --repo <name>")
}

pub(crate) fn detect_current_branch(dir: &Path) -> Result<String> {
    let branch = git_output(dir, &["symbolic-ref", "--quiet", "--short", "HEAD"])
        .map_err(|_| anyhow!("could not detect current git branch — pass --head <branch>"))?;
    if branch.is_empty() {
        bail!("could not detect current git branch — pass --head <branch>");
    }
    Ok(branch)
}

// ── human-readable rendering ─────────────────────────────────────────────────

fn unwrap_object(body: &Value) -> &Value {
    match body.get("data") {
        Some(d) if d.is_object() => d,
        _ => body,
    }
}

fn unwrap_list(body: &Value) -> &[Value] {
    body.get("data")
        .and_then(Value::as_array)
        .or_else(|| body.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn colored_state(state: &str) -> String {
    match state {
        "open" | "approved" => state.green().to_string(),
        "merged" => state.magenta().to_string(),
        "closed" | "changes_requested" => state.red().to_string(),
        _ => state.yellow().to_string(),
    }
}

fn render_pr_list(body: &Value) {
    let items = unwrap_list(body);
    if items.is_empty() {
        println!("no pull requests");
        return;
    }
    for pr in items {
        let num = pr["number"].as_i64().unwrap_or(0);
        let state = pr["state"].as_str().unwrap_or("unknown");
        let head = pr["head"].as_str().unwrap_or("");
        let base = pr["base"].as_str().unwrap_or("");
        let title = pr["title"].as_str().unwrap_or("");
        println!(
            "#{:<5} {:<7} {} -> {}  {}",
            num,
            colored_state(state),
            head,
            base,
            title
        );
    }
}

fn render_pr_detail(body: &Value) {
    let pr = unwrap_object(body);
    let num = pr["number"].as_i64().unwrap_or(0);
    let state = pr["state"].as_str().unwrap_or("unknown");
    let title = pr["title"].as_str().unwrap_or("");
    let head = pr["head"].as_str().unwrap_or("");
    let base = pr["base"].as_str().unwrap_or("");
    println!(
        "#{} [{}] {} ({} -> {})",
        num,
        colored_state(state),
        title,
        head,
        base
    );
    if let Some(author) = pr["author"].as_str().filter(|s| !s.is_empty()) {
        println!("author: {author}");
    }
    if let Some(rev) = pr["mergedRev"].as_str().filter(|s| !s.is_empty()) {
        println!("merged: {rev}");
    }
    if let Some(text) = pr["body"].as_str().filter(|s| !s.is_empty()) {
        println!("\n{text}");
    }
}

fn render_pr_diff(body: &Value) {
    let v = unwrap_object(body);
    if let Some(diff) = v["diff"].as_str().filter(|s| !s.is_empty()) {
        if diff.ends_with('\n') {
            print!("{diff}");
        } else {
            println!("{diff}");
        }
        if v["truncated"].as_bool().unwrap_or(false) {
            eprintln!("Warning: diff truncated at 1 MiB response limit");
        }
    } else {
        let num = v["number"].as_i64().unwrap_or(0);
        let base = v["base"].as_str().unwrap_or("");
        let head = v["head"].as_str().unwrap_or("");
        let files = v["changedFiles"].as_i64().unwrap_or(0);
        let add = v["additions"].as_i64().unwrap_or(0);
        let del = v["deletions"].as_i64().unwrap_or(0);
        println!("PR #{num} ({base}..{head}): {files} file(s), +{add} -{del}");
    }
}

fn render_issue_list(body: &Value) {
    let items = unwrap_list(body);
    if items.is_empty() {
        println!("no issues");
        return;
    }
    for issue in items {
        let num = issue["number"].as_i64().unwrap_or(0);
        let state = issue["state"].as_str().unwrap_or("unknown");
        let title = issue["title"].as_str().unwrap_or("");
        let labels: Vec<&str> = issue["labels"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if labels.is_empty() {
            println!("#{:<5} {:<7} {}", num, colored_state(state), title);
        } else {
            println!(
                "#{:<5} {:<7} {}  [{}]",
                num,
                colored_state(state),
                title,
                labels.join(", ")
            );
        }
    }
}

fn render_issue_detail(body: &Value) {
    let issue = unwrap_object(body);
    let num = issue["number"].as_i64().unwrap_or(0);
    let state = issue["state"].as_str().unwrap_or("unknown");
    let title = issue["title"].as_str().unwrap_or("");
    println!("#{} [{}] {}", num, colored_state(state), title);
    let labels: Vec<&str> = issue["labels"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !labels.is_empty() {
        println!("labels: {}", labels.join(", "));
    }
    if let Some(author) = issue["author"].as_str().filter(|s| !s.is_empty()) {
        println!("author: {author}");
    }
    if let Some(text) = issue["body"].as_str().filter(|s| !s.is_empty()) {
        println!("\n{text}");
    }
}

fn render_comment_created(body: &Value, number_field: &str) {
    let c = unwrap_object(body);
    let id = c["id"].as_str().unwrap_or("");
    let num = c[number_field].as_i64().unwrap_or(0);
    println!("comment {id} posted on #{num}");
}

fn render_comments(body: &Value) {
    let items = unwrap_list(body);
    if items.is_empty() {
        println!("no comments");
        return;
    }
    for c in items {
        let id = c["id"].as_str().unwrap_or("");
        let author = c["author"].as_str().filter(|s| !s.is_empty()).unwrap_or("unknown");
        let created = c["createdAt"].as_str().unwrap_or("");
        let text = c["body"].as_str().unwrap_or("");
        println!("{id}  {author}  {created}\n  {text}");
    }
}

fn render_review_created(body: &Value) {
    let r = unwrap_object(body);
    let id = r["id"].as_str().unwrap_or("");
    let state = r["state"].as_str().unwrap_or("unknown");
    let num = r["pullNumber"].as_i64().unwrap_or(0);
    println!("review {id} ({}) submitted on #{num}", colored_state(state));
}

fn render_reviews(body: &Value) {
    let items = unwrap_list(body);
    if items.is_empty() {
        println!("no reviews");
        return;
    }
    for r in items {
        let id = r["id"].as_str().unwrap_or("");
        let state = r["state"].as_str().unwrap_or("unknown");
        let author = r["author"].as_str().filter(|s| !s.is_empty()).unwrap_or("unknown");
        let created = r["createdAt"].as_str().unwrap_or("");
        let note = r["body"].as_str().unwrap_or("");
        if note.is_empty() {
            println!("{id}  {}  {author}  {created}", colored_state(state));
        } else {
            println!(
                "{id}  {}  {author}  {created}\n  {note}",
                colored_state(state)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Parser)]
    struct TestPrCli {
        #[command(subcommand)]
        cmd: PrCommands,
    }

    #[derive(Parser)]
    struct TestIssueCli {
        #[command(subcommand)]
        cmd: IssueCommands,
    }

    fn fake_repo() -> Result<String> {
        Ok("cli".to_string())
    }

    fn fake_branch() -> Result<String> {
        Ok("feat/pr-support".to_string())
    }

    #[test]
    fn parse_repo_from_all_remote_url_forms() {
        for (url, expected) in [
            ("git@git.zt:hanzoai/cli.git", "cli"),
            ("git@git.hanzo.ai:hanzoai/cli", "cli"),
            ("ssh://git@git.hanzo.zt:2222/hanzoai/cloud.git", "cloud"),
            ("https://factory.hanzo.ai/hanzoai/engine.git", "engine"),
            ("https://api.hanzo.ai/v1/git/hanzoai/proj/widgets.git", "widgets"),
            ("https://factory.hanzo.ai/hanzoai/.github.git", ".github"),
        ] {
            assert_eq!(
                parse_repo_from_remote_url(url).unwrap(),
                expected,
                "remote `{url}`"
            );
        }
        assert!(parse_repo_from_remote_url("").is_err());
        assert!(parse_repo_from_remote_url("https://factory.hanzo.ai").is_err());
        assert!(parse_repo_from_remote_url("git@git.zt:hanzoai/..").is_err());
    }

    #[test]
    fn resolve_repo_name_handles_explicit_org_slash_repo_and_fallback() {
        assert_eq!(resolve_repo_name(None, &fake_repo).unwrap(), "cli");
        assert_eq!(resolve_repo_name(Some("cloud"), &fake_repo).unwrap(), "cloud");
        assert_eq!(
            resolve_repo_name(Some("cloud.git"), &fake_repo).unwrap(),
            "cloud"
        );
        assert_eq!(
            resolve_repo_name(Some("hanzoai/cloud.git"), &fake_repo).unwrap(),
            "cloud"
        );
        assert!(resolve_repo_name(Some("../etc"), &fake_repo).is_err());
        assert!(resolve_repo_name(Some("a/b/c"), &fake_repo).is_err());
        assert!(resolve_repo_name(Some("   "), &fake_repo).is_err());
    }

    #[test]
    fn detect_repo_and_branch_from_real_git_repo() {
        let dir = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init", "-b", "feat/auto-detect"]);
        run(&["remote", "add", "origin", "git@git.zt:hanzoai/sample-repo.git"]);

        assert_eq!(detect_repo_name(dir.path()).unwrap(), "sample-repo");
        assert_eq!(detect_current_branch(dir.path()).unwrap(), "feat/auto-detect");

        // `factory` remote takes precedence over `origin`.
        run(&["remote", "add", "factory", "git@git.zt:hanzoai/factory-repo.git"]);
        assert_eq!(detect_repo_name(dir.path()).unwrap(), "factory-repo");
    }

    #[test]
    fn every_pr_action_builds_exact_route_method_query_and_body() {
        // list
        let p = TestPrCli::try_parse_from(["pr", "list", "--state", "open", "--json"]).unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.path, "/v1/git/repos/cli/pulls");
        assert_eq!(r.query, vec!["state=open"]);
        assert_eq!(r.body, None);

        // get
        let p = TestPrCli::try_parse_from(["pr", "get", "42", "--repo", "cloud"]).unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.path, "/v1/git/repos/cloud/pulls/42");
        assert!(r.query.is_empty());
        assert_eq!(r.body, None);

        // open (defaults head to current branch)
        let p = TestPrCli::try_parse_from([
            "pr", "open", "--title", "Add PR CLI", "--body", "Details", "--base", "main",
        ])
        .unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::POST);
        assert_eq!(r.path, "/v1/git/repos/cli/pulls");
        assert_eq!(
            r.body,
            Some(json!({
                "title": "Add PR CLI",
                "head": "feat/pr-support",
                "body": "Details",
                "base": "main",
            }))
        );

        // update
        let p = TestPrCli::try_parse_from([
            "pr", "update", "7", "--title", "New", "--body", "B", "--base", "release", "--state",
            "closed",
        ])
        .unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::PATCH);
        assert_eq!(r.path, "/v1/git/repos/cli/pulls/7");
        assert_eq!(
            r.body,
            Some(json!({
                "title": "New",
                "body": "B",
                "base": "release",
                "state": "closed",
            }))
        );

        // update with no fields fails
        let empty = TestPrCli::try_parse_from(["pr", "update", "7"]).unwrap();
        assert!(build_pr_request(&empty.cmd, &fake_repo, &fake_branch).is_err());

        // close, reopen, merge, diff
        for (verb, method, suffix) in [
            ("close", Method::POST, "/close"),
            ("reopen", Method::POST, "/reopen"),
            ("merge", Method::POST, "/merge"),
            ("diff", Method::GET, "/diff"),
        ] {
            let p = TestPrCli::try_parse_from(["pr", verb, "9"]).unwrap();
            let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
            assert_eq!(r.method, method, "pr {verb}");
            assert_eq!(r.path, format!("/v1/git/repos/cli/pulls/9{suffix}"), "pr {verb}");
            assert_eq!(r.body, None);
        }

        // comment + comments
        let p = TestPrCli::try_parse_from(["pr", "comment", "9", "--body", "LGTM"]).unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::POST);
        assert_eq!(r.path, "/v1/git/repos/cli/pulls/9/comments");
        assert_eq!(r.body, Some(json!({ "body": "LGTM" })));

        let p = TestPrCli::try_parse_from(["pr", "comments", "9"]).unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.path, "/v1/git/repos/cli/pulls/9/comments");

        // review + reviews
        let p = TestPrCli::try_parse_from([
            "pr",
            "review",
            "9",
            "--state",
            "approved",
            "--body",
            "Ship it",
        ])
        .unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::POST);
        assert_eq!(r.path, "/v1/git/repos/cli/pulls/9/reviews");
        assert_eq!(
            r.body,
            Some(json!({ "state": "approved", "body": "Ship it" }))
        );

        let p = TestPrCli::try_parse_from(["pr", "reviews", "9"]).unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.path, "/v1/git/repos/cli/pulls/9/reviews");

        // ref delete
        let p = TestPrCli::try_parse_from([
            "pr",
            "ref",
            "delete",
            "refs/heads/feat/old",
            "--repo",
            "hanzoai/cli",
        ])
        .unwrap();
        let r = build_pr_request(&p.cmd, &fake_repo, &fake_branch).unwrap();
        assert_eq!(r.method, Method::DELETE);
        assert_eq!(r.path, "/v1/git/repos/cli/refs");
        assert_eq!(r.query, vec!["ref=refs/heads/feat/old"]);
        assert_eq!(r.body, None);

        // invalid review state rejected by clap
        assert!(
            TestPrCli::try_parse_from(["pr", "review", "9", "--state", "bogus"]).is_err()
        );
    }

    #[test]
    fn every_issue_action_builds_exact_route_method_query_and_body() {
        // list with state + label
        let p = TestIssueCli::try_parse_from([
            "issue", "list", "--state", "open", "--label", "bug", "--json",
        ])
        .unwrap();
        let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.path, "/v1/git/repos/cli/issues");
        assert_eq!(r.query, vec!["state=open", "label=bug"]);
        assert_eq!(r.body, None);

        // get
        let p = TestIssueCli::try_parse_from(["issue", "get", "3"]).unwrap();
        let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.path, "/v1/git/repos/cli/issues/3");

        // open with repeatable --label
        let p = TestIssueCli::try_parse_from([
            "issue", "open", "--title", "Cold cache", "--body", "Repro", "--label", "bug",
            "--label", "perf",
        ])
        .unwrap();
        let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
        assert_eq!(r.method, Method::POST);
        assert_eq!(r.path, "/v1/git/repos/cli/issues");
        assert_eq!(
            r.body,
            Some(json!({
                "title": "Cold cache",
                "body": "Repro",
                "labels": ["bug", "perf"],
            }))
        );

        // update without --label omits `labels` from PATCH body
        let p = TestIssueCli::try_parse_from([
            "issue", "update", "3", "--title", "Fixed title", "--state", "closed",
        ])
        .unwrap();
        let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
        assert_eq!(r.method, Method::PATCH);
        assert_eq!(r.path, "/v1/git/repos/cli/issues/3");
        assert_eq!(
            r.body,
            Some(json!({
                "title": "Fixed title",
                "state": "closed",
            }))
        );

        // update with --label includes `labels`
        let p = TestIssueCli::try_parse_from([
            "issue", "update", "3", "--label", "resolved", "--label", "v1",
        ])
        .unwrap();
        let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
        assert_eq!(r.body, Some(json!({ "labels": ["resolved", "v1"] })));

        // update with no fields fails
        let empty = TestIssueCli::try_parse_from(["issue", "update", "3"]).unwrap();
        assert!(build_issue_request(&empty.cmd, &fake_repo).is_err());

        // close + reopen
        for (verb, suffix) in [("close", "/close"), ("reopen", "/reopen")] {
            let p = TestIssueCli::try_parse_from(["issue", verb, "3"]).unwrap();
            let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
            assert_eq!(r.method, Method::POST);
            assert_eq!(r.path, format!("/v1/git/repos/cli/issues/3{suffix}"));
            assert_eq!(r.body, None);
        }

        // comment + comments
        let p = TestIssueCli::try_parse_from(["issue", "comment", "3", "--body", "Investigating"])
            .unwrap();
        let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
        assert_eq!(r.method, Method::POST);
        assert_eq!(r.path, "/v1/git/repos/cli/issues/3/comments");
        assert_eq!(r.body, Some(json!({ "body": "Investigating" })));

        let p = TestIssueCli::try_parse_from(["issue", "comments", "3"]).unwrap();
        let r = build_issue_request(&p.cmd, &fake_repo).unwrap();
        assert_eq!(r.method, Method::GET);
        assert_eq!(r.path, "/v1/git/repos/cli/issues/3/comments");
    }

    #[tokio::test]
    async fn execute_pr_delete_ref_handles_204_and_encodes_ref_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            req_text
        });

        let seam = Seam::for_http_test(format!("http://{addr}"), "tok-test", Some("hanzoai".into()));
        let cmd = PrCommands::Ref {
            command: RefCommands::Delete {
                git_ref: "refs/heads/feat/clean".to_string(),
                repo: Some("cli".to_string()),
                json: true,
            },
        };
        let req = build_pr_request(&cmd, &fake_repo, &fake_branch).unwrap();
        execute_pr(&seam, &cmd, &req).await.unwrap();

        let raw = server.await.unwrap();
        let first_line = raw.lines().next().unwrap_or("");
        assert_eq!(
            first_line,
            "DELETE /v1/git/repos/cli/refs?ref=refs%2Fheads%2Ffeat%2Fclean HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn execute_issue_open_sends_post_json_and_accepts_201() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp_body = json!({
                "number": 5,
                "repo": "cli",
                "title": "Test issue",
                "state": "open",
                "labels": ["bug"]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            req_text
        });

        let seam = Seam::for_http_test(format!("http://{addr}"), "tok-test", Some("hanzoai".into()));
        let cmd = IssueCommands::Open {
            title: "Test issue".to_string(),
            body: Some("Body text".to_string()),
            labels: vec!["bug".to_string()],
            repo: Some("cli".to_string()),
            json: true,
        };
        let req = build_issue_request(&cmd, &fake_repo).unwrap();
        execute_issue(&seam, &cmd, &req).await.unwrap();

        let raw = server.await.unwrap();
        let first_line = raw.lines().next().unwrap_or("");
        assert_eq!(first_line, "POST /v1/git/repos/cli/issues HTTP/1.1");
        assert!(raw.contains("\"title\":\"Test issue\""), "{raw}");
        assert!(raw.contains("\"labels\":[\"bug\"]"), "{raw}");
    }
}
