//! Canonical Hanzo Cloud Business OS commands (HIP-1505):
//! - `hanzo cloud plugins` (`/v1/plugins`: list, create, get, tools, discover, call, delete)
//! - `hanzo cloud sync` (`/v1/sync`: list --refresh, get --refresh, create, update, run, webhook, delete)
//! - `hanzo cloud autopilot` (`/v1/autopilot`: rules, compile, compile-flow, flows, runs)

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use hanzo_client::Method;
use serde_json::{json, Map, Value};

use crate::commands::product::{enc, Seam};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

async fn open(cfg: &mut Config) -> Result<Seam> {
    Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await
}

fn emit(val: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn load_json_input(data: Option<&str>, file: Option<&PathBuf>) -> Result<Value> {
    match (data, file) {
        (Some(raw), None) => serde_json::from_str(raw).context("parsing inline --data JSON"),
        (None, Some(path)) => {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("reading JSON file {}", path.display()))?;
            serde_json::from_str(&raw)
                .with_context(|| format!("parsing JSON file {}", path.display()))
        }
        (Some(_), Some(_)) => bail!("pass either `--data` or `--file`, not both"),
        (None, None) => bail!("pass `--data <JSON>` or `--file <PATH>`"),
    }
}

// ── `hanzo cloud plugins` (`/v1/plugins`) ────────────────────────────────────

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginKind {
    Native,
    Oauth,
    Key,
    Channel,
    Mcp,
}

impl PluginKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Oauth => "oauth",
            Self::Key => "key",
            Self::Channel => "channel",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Args, Debug, Clone)]
#[command(args_conflicts_with_subcommands = true)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub command: Option<PluginsCommand>,

    /// Filter by canonical plugin kind (`native`, `oauth`, `key`, `channel`, `mcp`)
    #[arg(long, value_enum, ignore_case = true)]
    pub kind: Option<PluginKind>,

    /// Trigger on-demand, singleflight-coalesced MCP discovery before listing
    #[arg(long)]
    pub refresh: bool,

    /// Emit raw JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone)]
pub enum PluginsCommand {
    /// List org-scoped plugins (`GET /v1/plugins`)
    #[command(visible_alias = "ls")]
    List {
        /// Filter by canonical plugin kind (`native`, `oauth`, `key`, `channel`, `mcp`)
        #[arg(long, value_enum, ignore_case = true)]
        kind: Option<PluginKind>,
        /// Trigger on-demand MCP tools/list discovery before returning
        #[arg(long)]
        refresh: bool,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Register or update an org-scoped plugin (`POST /v1/plugins`)
    Create {
        /// Human-readable display name
        #[arg(long)]
        name: String,
        /// Canonical plugin kind (`native`, `oauth`, `key`, `channel`, `mcp`)
        #[arg(long, value_enum, ignore_case = true)]
        kind: PluginKind,
        /// Optional stable slug (`[a-z0-9][a-z0-9_-]{0,63}`)
        #[arg(long)]
        id: Option<String>,
        /// Optional plugin description
        #[arg(long)]
        description: Option<String>,
        /// Remote MCP JSON-RPC HTTP(S) endpoint (required for `kind=mcp`)
        #[arg(long)]
        endpoint: Option<String>,
        /// HTTP header injected with KMS secret (default: `Authorization`)
        #[arg(long = "auth-header")]
        auth_header: Option<String>,
        /// Existing tenant KMS secret reference (`orgs/<org>/...`)
        #[arg(long = "auth-ref")]
        auth_ref: Option<String>,
        /// Write-only secret value sealed immediately into org KMS
        #[arg(long = "auth-secret")]
        auth_secret: Option<String>,
        /// Run immediate singleflight MCP tools/list discovery during registration
        #[arg(long)]
        discover: bool,
        /// Whether the plugin starts enabled (defaults to true)
        #[arg(long)]
        enabled: Option<bool>,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Fetch one plugin by ID (`GET /v1/plugins/{id}`)
    Get {
        id: String,
        /// Trigger on-demand MCP discovery before returning
        #[arg(long)]
        refresh: bool,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// List projected MCP tools across enabled `mcp` plugins (`GET /v1/plugins/tools`)
    Tools {
        /// Re-discover tools via singleflight coalescing before listing
        #[arg(long)]
        refresh: bool,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Trigger on-demand MCP tools/list discovery for one plugin (`POST /v1/plugins/{id}/discover`)
    Discover {
        id: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Invoke a remote MCP plugin tool (`POST /v1/plugins/{id}/call`)
    Call {
        id: String,
        /// Remote MCP tool name (unqualified or `<id>_<toolName>`)
        #[arg(long)]
        tool: String,
        /// Tool arguments JSON object
        #[arg(long, default_value = "{}")]
        args: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete a plugin by ID (`DELETE /v1/plugins/{id}`)
    #[command(visible_alias = "rm")]
    Delete {
        id: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn plugins_list_query(kind: Option<PluginKind>, refresh: bool) -> Vec<String> {
    let mut query = Vec::new();
    if let Some(k) = kind {
        query.push(format!("kind={}", k.as_str()));
    }
    if refresh {
        query.push("refresh=true".to_string());
    }
    query
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_plugin_create_body(
    name: &str,
    kind: PluginKind,
    id: Option<&str>,
    description: Option<&str>,
    endpoint: Option<&str>,
    auth_header: Option<&str>,
    auth_ref: Option<&str>,
    auth_secret: Option<&str>,
    discover: bool,
    enabled: Option<bool>,
) -> Value {
    let mut body = Map::new();
    body.insert("name".into(), json!(name.trim()));
    body.insert("kind".into(), json!(kind.as_str()));
    for (k, v) in [
        ("id", id),
        ("description", description),
        ("endpoint", endpoint),
        ("authHeader", auth_header),
        ("authRef", auth_ref),
        ("authSecret", auth_secret),
    ] {
        if let Some(s) = v.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert(k.into(), json!(s));
        }
    }
    if discover {
        body.insert("discover".into(), Value::Bool(true));
    }
    if let Some(en) = enabled {
        body.insert("enabled".into(), Value::Bool(en));
    }
    Value::Object(body)
}

pub(crate) async fn run_plugins_with_seam(seam: &Seam, args: PluginsArgs) -> Result<Value> {
    match args.command {
        None => {
            let q = plugins_list_query(args.kind, args.refresh);
            seam.send_json(Method::GET, "/v1/plugins", &q, None, "list plugins")
                .await
        }
        Some(PluginsCommand::List { kind, refresh, .. }) => {
            let q = plugins_list_query(kind, refresh);
            seam.send_json(Method::GET, "/v1/plugins", &q, None, "list plugins")
                .await
        }
        Some(PluginsCommand::Create {
            name,
            kind,
            id,
            description,
            endpoint,
            auth_header,
            auth_ref,
            auth_secret,
            discover,
            enabled,
            ..
        }) => {
            let body = build_plugin_create_body(
                &name,
                kind,
                id.as_deref(),
                description.as_deref(),
                endpoint.as_deref(),
                auth_header.as_deref(),
                auth_ref.as_deref(),
                auth_secret.as_deref(),
                discover,
                enabled,
            );
            seam.send_json(Method::POST, "/v1/plugins", &[], Some(body), "create plugin")
                .await
        }
        Some(PluginsCommand::Get { id, refresh, .. }) => {
            let path = format!("/v1/plugins/{}", enc(id.trim()));
            let q = if refresh {
                vec!["refresh=true".to_string()]
            } else {
                Vec::new()
            };
            seam.send_json(Method::GET, &path, &q, None, "get plugin")
                .await
        }
        Some(PluginsCommand::Tools { refresh, .. }) => {
            let q = if refresh {
                vec!["refresh=true".to_string()]
            } else {
                Vec::new()
            };
            seam.send_json(Method::GET, "/v1/plugins/tools", &q, None, "list plugin tools")
                .await
        }
        Some(PluginsCommand::Discover { id, .. }) => {
            let path = format!("/v1/plugins/{}/discover", enc(id.trim()));
            seam.send_json(Method::POST, &path, &[], Some(json!({})), "discover plugin tools")
                .await
        }
        Some(PluginsCommand::Call { id, tool, args, .. }) => {
            let parsed: Value = serde_json::from_str(&args).context("parsing --args JSON")?;
            let path = format!("/v1/plugins/{}/call", enc(id.trim()));
            let body = json!({ "tool": tool.trim(), "arguments": parsed });
            seam.send_json(Method::POST, &path, &[], Some(body), "call plugin tool")
                .await
        }
        Some(PluginsCommand::Delete { id, .. }) => {
            let path = format!("/v1/plugins/{}", enc(id.trim()));
            seam.send_json(Method::DELETE, &path, &[], None, "delete plugin")
                .await
        }
    }
}

pub async fn run_plugins(cfg: &mut Config, args: PluginsArgs) -> Result<()> {
    let seam = open(cfg).await?;
    let val = run_plugins_with_seam(&seam, args).await?;
    emit(&val)
}

// ── `hanzo cloud sync` (`/v1/sync`) ──────────────────────────────────────────

#[derive(Args, Debug, Clone)]
#[command(args_conflicts_with_subcommands = true)]
pub struct SyncArgs {
    #[command(subcommand)]
    pub command: Option<SyncCommand>,

    /// Trigger on-demand, non-blocking, idempotent reconcile before listing
    #[arg(long)]
    pub refresh: bool,

    /// Emit raw JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone)]
pub enum SyncCommand {
    /// List org sync links (`GET /v1/sync`)
    #[command(visible_alias = "ls")]
    List {
        /// Trigger on-demand, singleflight-coalesced reconcile (`?refresh=true`)
        #[arg(long)]
        refresh: bool,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Fetch one sync link by ID (`GET /v1/sync/{id}`)
    Get {
        id: String,
        /// Trigger on-demand, singleflight-coalesced reconcile (`?refresh=true`)
        #[arg(long)]
        refresh: bool,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Declare or upsert a sync link (`POST /v1/sync`)
    Create {
        /// Sync kind (`git`, `collab`, `ci`, `drive`, `mail`, `crm`, `cms`)
        #[arg(long, default_value = "git")]
        kind: String,
        /// Source platform provider (e.g. `github`, `gitlab`, `google-drive`)
        #[arg(long = "source-provider")]
        source_provider: String,
        /// Source locator (URL, folder, mailbox, space)
        #[arg(long = "source-locator")]
        source_locator: String,
        /// Optional source connector name
        #[arg(long = "source-connector")]
        source_connector: Option<String>,
        /// Target platform provider (defaults to native Hanzo plane)
        #[arg(long = "target-provider")]
        target_provider: Option<String>,
        /// Target locator
        #[arg(long = "target-locator")]
        target_locator: Option<String>,
        /// Optional target connector name
        #[arg(long = "target-connector")]
        target_connector: Option<String>,
        /// Direction: `both`, `pull`, `push`, or `off`
        #[arg(long)]
        direction: Option<String>,
        /// Trigger: `webhook` or `manual`
        #[arg(long)]
        trigger: Option<String>,
        /// Loop-guard actor identity
        #[arg(long)]
        actor: Option<String>,
        /// Reconcile once immediately after upsert
        #[arg(long)]
        run: bool,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Update a sync link's policy (`PATCH /v1/sync/{id}`)
    Update {
        id: String,
        #[arg(long)]
        direction: Option<String>,
        #[arg(long)]
        trigger: Option<String>,
        #[arg(long)]
        actor: Option<String>,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Trigger an immediate manual reconcile (`POST /v1/sync/{id}/run`)
    Run {
        id: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Ingest an idempotent event-driven sync webhook (`POST /v1/sync/webhook`)
    Webhook {
        /// Sync kind (`git`, `collab`, `ci`, `drive`, `mail`, `crm`, `cms`)
        #[arg(long)]
        kind: String,
        /// Upstream provider (e.g. `google-drive`, `gmail`, `github`)
        #[arg(long)]
        provider: String,
        #[arg(long)]
        locator: Option<String>,
        #[arg(long = "ref")]
        ref_name: Option<String>,
        #[arg(long)]
        after: Option<String>,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long = "source-event-id")]
        source_event_id: Option<String>,
        #[arg(long = "idempotency-key")]
        idempotency_key: Option<String>,
        /// Optional normalized JSON event payload object
        #[arg(long)]
        payload: Option<String>,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a sync link (`DELETE /v1/sync/{id}`)
    #[command(visible_alias = "rm")]
    Delete {
        id: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
}

pub(crate) async fn run_sync_with_seam(seam: &Seam, args: SyncArgs) -> Result<Value> {
    match args.command {
        None => {
            let q = if args.refresh {
                vec!["refresh=true".to_string()]
            } else {
                Vec::new()
            };
            seam.send_json(Method::GET, "/v1/sync", &q, None, "list syncs")
                .await
        }
        Some(SyncCommand::List { refresh, .. }) => {
            let q = if refresh {
                vec!["refresh=true".to_string()]
            } else {
                Vec::new()
            };
            seam.send_json(Method::GET, "/v1/sync", &q, None, "list syncs")
                .await
        }
        Some(SyncCommand::Get { id, refresh, .. }) => {
            let path = format!("/v1/sync/{}", enc(id.trim()));
            let q = if refresh {
                vec!["refresh=true".to_string()]
            } else {
                Vec::new()
            };
            seam.send_json(Method::GET, &path, &q, None, "get sync")
                .await
        }
        Some(SyncCommand::Create {
            kind,
            source_provider,
            source_locator,
            source_connector,
            target_provider,
            target_locator,
            target_connector,
            direction,
            trigger,
            actor,
            run,
            ..
        }) => {
            let mut src = Map::new();
            src.insert("provider".into(), json!(source_provider.trim()));
            src.insert("locator".into(), json!(source_locator.trim()));
            if let Some(c) = source_connector.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                src.insert("connector".into(), json!(c));
            }
            let mut body = Map::new();
            body.insert("kind".into(), json!(kind.trim()));
            body.insert("source".into(), Value::Object(src));
            let mut tgt = Map::new();
            if let Some(p) = target_provider.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                tgt.insert("provider".into(), json!(p));
            }
            if let Some(l) = target_locator.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                tgt.insert("locator".into(), json!(l));
            }
            if let Some(c) = target_connector.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                tgt.insert("connector".into(), json!(c));
            }
            if !tgt.is_empty() {
                body.insert("target".into(), Value::Object(tgt));
            }
            for (k, v) in [
                ("direction", direction.as_deref()),
                ("trigger", trigger.as_deref()),
                ("actor", actor.as_deref()),
            ] {
                if let Some(s) = v.map(str::trim).filter(|s| !s.is_empty()) {
                    body.insert(k.into(), json!(s));
                }
            }
            if run {
                body.insert("run".into(), Value::Bool(true));
            }
            seam.send_json(Method::POST, "/v1/sync", &[], Some(Value::Object(body)), "create sync")
                .await
        }
        Some(SyncCommand::Update {
            id,
            direction,
            trigger,
            actor,
            ..
        }) => {
            let mut body = Map::new();
            for (k, v) in [
                ("direction", direction.as_deref()),
                ("trigger", trigger.as_deref()),
                ("actor", actor.as_deref()),
            ] {
                if let Some(s) = v.map(str::trim).filter(|s| !s.is_empty()) {
                    body.insert(k.into(), json!(s));
                }
            }
            if body.is_empty() {
                bail!("pass at least one field (`--direction`, `--trigger`, or `--actor`)");
            }
            let path = format!("/v1/sync/{}", enc(id.trim()));
            seam.send_json(Method::PATCH, &path, &[], Some(Value::Object(body)), "update sync")
                .await
        }
        Some(SyncCommand::Run { id, .. }) => {
            let path = format!("/v1/sync/{}/run", enc(id.trim()));
            seam.send_json(Method::POST, &path, &[], Some(json!({})), "run sync")
                .await
        }
        Some(SyncCommand::Webhook {
            kind,
            provider,
            locator,
            ref_name,
            after,
            actor,
            source_event_id,
            idempotency_key,
            payload,
            ..
        }) => {
            let mut body = Map::new();
            body.insert("kind".into(), json!(kind.trim()));
            body.insert("provider".into(), json!(provider.trim()));
            for (k, v) in [
                ("locator", locator.as_deref()),
                ("ref", ref_name.as_deref()),
                ("after", after.as_deref()),
                ("actor", actor.as_deref()),
                ("sourceEventId", source_event_id.as_deref()),
                ("idempotencyKey", idempotency_key.as_deref()),
            ] {
                if let Some(s) = v.map(str::trim).filter(|s| !s.is_empty()) {
                    body.insert(k.into(), json!(s));
                }
            }
            if let Some(raw) = payload.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let parsed: Value = serde_json::from_str(raw).context("parsing --payload JSON")?;
                body.insert("payload".into(), parsed);
            }
            seam.send_json(
                Method::POST,
                "/v1/sync/webhook",
                &[],
                Some(Value::Object(body)),
                "ingest sync webhook",
            )
            .await
        }
        Some(SyncCommand::Delete { id, .. }) => {
            let path = format!("/v1/sync/{}", enc(id.trim()));
            seam.send_json(Method::DELETE, &path, &[], None, "delete sync")
                .await
        }
    }
}

pub async fn run_sync(cfg: &mut Config, args: SyncArgs) -> Result<()> {
    let seam = open(cfg).await?;
    let val = run_sync_with_seam(&seam, args).await?;
    emit(&val)
}

// ── `hanzo cloud autopilot` (`/v1/autopilot`) ────────────────────────────────

#[derive(Args, Debug, Clone)]
#[command(args_conflicts_with_subcommands = true)]
pub struct AutopilotArgs {
    #[command(subcommand)]
    pub command: Option<AutopilotCommand>,

    /// Emit raw JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug, Clone)]
pub enum AutopilotCommand {
    /// Manage declarative IFTTT autopilot rules (`/v1/autopilot/rules`)
    Rules {
        #[command(subcommand)]
        command: Option<AutopilotRuleCommand>,
    },
    /// Compile a declarative IFTTT rule JSON onto `/v1/flows` (`POST /v1/autopilot/compile`)
    Compile {
        /// Inline rule JSON (`{"name":...,"if":...,"then":[...]}`)
        #[arg(long)]
        data: Option<String>,
        /// Path to rule JSON file
        #[arg(long)]
        file: Option<PathBuf>,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Compile an existing autopilot flow into its `hanzo.flow/v1` graph (`GET /v1/autopilot/flows/{id}/compile`)
    #[command(name = "compile-flow")]
    CompileFlow {
        id: String,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage autopilot flows (`/v1/autopilot/flows`)
    Flows {
        #[command(subcommand)]
        command: Option<AutopilotFlowCommand>,
    },
    /// Inspect autopilot execution runs (`/v1/autopilot/runs`)
    Runs {
        #[command(subcommand)]
        command: Option<AutopilotRunCommand>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum AutopilotRuleCommand {
    /// List autopilot rules (`GET /v1/autopilot/rules`)
    #[command(visible_alias = "ls")]
    List,
    /// Create an autopilot rule from JSON (`POST /v1/autopilot/rules`)
    Create {
        #[arg(long)]
        data: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Get one autopilot rule (`GET /v1/autopilot/rules/{id}`)
    Get { id: String },
    /// Delete an autopilot rule (`DELETE /v1/autopilot/rules/{id}`)
    #[command(visible_alias = "rm")]
    Delete { id: String },
}

#[derive(Subcommand, Debug, Clone)]
pub enum AutopilotFlowCommand {
    /// List autopilot flows (`GET /v1/autopilot/flows`)
    #[command(visible_alias = "ls")]
    List,
    /// Get one flow (`GET /v1/autopilot/flows/{id}`)
    Get { id: String },
    /// Trigger one flow (`POST /v1/autopilot/flows/{id}/run`)
    Run {
        id: String,
        #[arg(long)]
        data: Option<String>,
    },
    /// Enable one flow (`POST /v1/autopilot/flows/{id}/enable`)
    Enable { id: String },
    /// Disable one flow (`POST /v1/autopilot/flows/{id}/disable`)
    Disable { id: String },
    /// Delete one flow (`DELETE /v1/autopilot/flows/{id}`)
    #[command(visible_alias = "rm")]
    Delete { id: String },
}

#[derive(Subcommand, Debug, Clone)]
pub enum AutopilotRunCommand {
    /// List recent runs (`GET /v1/autopilot/runs`)
    #[command(visible_alias = "ls")]
    List,
    /// Get one run (`GET /v1/autopilot/runs/{id}`)
    Get { id: String },
}

pub(crate) async fn run_autopilot_with_seam(seam: &Seam, args: AutopilotArgs) -> Result<Value> {
    match args.command {
        None => {
            seam.send_json(Method::GET, "/v1/autopilot/rules", &[], None, "list autopilot rules")
                .await
        }
        Some(AutopilotCommand::Rules { command }) => match command {
            None | Some(AutopilotRuleCommand::List) => {
                seam.send_json(Method::GET, "/v1/autopilot/rules", &[], None, "list autopilot rules")
                    .await
            }
            Some(AutopilotRuleCommand::Create { data, file }) => {
                let body = load_json_input(data.as_deref(), file.as_ref())?;
                seam.send_json(
                    Method::POST,
                    "/v1/autopilot/rules",
                    &[],
                    Some(body),
                    "create autopilot rule",
                )
                .await
            }
            Some(AutopilotRuleCommand::Get { id }) => {
                let path = format!("/v1/autopilot/rules/{}", enc(id.trim()));
                seam.send_json(Method::GET, &path, &[], None, "get autopilot rule")
                    .await
            }
            Some(AutopilotRuleCommand::Delete { id }) => {
                let path = format!("/v1/autopilot/rules/{}", enc(id.trim()));
                seam.send_json(Method::DELETE, &path, &[], None, "delete autopilot rule")
                    .await
            }
        },
        Some(AutopilotCommand::Compile { data, file, .. }) => {
            let body = load_json_input(data.as_deref(), file.as_ref())?;
            seam.send_json(
                Method::POST,
                "/v1/autopilot/compile",
                &[],
                Some(body),
                "compile autopilot rule",
            )
            .await
        }
        Some(AutopilotCommand::CompileFlow { id, .. }) => {
            let path = format!("/v1/autopilot/flows/{}/compile", enc(id.trim()));
            seam.send_json(Method::GET, &path, &[], None, "compile autopilot flow")
                .await
        }
        Some(AutopilotCommand::Flows { command }) => match command {
            None | Some(AutopilotFlowCommand::List) => {
                seam.send_json(Method::GET, "/v1/autopilot/flows", &[], None, "list autopilot flows")
                    .await
            }
            Some(AutopilotFlowCommand::Get { id }) => {
                let path = format!("/v1/autopilot/flows/{}", enc(id.trim()));
                seam.send_json(Method::GET, &path, &[], None, "get autopilot flow")
                    .await
            }
            Some(AutopilotFlowCommand::Run { id, data }) => {
                let body = match data.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw) => serde_json::from_str(raw).context("parsing --data JSON")?,
                    None => json!({}),
                };
                let path = format!("/v1/autopilot/flows/{}/run", enc(id.trim()));
                seam.send_json(Method::POST, &path, &[], Some(body), "run autopilot flow")
                    .await
            }
            Some(AutopilotFlowCommand::Enable { id }) => {
                let path = format!("/v1/autopilot/flows/{}/enable", enc(id.trim()));
                seam.send_json(Method::POST, &path, &[], Some(json!({})), "enable autopilot flow")
                    .await
            }
            Some(AutopilotFlowCommand::Disable { id }) => {
                let path = format!("/v1/autopilot/flows/{}/disable", enc(id.trim()));
                seam.send_json(Method::POST, &path, &[], Some(json!({})), "disable autopilot flow")
                    .await
            }
            Some(AutopilotFlowCommand::Delete { id }) => {
                let path = format!("/v1/autopilot/flows/{}", enc(id.trim()));
                seam.send_json(Method::DELETE, &path, &[], None, "delete autopilot flow")
                    .await
            }
        },
        Some(AutopilotCommand::Runs { command }) => match command {
            None | Some(AutopilotRunCommand::List) => {
                seam.send_json(Method::GET, "/v1/autopilot/runs", &[], None, "list autopilot runs")
                    .await
            }
            Some(AutopilotRunCommand::Get { id }) => {
                let path = format!("/v1/autopilot/runs/{}", enc(id.trim()));
                seam.send_json(Method::GET, &path, &[], None, "get autopilot run")
                    .await
            }
        },
    }
}

pub async fn run_autopilot(cfg: &mut Config, args: AutopilotArgs) -> Result<()> {
    let seam = open(cfg).await?;
    let val = run_autopilot_with_seam(&seam, args).await?;
    emit(&val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock(
        expected_method: &'static str,
        expected_target: &'static str,
        response_body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("");
            assert!(
                first.starts_with(&format!("{expected_method} {expected_target} ")),
                "unexpected request line: {first} (expected {expected_method} {expected_target})"
            );
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
            req
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn parses_cloud_plugins_sync_autopilot_and_post_commands() {
        for argv in [
            &["hanzo", "cloud", "plugins", "list", "--kind", "mcp", "--refresh"][..],
            &["hanzo", "cloud", "plugins", "create", "--name", "Linear", "--kind", "mcp", "--endpoint", "https://mcp.example.com", "--discover"][..],
            &["hanzo", "cloud", "plugins", "get", "plg_1", "--refresh"][..],
            &["hanzo", "cloud", "plugins", "tools", "--refresh"][..],
            &["hanzo", "cloud", "plugins", "discover", "plg_1"][..],
            &["hanzo", "cloud", "plugins", "call", "plg_1", "--tool", "search", "--args", r#"{"q":"hi"}"#][..],
            &["hanzo", "cloud", "plugins", "delete", "plg_1"][..],
            &["hanzo", "cloud", "sync", "list", "--refresh"][..],
            &["hanzo", "cloud", "sync", "get", "syn_1", "--refresh"][..],
            &["hanzo", "cloud", "sync", "run", "syn_1"][..],
            &["hanzo", "cloud", "sync", "webhook", "--kind", "drive", "--provider", "google-drive", "--source-event-id", "ev_1"][..],
            &["hanzo", "cloud", "autopilot", "rules", "list"][..],
            &["hanzo", "cloud", "autopilot", "compile", "--data", r#"{"name":"r1","if":{},"then":[]}"#][..],
            &["hanzo", "cloud", "autopilot", "compile-flow", "flw_1"][..],
            &["hanzo", "cloud", "post", "channels"][..],
            &["hanzo", "cloud", "post", "update", "pst_1", "--content", "updated"][..],
        ] {
            crate::Cli::try_parse_from(argv)
                .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn plugins_sync_and_autopilot_hit_canonical_endpoints() {
        // 1. GET /v1/plugins?kind=mcp&refresh=true
        let (base, srv) = spawn_mock(
            "GET",
            "/v1/plugins?kind=mcp&refresh=true",
            r#"{"data":[{"id":"plg_1","kind":"mcp","name":"Docs"}],"total":1}"#,
        )
        .await;
        let seam = Seam::for_http_test(&base, "tok", Some("hanzo".into()));
        let res = run_plugins_with_seam(
            &seam,
            PluginsArgs {
                command: Some(PluginsCommand::List {
                    kind: Some(PluginKind::Mcp),
                    refresh: true,
                    json: true,
                }),
                kind: None,
                refresh: false,
                json: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(res["total"], 1);
        srv.await.unwrap();

        // 2. POST /v1/plugins/{id}/call
        let (base, srv) = spawn_mock(
            "POST",
            "/v1/plugins/plg_1/call",
            r#"{"pluginId":"plg_1","tool":"search","result":{"ok":true}}"#,
        )
        .await;
        let seam = Seam::for_http_test(&base, "tok", Some("hanzo".into()));
        let res = run_plugins_with_seam(
            &seam,
            PluginsArgs {
                command: Some(PluginsCommand::Call {
                    id: "plg_1".into(),
                    tool: "search".into(),
                    args: r#"{"q":"zen7"}"#.into(),
                    json: true,
                }),
                kind: None,
                refresh: false,
                json: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(res["tool"], "search");
        let req = srv.await.unwrap();
        assert!(req.contains(r#""tool":"search""#));

        // 3. GET /v1/sync?refresh=true
        let (base, srv) = spawn_mock("GET", "/v1/sync?refresh=true", r#"{"data":[]}"#).await;
        let seam = Seam::for_http_test(&base, "tok", Some("hanzo".into()));
        let res = run_sync_with_seam(
            &seam,
            SyncArgs {
                command: Some(SyncCommand::List {
                    refresh: true,
                    json: true,
                }),
                refresh: false,
                json: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(res["data"], json!([]));
        srv.await.unwrap();

        // 4. POST /v1/sync/webhook
        let (base, srv) =
            spawn_mock("POST", "/v1/sync/webhook", r#"{"ran":1,"skipped":0}"#).await;
        let seam = Seam::for_http_test(&base, "tok", Some("hanzo".into()));
        let res = run_sync_with_seam(
            &seam,
            SyncArgs {
                command: Some(SyncCommand::Webhook {
                    kind: "drive".into(),
                    provider: "google-drive".into(),
                    locator: Some("folder-1".into()),
                    ref_name: None,
                    after: Some("cur-9".into()),
                    actor: None,
                    source_event_id: Some("ev_9".into()),
                    idempotency_key: Some("idem_9".into()),
                    payload: Some(r#"{"title":"Spec"}"#.into()),
                    json: true,
                }),
                refresh: false,
                json: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(res["ran"], 1);
        let req = srv.await.unwrap();
        assert!(req.contains(r#""sourceEventId":"ev_9""#));

        // 5. POST /v1/autopilot/compile
        let (base, srv) = spawn_mock(
            "POST",
            "/v1/autopilot/compile",
            r#"{"name":"on-push","graph":{"schema":"hanzo.flow/v1","nodes":[],"edges":[]}}"#,
        )
        .await;
        let seam = Seam::for_http_test(&base, "tok", Some("hanzo".into()));
        let res = run_autopilot_with_seam(
            &seam,
            AutopilotArgs {
                command: Some(AutopilotCommand::Compile {
                    data: Some(r#"{"name":"on-push","if":{"kind":"event"},"then":[]}"#.into()),
                    file: None,
                    json: true,
                }),
                json: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(res["graph"]["schema"], "hanzo.flow/v1");
        srv.await.unwrap();
    }
}
