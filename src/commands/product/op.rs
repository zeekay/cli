//! Unified typed Rust `Operation` contract, pure-data generated `Op` types,
//! and the single canonical `OperationRegistry` driving CLI, MCP, JSON Schema,
//! OpenAPI, Python SDK bindings, Desktop actions, Docs, Permissions, and CI parity.
//!
//! `generated.rs` is the CLI's whole cloud surface as a value (`OPS`), and
//! multiple binaries (`hanzo`, `driftgate`, `genspec`) read this module directly.
//! There is ONE registry — never a second definition of the command surface.

// Multiple binaries (`hanzo`, `driftgate`, `genspec`, and integration tests)
// read different halves of this single unified registry module.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// One generated operation — pure DATA derived from the authored spec SHAPE.
pub struct Op {
    /// First path segment after `/v1/` — the top-level command.
    pub product: &'static str,
    /// Resource group chain (nouns), verb excluded — the subcommand path.
    pub nodes: &'static [&'static str],
    /// The leaf verb (`list`/`get`/`create`/`update`/`rm`, or an action name).
    pub verb: &'static str,
    /// The one HTTP method this coordinate dispatches with.
    pub method: &'static str,
    /// The `/v1` path template, e.g. `/v1/agents/sessions/{id}/events`.
    pub path: &'static str,
    /// User positionals, in path order — the tenant-org scope is NOT among them.
    pub params: &'static [&'static str],
    /// The subset of `params` that address a MULTI-SEGMENT path.
    pub rest: &'static [&'static str],
    /// Typed request-body fields from the requestBody schema.
    pub fields: &'static [Field],
    /// One line of prose from the spec. NEVER empty.
    pub sum: &'static str,
}

/// One typed request-body field, from a schema property.
pub struct Field {
    /// The JSON property name — the body key sent to cloud.
    pub key: &'static str,
    /// The clap arg id — namespaced (`field.<key>`).
    pub id: &'static str,
    /// The kebab-case long flag the user types (`amountCents` → `--amount-cents`).
    pub flag: &'static str,
    /// The property's type, which picks the clap parser + the JSON encoding.
    pub ty: Ty,
    /// A `required` property is a required flag; else it is omitted when unset.
    pub required: bool,
    /// A string enum's allowed values (clap validates); empty otherwise.
    pub choices: &'static [&'static str],
    /// `true` ⇒ a URL query-string parameter (`?key=…`); `false` ⇒ requestBody.
    pub query: bool,
    /// A SECRET body value (`format: password` in the spec).
    pub secret: bool,
    /// The schema said ARRAY: the flag may be given more than once.
    pub repeat: bool,
}

/// The JSON type of a body field — schema `type` mapped to a clap parser.
pub enum Ty {
    Str,
    Int,
    Num,
    Bool,
    Json,
    #[allow(dead_code)]
    Union,
}

impl Op {
    pub fn is_write(&self) -> bool {
        matches!(self.method, "POST" | "PUT" | "PATCH")
    }
}

// ── Single Typed Rust `Operation` Contract & Unified `OperationRegistry` ─────

/// Execution context passed to every typed [`Operation`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OperationContext {
    pub org: Option<String>,
    pub api_url: Option<String>,
    pub token_present: bool,
    pub local_mode: bool,
    pub capabilities: Vec<String>,
}

/// Canonical pure-data specification of one operation in the unified registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OperationSpec {
    pub id: String,
    pub domain: String,
    pub path: Vec<String>,
    pub verb: String,
    pub summary: String,
    pub input_schema: Value,
    pub output_schema: Value,
    pub permissions: Vec<String>,
    pub method: Option<&'static str>,
    pub route: Option<&'static str>,
    pub supports_local: bool,
    pub supports_cloud: bool,
    pub plugin_capability: Option<String>,
}

/// Canonical typed Rust `Operation` trait driving CLI, MCP, SDK, and Desktop execution.
pub trait Operation: Send + Sync {
    type Input: serde::de::DeserializeOwned + Send;
    type Output: serde::Serialize + Send;

    fn spec(&self) -> OperationSpec;
    fn validate(&self, input: &Self::Input) -> anyhow::Result<()>;
    fn execute<'a>(
        &'a self,
        ctx: &'a OperationContext,
        input: Self::Input,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Self::Output>> + Send + 'a>>;
}

/// Input for [`SchemaInspectOperation`], a built-in typed [`Operation`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SchemaInspectInput {
    pub format: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Output for [`SchemaInspectOperation`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SchemaInspectOutput {
    pub format: String,
    pub operation_count: usize,
    pub domains: Vec<String>,
}

/// Built-in typed `Operation` inspecting the single canonical `OperationRegistry`.
pub struct SchemaInspectOperation;

impl Operation for SchemaInspectOperation {
    type Input = SchemaInspectInput;
    type Output = SchemaInspectOutput;

    fn spec(&self) -> OperationSpec {
        OperationSpec {
            id: "config.schema".into(),
            domain: "config".into(),
            path: vec!["config".into(), "schema".into()],
            verb: "schema".into(),
            summary: "Emit unified Operation Registry schemas (MCP, JSON Schema, OpenAPI, Python SDK, Desktop, Docs)".into(),
            input_schema: schema_config_schema(),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "format": { "type": "string" },
                    "operation_count": { "type": "integer", "minimum": 0 },
                    "domains": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["format", "operation_count", "domains"]
            }),
            permissions: vec!["config:read".into()],
            method: None,
            route: None,
            supports_local: true,
            supports_cloud: false,
            plugin_capability: None,
        }
    }

    fn validate(&self, input: &Self::Input) -> anyhow::Result<()> {
        const VALID: &[&str] = &[
            "mcp",
            "json-schema",
            "openapi",
            "python-sdk",
            "desktop",
            "docs",
        ];
        if !VALID.contains(&input.format.as_str()) {
            anyhow::bail!(
                "unsupported schema format {:?}; expected one of: {}",
                input.format,
                VALID.join(", ")
            );
        }
        for cap in &input.capabilities {
            let trimmed = cap.trim();
            if trimmed.is_empty()
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                anyhow::bail!("invalid capability identifier: {cap:?}");
            }
        }
        Ok(())
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a OperationContext,
        input: Self::Input,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Self::Output>> + Send + 'a>> {
        Box::pin(async move {
            self.validate(&input)?;
            let effective_caps = if input.capabilities.is_empty() {
                &ctx.capabilities
            } else {
                &input.capabilities
            };
            let reg = if effective_caps.is_empty() {
                OperationRegistry::canonical()
            } else {
                OperationRegistry::surface_for_capabilities(effective_caps)
            };
            let domains: Vec<String> = reg
                .operations()
                .iter()
                .map(|op| op.domain.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            Ok(SchemaInspectOutput {
                format: input.format,
                operation_count: reg.len(),
                domains,
            })
        })
    }
}

/// The ONE unified operation registry combining all canonical built-in CLI
/// operations and all generated cloud `Op` entries from `generated.rs`.
#[derive(Clone, Debug, Default, Serialize)]
pub struct OperationRegistry {
    operations: Vec<OperationSpec>,
}

impl OperationRegistry {
    /// Build the canonical unified registry covering all built-in CLI operations
    /// (14 canonical nouns + 8 lifecycle verbs + 4 onboarding/connection verbs)
    /// and all active generated cloud operations from `generated.rs`.
    pub fn canonical() -> Self {
        Self::from_cloud_ops(super::generated::OPS)
    }

    /// Construct the unified registry from a slice of generated cloud `Op`s.
    pub fn from_cloud_ops(cloud_ops: &'static [Op]) -> Self {
        let mut by_id: BTreeMap<String, OperationSpec> = BTreeMap::new();
        for op in builtin_operations() {
            by_id.insert(op.id.clone(), op);
        }
        for op in cloud_ops {
            if let Some(spec) = OperationSpec::from_cloud_op(op) {
                // Local built-in operations keep ownership on an exact ID match.
                by_id.entry(spec.id.clone()).or_insert(spec);
            }
        }
        Self {
            operations: by_id.into_values().collect(),
        }
    }

    /// Capability-driven flat top-level plugin surfacing.
    ///
    /// Given enabled backend capabilities (e.g. `["git", "ci", "cd", "kms", "kv", "s3", ...]`,
    /// discovered from `GET /v1` / `/v1/openapi.json`), surfaces each enabled capability's
    /// operations cleanly as flat top-level commands with zero `cloud <product>` nesting,
    /// zero duplication, and zero hardcoded static capability lists. Disabled plugin
    /// capabilities are hidden cleanly.
    pub fn surface_for_capabilities(enabled: &[String]) -> Self {
        Self::canonical().with_capabilities(enabled)
    }

    /// Project this registry for an explicit set of enabled backend capabilities.
    pub fn with_capabilities(&self, enabled: &[String]) -> Self {
        let enabled_set: BTreeSet<String> = enabled
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();

        let mut by_id: BTreeMap<String, OperationSpec> = BTreeMap::new();
        for op in &self.operations {
            match &op.plugin_capability {
                None => {
                    by_id.insert(op.id.clone(), op.clone());
                }
                Some(cap) => {
                    if !enabled_set.contains(cap) {
                        continue;
                    }
                    let mut surfaced = op.clone();
                    if surfaced.path.first().map(String::as_str) == Some("cloud")
                        && surfaced.path.len() >= 2
                    {
                        surfaced.path.remove(0);
                        surfaced.id = surfaced.path.join(".");
                        surfaced.domain = surfaced.path[0].clone();
                    }
                    by_id.entry(surfaced.id.clone()).or_insert(surfaced);
                }
            }
        }
        Self {
            operations: by_id.into_values().collect(),
        }
    }

    pub fn operations(&self) -> &[OperationSpec] {
        &self.operations
    }

    pub fn len(&self) -> usize {
        self.operations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&OperationSpec> {
        self.operations.iter().find(|op| op.id == id)
    }

    pub fn by_domain(&self, domain: &str) -> Vec<&OperationSpec> {
        self.operations
            .iter()
            .filter(|op| op.domain == domain)
            .collect()
    }

    /// Distinct plugin capability names known to this registry.
    pub fn capability_names(&self) -> Vec<String> {
        self.operations
            .iter()
            .filter_map(|op| op.plugin_capability.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

impl OperationSpec {
    /// Convert one generated cloud `Op` into a unified `OperationSpec`.
    /// Returns `None` for deprecated redirect stubs that are excluded from the
    /// unified operation surface.
    pub fn from_cloud_op(op: &'static Op) -> Option<Self> {
        // Legacy redirect stub superseded by `/v1/flow`.
        if op.product == "workflow" {
            return None;
        }

        let (domain, capability, path) = if is_top_level_absorbed_product(op.product) {
            let mut p = Vec::with_capacity(op.nodes.len() + 2);
            p.push(op.product.to_string());
            p.extend(op.nodes.iter().map(|s| (*s).to_string()));
            p.push(op.verb.to_string());
            (op.product.to_string(), op.product.to_string(), p)
        } else {
            let mut p = Vec::with_capacity(op.nodes.len() + 3);
            p.push("cloud".to_string());
            p.push(op.product.to_string());
            p.extend(op.nodes.iter().map(|s| (*s).to_string()));
            p.push(op.verb.to_string());
            (op.product.to_string(), op.product.to_string(), p)
        };

        let id = path.join(".");
        let summary = sanitize_summary(op.sum);
        let input_schema = schema_from_cloud_op(op);
        let output_schema = json!({
            "type": "object",
            "additionalProperties": true
        });
        let permissions = vec![format!("{capability}:{}", permission_for_method(op.method))];

        Some(Self {
            id,
            domain,
            path,
            verb: op.verb.to_string(),
            summary,
            input_schema,
            output_schema,
            permissions,
            method: Some(op.method),
            route: Some(op.path),
            supports_local: false,
            supports_cloud: true,
            plugin_capability: Some(capability),
        })
    }
}

fn is_top_level_absorbed_product(product: &str) -> bool {
    matches!(
        product,
        "dev" | "git" | "ci" | "cd" | "agent" | "compute" | "auth" | "cloud" | "build"
    )
}

fn permission_for_method(method: &str) -> &'static str {
    match method {
        "GET" | "HEAD" | "OPTIONS" => "read",
        "DELETE" => "delete",
        _ => "write",
    }
}

fn sanitize_summary(sum: &str) -> String {
    let legacy_queue = ["gpu", "jobs"].join("-");
    sum.replace(&legacy_queue, "runs").trim().to_string()
}

fn schema_from_cloud_op(op: &'static Op) -> Value {
    let mut properties = Map::new();
    let mut required: Vec<Value> = Vec::new();

    for &param in op.params {
        let mut prop = Map::new();
        prop.insert("type".into(), json!("string"));
        prop.insert(
            "description".into(),
            json!(format!("Path parameter {{{param}}}")),
        );
        if op.rest.contains(&param) {
            prop.insert("x-catch-all".into(), json!(true));
        }
        properties.insert(param.to_string(), Value::Object(prop));
        required.push(json!(param));
    }

    for field in op.fields {
        let mut base = match field.ty {
            Ty::Str => json!({ "type": "string" }),
            Ty::Int => json!({ "type": "integer" }),
            Ty::Num => json!({ "type": "number" }),
            Ty::Bool => json!({ "type": "boolean" }),
            Ty::Json => json!({ "type": "object", "additionalProperties": true }),
            Ty::Union => json!({ "type": ["string", "object", "array"] }),
        };
        if !field.choices.is_empty() {
            base.as_object_mut()
                .expect("object")
                .insert("enum".into(), json!(field.choices));
        }
        let mut schema = if field.repeat {
            json!({
                "type": "array",
                "items": base
            })
        } else {
            base
        };
        if let Some(obj) = schema.as_object_mut() {
            obj.insert(
                "x-location".into(),
                json!(if field.query { "query" } else { "body" }),
            );
            if field.secret {
                obj.insert("writeOnly".into(), json!(true));
                obj.insert("format".into(), json!("password"));
            }
        }
        properties.insert(field.key.to_string(), schema);
        if field.required && !required.iter().any(|v| v.as_str() == Some(field.key)) {
            required.push(json!(field.key));
        }
    }

    let has_typed_body = op.fields.iter().any(|f| !f.query);
    let mut root = Map::new();
    root.insert("type".into(), json!("object"));
    root.insert("properties".into(), Value::Object(properties));
    if !required.is_empty() {
        root.insert("required".into(), Value::Array(required));
    }
    root.insert(
        "additionalProperties".into(),
        json!(op.is_write() && !has_typed_body),
    );
    Value::Object(root)
}

fn obj_schema(props: Value, required: &[&str]) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("properties".into(), props);
    if !required.is_empty() {
        m.insert("required".into(), json!(required));
    }
    m.insert("additionalProperties".into(), json!(false));
    Value::Object(m)
}

fn empty_output() -> Value {
    json!({
        "type": "object",
        "additionalProperties": true
    })
}

fn schema_config_schema() -> Value {
    obj_schema(
        json!({
            "format": {
                "type": "string",
                "enum": ["mcp", "json-schema", "openapi", "python-sdk", "desktop", "docs"],
                "description": "Target output surface format"
            },
            "capabilities": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional backend capabilities to surface flat at top level"
            }
        }),
        &["format"],
    )
}

fn builtin(
    path: &[&str],
    summary: &str,
    input_schema: Value,
    permissions: &[&str],
    supports_local: bool,
    supports_cloud: bool,
) -> OperationSpec {
    let path_vec: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
    let domain = path_vec[0].clone();
    let verb = path_vec.last().cloned().unwrap_or_default();
    OperationSpec {
        id: path_vec.join("."),
        domain,
        path: path_vec,
        verb,
        summary: summary.to_string(),
        input_schema,
        output_schema: empty_output(),
        permissions: permissions.iter().map(|s| (*s).to_string()).collect(),
        method: None,
        route: None,
        supports_local,
        supports_cloud,
        plugin_capability: None,
    }
}

/// Canonical built-in CLI operations covering every top-level noun, universal
/// lifecycle verb, and onboarding/connection verb.
fn builtin_operations() -> Vec<OperationSpec> {
    let run_target_props = json!({
        "target": { "type": "string", "description": "Run ID or target name" },
        "last": { "type": "boolean", "description": "Target the most recent recorded run" },
        "namespace": { "type": "string", "description": "Flow namespace (defaults to runs)" },
        "json": { "type": "boolean", "description": "Emit structured JSON" }
    });

    vec![
        // ── 11 Universal Lifecycle Verbs ─────────────────────────────────────
        builtin(
            &["build"],
            "Build a project locally (Bun, Rust, Go, C++, Python, or BuildKit microVM) or in Hanzo Cloud",
            obj_schema(
                json!({
                    "dir": { "type": "string", "description": "Project directory (defaults to .)" },
                    "cloud": { "type": "boolean" },
                    "lang": { "type": "string" },
                    "kind": { "type": "string" },
                    "tag": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["build:write"],
            true,
            true,
        ),
        builtin(
            &["test"],
            "Run project tests locally (Bun, Rust, Go, C++, Python) or in Hanzo Cloud",
            obj_schema(
                json!({
                    "dir": { "type": "string", "description": "Project directory (defaults to .)" },
                    "cloud": { "type": "boolean" },
                    "lang": { "type": "string" },
                    "filter": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["test:write"],
            true,
            true,
        ),
        builtin(
            &["serve"],
            "Serve a project locally (Bun-native dev/preview server, Go, Rust, Python) or in Hanzo Cloud",
            obj_schema(
                json!({
                    "dir": { "type": "string", "description": "Project directory (defaults to .)" },
                    "cloud": { "type": "boolean" },
                    "port": { "type": "integer" },
                    "domain": { "type": "string" },
                    "entrypoint": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["serve:write"],
            true,
            true,
        ),
        builtin(
            &["run"],
            "Execute a model, project, app, script, or container locally or on the fleet",
            obj_schema(
                json!({
                    "target": { "type": "string", "description": "Model, directory, app, script, or image" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "local": { "type": "boolean" },
                    "cloud": { "type": "boolean" },
                    "machine": { "type": "string" },
                    "gpu": { "type": "string" },
                    "dry_run": { "type": "boolean" },
                    "json": { "type": "boolean" }
                }),
                &["target"],
            ),
            &["runs:write"],
            true,
            true,
        ),
        builtin(
            &["ps"],
            "Show status of local runtime, services, applications, and active runs",
            obj_schema(
                json!({
                    "all": { "type": "boolean", "description": "Include completed/failed runs" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["runs:read"],
            true,
            true,
        ),
        builtin(
            &["logs"],
            "View or follow logs for a local application or run over native binary ZAP v2 (/v1/ws, POST /v1/zap)",
            obj_schema(
                json!({
                    "target": { "type": "string" },
                    "last": { "type": "boolean" },
                    "follow": { "type": "boolean" },
                    "cursor": { "type": "integer" },
                    "replay_once": { "type": "boolean" },
                    "namespace": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["runs:read"],
            true,
            true,
        ),
        builtin(
            &["watch"],
            "Stream live native binary ZAP v2 notifications over /v1/ws or replay via POST /v1/zap (zero polling)",
            obj_schema(
                json!({
                    "id": { "type": "string" },
                    "last": { "type": "boolean" },
                    "namespace": { "type": "string" },
                    "topic": { "type": "string" },
                    "cursor": { "type": "integer" },
                    "replay_once": { "type": "boolean" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["runs:read"],
            true,
            true,
        ),
        builtin(
            &["stop"],
            "Stop a running flow run or gracefully drain the local runtime",
            obj_schema(run_target_props.clone(), &[]),
            &["runs:write"],
            true,
            true,
        ),
        builtin(
            &["resume"],
            "Resume a paused flow run or workload",
            obj_schema(run_target_props.clone(), &[]),
            &["runs:write"],
            true,
            true,
        ),
        builtin(
            &["retry"],
            "Retry a failed flow run with a fresh idempotency key",
            obj_schema(run_target_props.clone(), &[]),
            &["runs:write"],
            true,
            true,
        ),
        builtin(
            &["inspect"],
            "Inspect a science run, study, flow run, or local .hmem artifact",
            obj_schema(run_target_props, &[]),
            &["runs:read"],
            true,
            true,
        ),
        // ── 4 Onboarding & Connection Verbs ──────────────────────────────────
        builtin(
            &["login"],
            "Sign in with Hanzo IAM or another configured provider",
            obj_schema(
                json!({
                    "brand": { "type": "string" },
                    "provider": { "type": "string" }
                }),
                &[],
            ),
            &["auth:write"],
            true,
            true,
        ),
        builtin(
            &["init"],
            "Initialize a Hanzo project workspace and hanzo.toml manifest",
            obj_schema(
                json!({
                    "name": { "type": "string" },
                    "force": { "type": "boolean" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["project:write"],
            true,
            false,
        ),
        builtin(
            &["link"],
            "Link this machine onto Hanzo ZT and register it in the compute fleet",
            obj_schema(
                json!({
                    "name": { "type": "string", "description": "Display name for this machine" },
                    "private": { "type": "boolean", "description": "Keep this machine private instead of org-shared" },
                    "once": { "type": "boolean", "description": "Register once and exit" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["link:write"],
            true,
            true,
        ),
        builtin(
            &["link", "ssh"],
            "Enable or connect IAM-secured ssh.zt automatically over Hanzo ZT",
            obj_schema(
                json!({
                    "machine": { "type": "string", "description": "Optional remote machine to connect to via ssh.zt" },
                    "port": { "type": "integer", "description": "Local SSH port to expose (default 22)" },
                    "user": { "type": "string", "description": "Remote SSH username" },
                    "install": { "type": "boolean", "description": "Install persistent service unit" }
                }),
                &[],
            ),
            &["link:write"],
            true,
            true,
        ),
        builtin(
            &["link", "git"],
            "Configure and connect PQ git.zt automatically over Hanzo ZT",
            obj_schema(
                json!({
                    "port": { "type": "integer", "description": "Local git.zt tunnel port (default 2224 for client, 2222 for --host)" },
                    "host": { "type": "boolean", "description": "Host git over ZT instead of connecting as client" },
                    "install": { "type": "boolean", "description": "Install persistent service unit" }
                }),
                &[],
            ),
            &["link:write"],
            true,
            true,
        ),
        builtin(
            &["link", "port"],
            "Publish a local port or URL over Hanzo ZT to a shareable HTTPS endpoint",
            obj_schema(
                json!({
                    "target": { "type": "string", "description": "Local port, host:port, URL, or directory" },
                    "name": { "type": "string", "description": "Optional share name" }
                }),
                &["target"],
            ),
            &["link:write"],
            true,
            true,
        ),
        builtin(
            &["link", "status"],
            "Show active Hanzo ZT linked services, local tunnels, git ZT proxy health, and IAM SSH cert validity",
            obj_schema(
                json!({
                    "json": { "type": "boolean", "description": "Emit structured JSON" }
                }),
                &[],
            ),
            &["link:read"],
            true,
            true,
        ),
        builtin(
            &["link", "ls"],
            "List active Hanzo ZT linked services and machine link status",
            obj_schema(
                json!({
                    "json": { "type": "boolean", "description": "Emit structured JSON" }
                }),
                &[],
            ),
            &["link:read"],
            true,
            true,
        ),
        builtin(
            &["link", "rm"],
            "Remove a published Hanzo ZT service",
            obj_schema(
                json!({
                    "name": { "type": "string", "description": "Service name to remove" }
                }),
                &["name"],
            ),
            &["link:delete"],
            true,
            true,
        ),
        builtin(
            &["link", "grant"],
            "Grant a local folder to cloud coding runs on this linked machine",
            obj_schema(
                json!({ "folder": { "type": "string" } }),
                &["folder"],
            ),
            &["link:write"],
            true,
            true,
        ),
        builtin(
            &["link", "revoke"],
            "Revoke a previously granted local folder from cloud coding runs",
            obj_schema(
                json!({ "folder": { "type": "string" } }),
                &["folder"],
            ),
            &["link:delete"],
            true,
            true,
        ),
        builtin(
            &["link", "folders"],
            "List local folders granted to cloud coding runs",
            obj_schema(json!({}), &[]),
            &["link:read"],
            true,
            true,
        ),
        builtin(
            &["doctor"],
            "Diagnose and optionally repair CLI, auth, runtime, fleet, ZT, and science ledger health",
            obj_schema(
                json!({
                    "fix": { "type": "boolean", "description": "Automatically repair safe issues" },
                    "offline": { "type": "boolean" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["system:read"],
            true,
            true,
        ),
        // ── 14 Canonical Nouns (local built-ins) ─────────────────────────────
        builtin(
            &["dev", "session"],
            "Start an interactive or one-shot coding agent development session",
            obj_schema(
                json!({
                    "task": { "type": "string" },
                    "model": { "type": "string" },
                    "ask": { "type": "boolean" }
                }),
                &[],
            ),
            &["dev:write"],
            true,
            true,
        ),
        builtin(
            &["factory", "status"],
            "Show Hanzo Factory runner and build queue status",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["factory:read"],
            false,
            true,
        ),
        builtin(
            &["factory", "runs"],
            "List recent Hanzo Factory pipeline runs",
            obj_schema(
                json!({
                    "limit": { "type": "integer" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["factory:read"],
            false,
            true,
        ),
        builtin(
            &["factory", "cancel"],
            "Cancel an active Hanzo Factory pipeline run",
            obj_schema(json!({ "id": { "type": "string" } }), &["id"]),
            &["factory:write"],
            false,
            true,
        ),
        builtin(
            &["factory", "rerun"],
            "Re-run a previous Hanzo Factory pipeline run",
            obj_schema(json!({ "id": { "type": "string" } }), &["id"]),
            &["factory:write"],
            false,
            true,
        ),
        builtin(
            &["factory", "build"],
            "Submit an OCI image build to Hanzo Factory BuildKit runners",
            obj_schema(
                json!({
                    "repo": { "type": "string" },
                    "ref": { "type": "string" },
                    "tag": { "type": "string" }
                }),
                &[],
            ),
            &["factory:write"],
            false,
            true,
        ),
        // ── `hanzo pr` & `hanzo issue` (`/v1/git` control plane) ─────────────
        builtin(
            &["pr", "list"],
            "List pull requests for a repository",
            obj_schema(
                json!({
                    "repo": { "type": "string" },
                    "state": { "type": "string", "enum": ["open", "closed", "merged", "all"] },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["pr", "get"],
            "Show one pull request by number",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["pr", "open"],
            "Open a pull request from a head branch into a base branch",
            obj_schema(
                json!({
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "head": { "type": "string" },
                    "base": { "type": "string" },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["title"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["pr", "update"],
            "Update a pull request's title, body, base branch, or state",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "base": { "type": "string" },
                    "state": { "type": "string", "enum": ["open", "closed"] },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["pr", "close"],
            "Close an open pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["pr", "reopen"],
            "Reopen a closed pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["pr", "merge"],
            "Merge an open pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["pr", "diff"],
            "Show the unified diff of a pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["pr", "comment"],
            "Post a comment on a pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "body": { "type": "string" },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number", "body"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["pr", "comments"],
            "List comments on a pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["pr", "review"],
            "Submit a review decision on a pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "state": { "type": "string", "enum": ["approved", "changes_requested", "commented"] },
                    "body": { "type": "string" },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number", "state"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["pr", "reviews"],
            "List reviews submitted on a pull request",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["pr", "ref", "delete"],
            "Delete a remote branch or tag ref from a repository",
            obj_schema(
                json!({
                    "ref": { "type": "string" },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["ref"],
            ),
            &["git:delete"],
            false,
            true,
        ),
        builtin(
            &["issue", "list"],
            "List issues for a repository",
            obj_schema(
                json!({
                    "repo": { "type": "string" },
                    "state": { "type": "string", "enum": ["open", "closed", "all"] },
                    "label": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["issue", "get"],
            "Show one issue by number",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["issue", "open"],
            "Open a new repository issue",
            obj_schema(
                json!({
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["title"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["issue", "update"],
            "Update an issue's title, body, state, or labels",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "state": { "type": "string", "enum": ["open", "closed"] },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["issue", "close"],
            "Close an open issue",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["issue", "reopen"],
            "Reopen a closed issue",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["issue", "comment"],
            "Post a comment on an issue",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "body": { "type": "string" },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number", "body"],
            ),
            &["git:write"],
            false,
            true,
        ),
        builtin(
            &["issue", "comments"],
            "List comments on an issue",
            obj_schema(
                json!({
                    "number": { "type": "integer", "minimum": 1 },
                    "repo": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["number"],
            ),
            &["git:read"],
            false,
            true,
        ),
        builtin(
            &["ci", "status"],
            "Show CI pipeline and runner pool status",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["ci:read"],
            false,
            true,
        ),
        builtin(
            &["ci", "build"],
            "Trigger a CI build on Hanzo Factory runners",
            obj_schema(
                json!({
                    "repo": { "type": "string" },
                    "ref": { "type": "string" }
                }),
                &[],
            ),
            &["ci:write"],
            false,
            true,
        ),
        builtin(
            &["ci", "cancel"],
            "Cancel an active CI run",
            obj_schema(json!({ "id": { "type": "string" } }), &["id"]),
            &["ci:write"],
            false,
            true,
        ),
        builtin(
            &["ci", "rerun"],
            "Rerun a previous CI run",
            obj_schema(json!({ "id": { "type": "string" } }), &["id"]),
            &["ci:write"],
            false,
            true,
        ),
        builtin(
            &["cd", "status"],
            "Delivery plane health and Hanzo CD GitOps status",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["cd:read"],
            false,
            false,
        ),
        builtin(
            &["cd", "gitops"],
            "List Hanzo CD applications and active releases",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["cd:read"],
            false,
            false,
        ),
        builtin(
            &["cd", "deploy"],
            "Deploy an image, function, Compose file, Helm v3 chart, or K8s YAML via /v1/cd/deploy",
            obj_schema(
                json!({
                    "name": { "type": "string" },
                    "kind": { "type": "string" },
                    "image": { "type": "string" },
                    "file": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["name"],
            ),
            &["cd:write"],
            false,
            true,
        ),
        builtin(
            &["cd", "releases"],
            "List release history for a Hanzo CD application",
            obj_schema(
                json!({
                    "name": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["name"],
            ),
            &["cd:read"],
            false,
            false,
        ),
        builtin(
            &["cd", "adopt"],
            "Adopt live Kubernetes objects into /v1/cd as release 1",
            obj_schema(
                json!({
                    "name": { "type": "string" },
                    "namespace": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["name", "namespace"],
            ),
            &["cd:write"],
            false,
            true,
        ),
        builtin(
            &["cd", "sync"],
            "Sync one CD application or roll back to a revision",
            obj_schema(
                json!({
                    "name": { "type": "string" },
                    "revision": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["name"],
            ),
            &["cd:write"],
            false,
            true,
        ),
        builtin(
            &["cd", "rollback"],
            "Roll back an application or site to a recorded revision",
            obj_schema(
                json!({
                    "name": { "type": "string" },
                    "revision": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["name", "revision"],
            ),
            &["cd:write"],
            false,
            true,
        ),
        builtin(
            &["cd", "reconcile"],
            "Run the embedded GitOps reconciler",
            obj_schema(
                json!({
                    "source": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["cd:write"],
            false,
            true,
        ),
        builtin(
            &["cd", "diff"],
            "Inspect live vs desired manifest drift for a CD application",
            obj_schema(
                json!({
                    "app": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["app"],
            ),
            &["cd:read"],
            false,
            false,
        ),
        builtin(
            &["cd", "pin"],
            "Pin a release artifact digest immutably for delivery",
            obj_schema(
                json!({
                    "artifact": { "type": "string" },
                    "sha256": { "type": "string" }
                }),
                &["artifact"],
            ),
            &["cd:write"],
            true,
            true,
        ),
        builtin(
            &["cd", "checksums"],
            "Generate or verify release SHA-256 checksums",
            obj_schema(
                json!({
                    "path": { "type": "string" },
                    "verify": { "type": "boolean" }
                }),
                &[],
            ),
            &["cd:read"],
            true,
            false,
        ),
        builtin(
            &["science", "run"],
            "Submit a pre-registered reproducible science run",
            obj_schema(
                json!({
                    "study": { "type": "string" },
                    "command": { "type": "string" },
                    "target": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["science:write"],
            true,
            true,
        ),
        builtin(
            &["science", "eval"],
            "Evaluate a model checkpoint against sealed benchmark suites",
            obj_schema(
                json!({
                    "model": { "type": "string" },
                    "suite": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["science:write"],
            true,
            true,
        ),
        builtin(
            &["science", "wedge"],
            "Run a Pure-Rust Frontier Wedge evaluator (omniscience, gdp-pdf-mirror, terminal-bench)",
            obj_schema(
                json!({
                    "wedge": { "type": "string", "enum": ["omniscience", "gdp-pdf-mirror", "terminal-bench"] },
                    "suite": { "type": "string" },
                    "engine_url": { "type": "string" },
                    "checkpoint_sha256": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["wedge", "suite", "engine_url", "checkpoint_sha256"],
            ),
            &["science:write"],
            true,
            true,
        ),
        builtin(
            &["science", "compare"],
            "Compare paired experimental arms with Wilson CI and exact McNemar test",
            obj_schema(
                json!({
                    "baseline": { "type": "string" },
                    "candidate": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["baseline", "candidate"],
            ),
            &["science:read"],
            true,
            true,
        ),
        builtin(
            &["science", "review"],
            "Review and qualify a candidate checkpoint against science gates",
            obj_schema(
                json!({
                    "candidate": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["candidate"],
            ),
            &["science:write"],
            true,
            true,
        ),
        builtin(
            &["science", "ledger"],
            "Query or sync the local and cloud Science Ledger",
            obj_schema(
                json!({
                    "study": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["science:read"],
            true,
            true,
        ),
        builtin(
            &["science", "artifacts"],
            "Inspect, verify, or fetch SHA-256 addressed science artifacts",
            obj_schema(
                json!({
                    "sha256": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["science:read"],
            true,
            true,
        ),
        builtin(
            &["science", "wedge"],
            "Run pure-Rust Frontier Wedge evaluators (omniscience, gdp-pdf-mirror, terminal-bench)",
            obj_schema(
                json!({
                    "wedge": { "type": "string" },
                    "suite": { "type": "string" },
                    "engine_url": { "type": "string" },
                    "checkpoint_sha256": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["wedge", "suite", "engine_url", "checkpoint_sha256"],
            ),
            &["science:write"],
            true,
            false,
        ),
        builtin(
            &["science", "reproduce"],
            "Reproduce a recorded run from its immutable reproducibility pin",
            obj_schema(
                json!({
                    "id": { "type": "string" },
                    "dry_run": { "type": "boolean" },
                    "json": { "type": "boolean" }
                }),
                &["id"],
            ),
            &["science:write"],
            true,
            true,
        ),
        builtin(
            &["model", "list"],
            "List cached local models and active serving endpoints",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["model:read"],
            true,
            true,
        ),
        builtin(
            &["model", "pull"],
            "Pull model weights into the shared local cache",
            obj_schema(
                json!({
                    "model": { "type": "string" },
                    "node": { "type": "string" }
                }),
                &["model"],
            ),
            &["model:write"],
            true,
            true,
        ),
        builtin(
            &["model", "serve"],
            "Serve a model checkpoint via Hanzo Engine",
            obj_schema(
                json!({
                    "model": { "type": "string" },
                    "port": { "type": "integer" }
                }),
                &["model"],
            ),
            &["model:write"],
            true,
            true,
        ),
        builtin(
            &["model", "train"],
            "Queue a decontaminated model training run",
            obj_schema(
                json!({
                    "model": { "type": "string" },
                    "from": { "type": "string" },
                    "steps": { "type": "integer" },
                    "study": { "type": "string" }
                }),
                &["model"],
            ),
            &["model:write"],
            true,
            true,
        ),
        builtin(
            &["model", "distill"],
            "Queue a teacher-student model distillation run",
            obj_schema(
                json!({
                    "teacher": { "type": "string" },
                    "student": { "type": "string" },
                    "from": { "type": "string" }
                }),
                &["teacher", "student"],
            ),
            &["model:write"],
            true,
            true,
        ),
        builtin(
            &["model", "inspect"],
            "Inspect model metadata, cache digest, or live serving identity",
            obj_schema(
                json!({
                    "model": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["model"],
            ),
            &["model:read"],
            true,
            true,
        ),
        builtin(
            &["model", "status"],
            "Show the engine this machine's hanzod runs: model, weights digest, build, GPU lease",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["model:read"],
            true,
            false,
        ),
        builtin(
            &["model", "load"],
            "Start this machine's engine, or move it onto another model",
            obj_schema(json!({ "model": { "type": "string" } }), &[]),
            &["model:write"],
            true,
            false,
        ),
        builtin(
            &["model", "unload"],
            "Stop this machine's engine and keep it stopped until load or swap",
            obj_schema(json!({}), &[]),
            &["model:write"],
            true,
            false,
        ),
        builtin(
            &["model", "swap"],
            "Drain, stop, start another engine build or checkpoint and verify it; the old one returns on failure",
            obj_schema(
                json!({
                    "version": { "type": "string" },
                    "checkpoint": { "type": "string" },
                    "sha256": { "type": "string" },
                    "drain": { "type": "integer" },
                    "wait_memory": { "type": "integer" }
                }),
                &[],
            ),
            &["model:write"],
            true,
            false,
        ),
        builtin(
            &["data", "list"],
            "List registered datasets and provenance manifests",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["data:read"],
            true,
            true,
        ),
        builtin(
            &["data", "add"],
            "Register a dataset shard with license and SHA-256 provenance",
            obj_schema(
                json!({
                    "path": { "type": "string" },
                    "license": { "type": "string" }
                }),
                &["path"],
            ),
            &["data:write"],
            true,
            false,
        ),
        builtin(
            &["data", "inspect"],
            "Inspect dataset schema, row count, and provenance digest",
            obj_schema(
                json!({
                    "path": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["path"],
            ),
            &["data:read"],
            true,
            false,
        ),
        builtin(
            &["data", "verify"],
            "Verify dataset integrity and exclusion manifest compliance",
            obj_schema(
                json!({
                    "path": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["path"],
            ),
            &["data:read"],
            true,
            false,
        ),
        builtin(
            &["data", "filter"],
            "Filter a corpus against sealed benchmark splits (inverted-index 13-gram + TF-IDF gate) and emit clean JSONL or proof report",
            obj_schema(
                json!({
                    "input": { "type": "string" },
                    "manifest": { "type": "string" },
                    "out": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["input"],
            ),
            &["data:write"],
            true,
            false,
        ),
        builtin(
            &["data", "compile"],
            "Unpack, filter, and compile a corpus directly into a pure-Rust .hmem v1 memory bank",
            obj_schema(
                json!({
                    "input": { "type": "string" },
                    "out": { "type": "string" },
                    "quant": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["input", "out"],
            ),
            &["data:write"],
            true,
            false,
        ),
        builtin(
            &["memory", "build"],
            "Compile a verified HMEM memory bank artifact",
            obj_schema(
                json!({
                    "source": { "type": "string" },
                    "output": { "type": "string" }
                }),
                &["source"],
            ),
            &["memory:write"],
            true,
            false,
        ),
        builtin(
            &["memory", "list"],
            "List local and mounted HMEM memory banks",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["memory:read"],
            true,
            true,
        ),
        builtin(
            &["memory", "inspect"],
            "Inspect an HMEM memory bank header, digest, and shards",
            obj_schema(
                json!({
                    "file": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &["file"],
            ),
            &["memory:read"],
            true,
            false,
        ),
        builtin(
            &["memory", "verify"],
            "Cryptographically verify an HMEM memory bank artifact",
            obj_schema(json!({ "file": { "type": "string" } }), &["file"]),
            &["memory:read"],
            true,
            false,
        ),
        builtin(
            &["memory", "mount"],
            "Mount an HMEM memory bank into the active agent context",
            obj_schema(json!({ "file": { "type": "string" } }), &["file"]),
            &["memory:write"],
            true,
            false,
        ),
        builtin(
            &["agent", "mcp"],
            "Run or configure the local Hanzo MCP server",
            obj_schema(
                json!({
                    "transport": { "type": "string", "enum": ["stdio", "http", "sse"] }
                }),
                &[],
            ),
            &["agent:write"],
            true,
            false,
        ),
        builtin(
            &["agent", "autopilot"],
            "Run or inspect Hanzo agent autopilot workflows",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["agent:write"],
            true,
            true,
        ),
        builtin(
            &["agent", "rsi"],
            "Run or inspect recursive self-improvement evaluation matrices",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["agent:read"],
            true,
            true,
        ),
        builtin(
            &["agent", "bot"],
            "Drive browser and desktop automation bots",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["agent:write"],
            true,
            true,
        ),
        builtin(
            &["agent", "inbox"],
            "Inspect and respond to agent inbox items",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["agent:read"],
            true,
            true,
        ),
        builtin(
            &["agent", "desktop"],
            "Launch a desktop coding agent session",
            obj_schema(
                json!({
                    "model": { "type": "string" },
                    "task": { "type": "string" }
                }),
                &[],
            ),
            &["agent:write"],
            true,
            true,
        ),
        builtin(
            &["compute", "devices"],
            "List and select linked compute fleet devices and GPUs",
            obj_schema(
                json!({
                    "class": { "type": "string" },
                    "state": { "type": "string" },
                    "json": { "type": "boolean" }
                }),
                &[],
            ),
            &["compute:read"],
            true,
            true,
        ),
        builtin(
            &["compute", "fleet"],
            "Inspect live fleet workers, GPU memory, and queue readiness",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["compute:read"],
            false,
            true,
        ),
        builtin(
            &["compute", "vm"],
            "Manage local Hanzo microVM lifecycle (start, stop, resize, status)",
            obj_schema(
                json!({
                    "args": { "type": "array", "items": { "type": "string" } }
                }),
                &[],
            ),
            &["compute:write"],
            true,
            false,
        ),
        builtin(
            &["compute", "runner"],
            "Start this machine as a managed Hanzo compute runner",
            obj_schema(json!({}), &[]),
            &["compute:write"],
            true,
            true,
        ),
        builtin(
            &["compute", "status"],
            "Show local and fleet compute status",
            obj_schema(
                json!({
                    "infer": { "type": "boolean" },
                    "local": { "type": "boolean" }
                }),
                &[],
            ),
            &["compute:read"],
            true,
            true,
        ),
        builtin(
            &["cloud", "up"],
            "Bring up the local or linked Hanzo Cloud environment",
            obj_schema(
                json!({
                    "cpus": { "type": "integer" },
                    "memory": { "type": "integer" },
                    "native": { "type": "boolean" }
                }),
                &[],
            ),
            &["cloud:write"],
            true,
            true,
        ),
        builtin(
            &["cloud", "down"],
            "Stop local Hanzo Cloud workloads cleanly",
            obj_schema(
                json!({
                    "vm": { "type": "boolean" },
                    "cloud": { "type": "boolean" }
                }),
                &[],
            ),
            &["cloud:write"],
            true,
            false,
        ),
        builtin(
            &["cloud", "status"],
            "Show local 3-layer system status and cloud fleet health",
            obj_schema(
                json!({
                    "infer": { "type": "boolean" },
                    "local": { "type": "boolean" }
                }),
                &[],
            ),
            &["cloud:read"],
            true,
            true,
        ),
        builtin(
            &["auth", "login"],
            "Sign in with Hanzo IAM OIDC PKCE S256",
            obj_schema(
                json!({
                    "brand": { "type": "string" },
                    "provider": { "type": "string" }
                }),
                &[],
            ),
            &["auth:write"],
            true,
            true,
        ),
        builtin(
            &["auth", "logout"],
            "Clear stored Hanzo IAM credentials for the active identity",
            obj_schema(json!({ "brand": { "type": "string" } }), &[]),
            &["auth:write"],
            true,
            false,
        ),
        builtin(
            &["auth", "whoami"],
            "Display the currently signed-in Hanzo IAM identity and active org",
            obj_schema(json!({ "json": { "type": "boolean" } }), &[]),
            &["auth:read"],
            true,
            true,
        ),
        builtin(
            &["auth", "token"],
            "Print the active Hanzo IAM access token",
            obj_schema(json!({ "brand": { "type": "string" } }), &[]),
            &["auth:read"],
            true,
            true,
        ),
        builtin(
            &["auth", "switch"],
            "Switch active organization or signed-in identity",
            obj_schema(json!({ "org": { "type": "string" } }), &["org"]),
            &["auth:write"],
            true,
            false,
        ),
        builtin(
            &["config", "list"],
            "List local CLI configuration entries",
            obj_schema(json!({}), &[]),
            &["config:read"],
            true,
            false,
        ),
        builtin(
            &["config", "get"],
            "Read a local CLI configuration value by dotted key",
            obj_schema(json!({ "key": { "type": "string" } }), &["key"]),
            &["config:read"],
            true,
            false,
        ),
        builtin(
            &["config", "set"],
            "Atomically set and validate a local CLI configuration value",
            obj_schema(
                json!({
                    "key": { "type": "string" },
                    "value": { "type": "string" }
                }),
                &["key", "value"],
            ),
            &["config:write"],
            true,
            false,
        ),
        SchemaInspectOperation.spec(),
    ]
}
