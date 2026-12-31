//! Universal project toolchain detector, compact timing/RSS metrics, local `hanzo serve`
//! fallback, and Hanzo Cloud `--cloud` execution (`POST /v1/build`, `POST /v1/test`,
//! `POST /v1/serve`).

use anyhow::{anyhow, bail, Context, Result};
use colored::Colorize;
use hanzo_client::Method;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::commands::launch::ChildExited;
use crate::commands::product::{envelope_error, HttpStatusError, Seam};
use crate::commands::serve;
use crate::commands::status::{opened, SIGNED_OUT};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

const CLOUD_BUILD_ROUTE: &str = "/v1/build";
const CLOUD_TEST_ROUTE: &str = "/v1/test";
const CLOUD_SERVE_ROUTE: &str = "/v1/serve";

/// Auto-detected project toolchain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toolchain {
    Bun,
    Rust,
    Go,
    Python,
    Container,
}

impl Toolchain {
    pub fn lang_id(self) -> &'static str {
        match self {
            Toolchain::Bun => "bun",
            Toolchain::Rust => "rust",
            Toolchain::Go => "go",
            Toolchain::Python => "python",
            Toolchain::Container => "container",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bun" | "ts" | "tsx" | "js" | "jsx" | "typescript" | "javascript" | "web" => {
                Some(Toolchain::Bun)
            }
            "rust" | "rs" | "cargo" => Some(Toolchain::Rust),
            "go" | "golang" => Some(Toolchain::Go),
            "python" | "py" | "uv" => Some(Toolchain::Python),
            "container" | "docker" | "dockerfile" | "oci" => Some(Toolchain::Container),
            _ => None,
        }
    }
}

/// Detect the project toolchain from `dir`.
///
/// When `force_container` is true (e.g. `-t`/`--tag`, `--push`, or `-f`/`--file` was passed),
/// always selects `Toolchain::Container`.
pub fn detect_toolchain(dir: &Path, force_container: bool) -> Result<Toolchain> {
    if force_container {
        return Ok(Toolchain::Container);
    }
    if dir.join("bun.lock").is_file()
        || dir.join("bun.lockb").is_file()
        || dir.join("package.json").is_file()
    {
        return Ok(Toolchain::Bun);
    }
    if dir.join("Cargo.toml").is_file() {
        return Ok(Toolchain::Rust);
    }
    if dir.join("go.mod").is_file() {
        return Ok(Toolchain::Go);
    }
    if dir.join("pyproject.toml").is_file() {
        return Ok(Toolchain::Python);
    }
    if dir.join("Dockerfile").is_file() {
        return Ok(Toolchain::Container);
    }
    bail!(
        "could not detect project toolchain in {} (expected bun.lock/package.json, Cargo.toml, go.mod, pyproject.toml, or Dockerfile)",
        dir.display()
    )
}

/// Compact wall-time & peak RSS summary captured for local command runs.
#[derive(Debug, Clone, Copy)]
pub struct ExecMetrics {
    pub duration_ms: u128,
    pub peak_rss_kib: Option<u64>,
}

impl ExecMetrics {
    pub fn format_compact(&self) -> String {
        match self.peak_rss_kib {
            Some(kib) if kib > 0 => {
                format!(
                    "{} ms (peak RSS {:.1} MiB)",
                    self.duration_ms,
                    kib as f64 / 1024.0
                )
            }
            _ => format!("{} ms", self.duration_ms),
        }
    }
}

pub(crate) fn read_children_peak_rss_kib() -> Option<u64> {
    #[cfg(unix)]
    {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &mut usage) };
        if rc != 0 || usage.ru_maxrss <= 0 {
            return None;
        }
        let raw = usage.ru_maxrss as u64;
        if cfg!(target_os = "macos") {
            Some(raw / 1024)
        } else {
            Some(raw)
        }
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn format_cmd(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn resolve_bun_program() -> String {
    serve::find_bun()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "bun".to_string())
}

fn package_json(dir: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(dir.join("package.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn package_script(dir: &Path, name: &str) -> Option<String> {
    package_json(dir)?
        .get("scripts")?
        .get(name)?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn detect_bun_entry(dir: &Path) -> Option<String> {
    if let Some(pkg) = package_json(dir) {
        for key in ["module", "main"] {
            if let Some(rel) = pkg.get(key).and_then(Value::as_str) {
                if dir.join(rel).is_file() {
                    return Some(rel.to_string());
                }
            }
        }
    }
    for candidate in [
        "src/index.tsx",
        "src/index.ts",
        "src/main.tsx",
        "src/main.ts",
        "index.tsx",
        "index.ts",
        "src/index.js",
        "index.js",
    ] {
        if dir.join(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    None
}

/// Build the local serve fallback command for projects not handled directly by `serve::detect_project`.
pub fn local_serve_fallback(
    dir: &Path,
    toolchain: Toolchain,
    entrypoint: Option<&str>,
) -> Result<(String, Vec<String>)> {
    match toolchain {
        Toolchain::Bun => {
            if let Some(ep) = entrypoint.map(str::trim).filter(|s| !s.is_empty()) {
                Ok((resolve_bun_program(), vec!["run".into(), ep.to_string()]))
            } else if package_script(dir, "dev").is_some() {
                Ok((resolve_bun_program(), vec!["run".into(), "dev".into()]))
            } else if package_script(dir, "start").is_some() {
                Ok((resolve_bun_program(), vec!["run".into(), "start".into()]))
            } else if let Some(entry) = detect_bun_entry(dir) {
                Ok((resolve_bun_program(), vec!["run".into(), entry]))
            } else {
                bail!(
                    "no `scripts.dev`, `scripts.start`, `index.html`, or entrypoint found in {}",
                    dir.display()
                )
            }
        }
        Toolchain::Go => Ok(("go".into(), vec!["run".into(), ".".into()])),
        Toolchain::Rust => Ok(("cargo".into(), vec!["run".into()])),
        Toolchain::Python => {
            if let Some(ep) = entrypoint.map(str::trim).filter(|s| !s.is_empty()) {
                return Ok(("uv".into(), vec!["run".into(), ep.to_string()]));
            }
            for candidate in ["main.py", "app.py", "server.py"] {
                if dir.join(candidate).is_file() {
                    return Ok(("uv".into(), vec!["run".into(), candidate.to_string()]));
                }
            }
            if let Ok(raw) = std::fs::read_to_string(dir.join("pyproject.toml")) {
                if let Ok(doc) = raw.parse::<toml::Value>() {
                    if let Some(script) = doc
                        .get("project")
                        .and_then(|p| p.get("scripts"))
                        .and_then(toml::Value::as_table)
                        .and_then(|t| t.keys().next())
                    {
                        return Ok(("uv".into(), vec!["run".into(), script.clone()]));
                    }
                }
            }
            bail!(
                "could not infer Python serve entrypoint in {} (pass `--entrypoint <script>` or add `[project.scripts]`)",
                dir.display()
            )
        }
        Toolchain::Container => {
            bail!(
                "cannot serve a Dockerfile-only project locally with `hanzo serve`; use `hanzo build -t ...` or `hanzo serve --cloud`"
            )
        }
    }
}

fn resolve_toolchain(
    dir: &Path,
    explicit_lang: Option<&str>,
    force_container: bool,
) -> Result<Toolchain> {
    if let Some(lang) = explicit_lang.map(str::trim).filter(|s| !s.is_empty()) {
        return Toolchain::parse(lang).ok_or_else(|| {
            anyhow!("unsupported language `{lang}` (expected: bun, rust, go, python, container)")
        });
    }
    detect_toolchain(dir, force_container)
}

fn resolve_dir(dir: &Path) -> Result<PathBuf> {
    let canon = std::fs::canonicalize(dir)
        .with_context(|| format!("project directory not found: {}", dir.display()))?;
    if !canon.is_dir() {
        bail!("project path is not a directory: {}", canon.display());
    }
    Ok(canon)
}

fn git_output(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn normalize_git_remote(remote: &str) -> String {
    let trimmed = remote.trim();
    let without_creds = match (trimmed.find("://"), trimmed.rfind('@')) {
        (Some(scheme), Some(at)) if at > scheme => {
            format!("{}{}", &trimmed[..scheme + 3], &trimmed[at + 1..])
        }
        _ => trimmed.to_string(),
    };
    if let Some(rest) = without_creds.strip_prefix("https://") {
        if let Some((_, path)) = rest.split_once('/') {
            return path.trim_matches('/').trim_end_matches(".git").to_string();
        }
    } else if let Some(rest) = without_creds.strip_prefix("ssh://") {
        if let Some((_, path)) = rest.split_once('/') {
            return path.trim_matches('/').trim_end_matches(".git").to_string();
        }
    } else if !without_creds.contains("://") {
        if let Some((_, path)) = without_creds.split_once(':') {
            return path.trim_matches('/').trim_end_matches(".git").to_string();
        }
    }
    without_creds
}

fn detect_git_repo_and_ref(dir: &Path) -> (Option<String>, Option<String>, Option<String>) {
    let repo = git_output(dir, &["remote", "get-url", "origin"]).map(|u| normalize_git_remote(&u));
    let git_ref = git_output(dir, &["rev-parse", "HEAD"])
        .or_else(|| git_output(dir, &["symbolic-ref", "--quiet", "--short", "HEAD"]));
    let rel_dir = git_output(dir, &["rev-parse", "--show-prefix"])
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty());
    (repo, git_ref, rel_dir)
}

/// Parameters for `POST /v1/build` via `hanzo build --cloud`.
#[derive(Debug, Clone)]
pub struct CloudBuildRequest<'a> {
    pub dir: &'a Path,
    pub repo: Option<&'a str>,
    pub git_ref: Option<&'a str>,
    pub lang: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub tag: Option<&'a str>,
    pub json: bool,
}

/// Parameters for `POST /v1/test` via `hanzo test --cloud`.
#[derive(Debug, Clone)]
pub struct CloudTestRequest<'a> {
    pub dir: &'a Path,
    pub repo: Option<&'a str>,
    pub git_ref: Option<&'a str>,
    pub lang: Option<&'a str>,
    pub filter: Option<&'a str>,
    pub args: &'a [String],
    pub json: bool,
}

pub fn build_cloud_payload(req: &CloudBuildRequest<'_>, lang: &str) -> Value {
    let (auto_repo, auto_ref, rel_dir) = detect_git_repo_and_ref(req.dir);
    let repo = req.repo.map(String::from).or(auto_repo);
    let git_ref = req.git_ref.map(String::from).or(auto_ref);
    let dir_str = rel_dir.unwrap_or_else(|| ".".to_string());
    let mut map = Map::new();
    if let Some(r) = repo {
        map.insert("repo".into(), json!(r));
    }
    if let Some(r) = git_ref {
        map.insert("ref".into(), json!(r));
    }
    map.insert("dir".into(), json!(dir_str));
    map.insert("lang".into(), json!(lang));
    if let Some(k) = req.kind {
        map.insert("kind".into(), json!(k));
    }
    if let Some(t) = req.tag {
        map.insert("tag".into(), json!(t));
    }
    Value::Object(map)
}

pub fn test_cloud_payload(req: &CloudTestRequest<'_>, lang: &str) -> Value {
    let (auto_repo, auto_ref, rel_dir) = detect_git_repo_and_ref(req.dir);
    let repo = req.repo.map(String::from).or(auto_repo);
    let git_ref = req.git_ref.map(String::from).or(auto_ref);
    let dir_str = rel_dir.unwrap_or_else(|| ".".to_string());
    let mut map = Map::new();
    if let Some(r) = repo {
        map.insert("repo".into(), json!(r));
    }
    if let Some(r) = git_ref {
        map.insert("ref".into(), json!(r));
    }
    map.insert("dir".into(), json!(dir_str));
    map.insert("lang".into(), json!(lang));
    if let Some(f) = req.filter {
        map.insert("filter".into(), json!(f));
    }
    if !req.args.is_empty() {
        map.insert("args".into(), json!(req.args));
    }
    Value::Object(map)
}

pub fn serve_cloud_payload(args: &serve::Args, dir: &Path, lang: &str) -> Value {
    let (auto_repo, auto_ref, rel_dir) = detect_git_repo_and_ref(dir);
    let repo = args.repo.clone().or(auto_repo);
    let git_ref = args.git_ref.clone().or(auto_ref);
    let dir_str = rel_dir.unwrap_or_else(|| ".".to_string());
    let mut map = Map::new();
    if let Some(r) = repo {
        map.insert("repo".into(), json!(r));
    }
    if let Some(r) = git_ref {
        map.insert("ref".into(), json!(r));
    }
    map.insert("dir".into(), json!(dir_str));
    map.insert("lang".into(), json!(lang));
    if let Some(d) = &args.domain {
        map.insert("domain".into(), json!(d));
    }
    if let Some(e) = &args.entrypoint {
        map.insert("entrypoint".into(), json!(e));
    }
    Value::Object(map)
}

async fn open_cloud_seam(cfg: &mut Config) -> Result<Seam> {
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND)
        .await
        .map_err(|e| anyhow!(opened(&e)))?;
    if seam.current_token()?.is_empty() {
        bail!("{SIGNED_OUT}");
    }
    Ok(seam)
}

fn env_api_override() -> Option<String> {
    for var in ["HANZO_API_URL", "HANZO_API"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

async fn cloud_post(seam: &Seam, path: &str, body: Value, action: &str) -> Result<Value> {
    let reply = match env_api_override() {
        Some(base) => seam.send_at(&base, Method::POST, path, &[], Some(body)).await?,
        None => seam.send(Method::POST, path, &[], Some(body)).await?,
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
    Err(HttpStatusError {
        path: path.to_string(),
        status: reply.status,
        detail,
        hint: None,
    }
    .into())
}

fn unwrap_data(body: &Value) -> &Value {
    match body.get("data") {
        Some(d) if d.is_object() => d,
        _ => body,
    }
}

fn print_cloud_logs(data: &Value) {
    for key in ["logs", "output", "stdout"] {
        if let Some(text) = data.get(key).and_then(Value::as_str) {
            let trimmed = text.trim_end();
            if !trimmed.is_empty() {
                println!("{trimmed}");
            }
        }
    }
    if let Some(stderr) = data.get("stderr").and_then(Value::as_str) {
        let trimmed = stderr.trim_end();
        if !trimmed.is_empty() {
            eprintln!("{trimmed}");
        }
    }
}

/// Dispatch `hanzo build --cloud` to `POST /v1/build`.
pub async fn run_cloud_build(cfg: &mut Config, req: CloudBuildRequest<'_>) -> Result<()> {
    let dir = resolve_dir(req.dir)?;
    let lang = resolve_toolchain(&dir, req.lang, false)
        .map(Toolchain::lang_id)
        .unwrap_or("auto");
    let started = Instant::now();
    let seam = open_cloud_seam(cfg).await?;
    let payload = build_cloud_payload(
        &CloudBuildRequest {
            dir: &dir,
            ..req
        },
        lang,
    );
    let resp = cloud_post(&seam, CLOUD_BUILD_ROUTE, payload, "cloud build").await?;
    emit_cloud_build_result(&resp, req.json, started.elapsed().as_millis())
}

fn emit_cloud_build_result(resp: &Value, as_json: bool, wall_ms: u128) -> Result<()> {
    let data = unwrap_data(resp);
    let status = data
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("accepted");
    let exit_code = data
        .get("exit_code")
        .or_else(|| data.get("exitCode"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let duration_ms = data
        .get("duration_ms")
        .or_else(|| data.get("durationMs"))
        .and_then(Value::as_u64)
        .map(u128::from)
        .unwrap_or(wall_ms);

    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
    } else {
        let id = data
            .get("buildJobId")
            .or_else(|| data.get("id"))
            .and_then(Value::as_str);
        let digest = data
            .get("digest")
            .or_else(|| data.get("artifact"))
            .and_then(Value::as_str);
        let failed = status.eq_ignore_ascii_case("failed") || exit_code != 0;
        let mark = if failed {
            "✗".red().bold()
        } else {
            "✓".green().bold()
        };
        let mut line = format!("{mark} cloud build {status} in {duration_ms} ms");
        if let Some(id) = id {
            line.push_str(&format!(" (id: {id})"));
        }
        if let Some(d) = digest {
            line.push_str(&format!(" [{d}]"));
        }
        println!("{line}");
        print_cloud_logs(data);
    }

    if status.eq_ignore_ascii_case("failed") || exit_code != 0 {
        let reason = data
            .get("error")
            .or_else(|| data.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("cloud build failed");
        bail!("{reason} (exit_code={exit_code})");
    }
    Ok(())
}

/// Dispatch `hanzo test --cloud` to `POST /v1/test`.
pub async fn run_cloud_test(cfg: &mut Config, req: CloudTestRequest<'_>) -> Result<()> {
    let dir = resolve_dir(req.dir)?;
    let lang = resolve_toolchain(&dir, req.lang, false)
        .map(Toolchain::lang_id)
        .unwrap_or("auto");
    let started = Instant::now();
    let seam = open_cloud_seam(cfg).await?;
    let payload = test_cloud_payload(
        &CloudTestRequest {
            dir: &dir,
            ..req
        },
        lang,
    );
    let resp = cloud_post(&seam, CLOUD_TEST_ROUTE, payload, "cloud test").await?;
    emit_cloud_test_result(&resp, req.json, started.elapsed().as_millis())
}

fn emit_cloud_test_result(resp: &Value, as_json: bool, wall_ms: u128) -> Result<()> {
    let data = unwrap_data(resp);
    let exit_code = data
        .get("exit_code")
        .or_else(|| data.get("exitCode"))
        .and_then(Value::as_i64)
        .unwrap_or_else(|| {
            let failed_flag = data.get("passed").and_then(Value::as_bool) == Some(false)
                || data
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("failed"));
            if failed_flag {
                1
            } else {
                0
            }
        });
    let duration_ms = data
        .get("duration_ms")
        .or_else(|| data.get("durationMs"))
        .and_then(Value::as_u64)
        .map(u128::from)
        .unwrap_or(wall_ms);
    let passed_count = data.get("passed").and_then(Value::as_u64);
    let failed_count = data.get("failed").and_then(Value::as_u64);
    let skipped_count = data.get("skipped").and_then(Value::as_u64);

    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
    } else {
        print_cloud_logs(data);
        let ok = exit_code == 0;
        let mark = if ok {
            "✓".green().bold()
        } else {
            "✗".red().bold()
        };
        let verdict = if ok { "passed" } else { "failed" };
        let mut counts = Vec::new();
        if let Some(p) = passed_count {
            counts.push(format!("{p} passed"));
        }
        if let Some(f) = failed_count {
            counts.push(format!("{f} failed"));
        }
        if let Some(s) = skipped_count {
            counts.push(format!("{s} skipped"));
        }
        if counts.is_empty() {
            println!("{mark} cloud test {verdict} (exit_code={exit_code}) in {duration_ms} ms");
        } else {
            println!(
                "{mark} cloud test {verdict} ({}) in {duration_ms} ms",
                counts.join(", ")
            );
        }
    }

    if exit_code != 0 {
        bail!("cloud test failed (exit_code={exit_code})");
    }
    Ok(())
}

/// Execute top-level `hanzo serve [DIR]` (local Bun-native `commands::serve` / native runtime,
/// or `--cloud` → `POST /v1/serve`).
pub async fn run_serve(args: serve::Args, cfg: &mut Config) -> Result<()> {
    let dir = resolve_dir(args.dir.as_deref().unwrap_or_else(|| Path::new(".")))?;

    if args.cloud {
        let started = Instant::now();
        let lang = match args.lang.as_deref() {
            Some(l) => resolve_toolchain(&dir, Some(l), false)?.lang_id(),
            None => detect_toolchain(&dir, false)
                .map(Toolchain::lang_id)
                .unwrap_or("web"),
        };
        let seam = open_cloud_seam(cfg).await?;
        let payload = serve_cloud_payload(&args, &dir, lang);
        let resp = cloud_post(&seam, CLOUD_SERVE_ROUTE, payload, "cloud serve").await?;
        return emit_cloud_serve_result(&resp, args.json, started.elapsed().as_millis());
    }

    if args.command.is_some() || serve::detect_project(&dir).is_ok() {
        return serve::run(args, cfg).await;
    }

    let toolchain = resolve_toolchain(&dir, args.lang.as_deref(), false)?;
    let (program, cmd_args) =
        local_serve_fallback(&dir, toolchain, args.entrypoint.as_deref())?;
    let port_str = args.port.to_string();
    let addr = format!("{}:{}", args.host, args.port);
    eprintln!(
        "{} serving [{}] via `{}` (PORT={})",
        "→".cyan(),
        toolchain.lang_id(),
        format_cmd(&program, &cmd_args),
        port_str
    );
    let started = Instant::now();
    let status = Command::new(&program)
        .args(&cmd_args)
        .current_dir(&dir)
        .env("PORT", port_str)
        .env("HOST", &args.host)
        .env("ADDR", addr)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("failed to execute `{program}` in {}", dir.display()))?;
    let metrics = ExecMetrics {
        duration_ms: started.elapsed().as_millis(),
        peak_rss_kib: read_children_peak_rss_kib(),
    };
    if !status.success() {
        eprintln!(
            "{} `{}` failed in {}",
            "✗".red().bold(),
            format_cmd(&program, &cmd_args),
            metrics.format_compact()
        );
        return Err(ChildExited {
            bin: PathBuf::from(program),
            status,
        }
        .into());
    }
    eprintln!(
        "{} served [{}] for {}",
        "✓".green().bold(),
        toolchain.lang_id(),
        metrics.format_compact()
    );
    Ok(())
}

fn emit_cloud_serve_result(resp: &Value, as_json: bool, wall_ms: u128) -> Result<()> {
    let data = unwrap_data(resp);
    let status = data
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("live");
    let url = data
        .get("url")
        .or_else(|| data.get("live_url"))
        .or_else(|| data.get("liveUrl"))
        .or_else(|| data.get("endpoint"))
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| {
            data.get("domain")
                .and_then(Value::as_str)
                .map(|d| format!("https://{d}"))
        });

    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
    } else if status.eq_ignore_ascii_case("failed") {
        let reason = data
            .get("error")
            .or_else(|| data.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("cloud serve failed");
        eprintln!(
            "{} cloud serve failed in {wall_ms} ms: {reason}",
            "✗".red().bold()
        );
    } else if let Some(ref live_url) = url {
        println!(
            "{} live at {} ({status}, {wall_ms} ms)",
            "✓".green().bold(),
            live_url.bold().green()
        );
    } else {
        println!(
            "{} cloud serve {status} ({wall_ms} ms)",
            "✓".green().bold()
        );
    }

    if status.eq_ignore_ascii_case("failed") {
        let reason = data
            .get("error")
            .or_else(|| data.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("cloud serve failed");
        bail!("{reason}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Parser)]
    struct TestServeCli {
        #[command(flatten)]
        args: serve::Args,
    }

    #[test]
    fn detects_bun_rust_go_python_and_container_toolchains() {
        let bun_lock = tempfile::tempdir().unwrap();
        std::fs::write(bun_lock.path().join("bun.lock"), "{}").unwrap();
        assert_eq!(
            detect_toolchain(bun_lock.path(), false).unwrap(),
            Toolchain::Bun
        );

        let pkg_only = tempfile::tempdir().unwrap();
        std::fs::write(pkg_only.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        assert_eq!(
            detect_toolchain(pkg_only.path(), false).unwrap(),
            Toolchain::Bun
        );

        let rust = tempfile::tempdir().unwrap();
        std::fs::write(rust.path().join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        assert_eq!(
            detect_toolchain(rust.path(), false).unwrap(),
            Toolchain::Rust
        );

        let go = tempfile::tempdir().unwrap();
        std::fs::write(go.path().join("go.mod"), "module example.com/app\n").unwrap();
        assert_eq!(detect_toolchain(go.path(), false).unwrap(), Toolchain::Go);

        let py = tempfile::tempdir().unwrap();
        std::fs::write(
            py.path().join("pyproject.toml"),
            "[project]\nname = \"app\"\n",
        )
        .unwrap();
        assert_eq!(
            detect_toolchain(py.path(), false).unwrap(),
            Toolchain::Python
        );

        let docker = tempfile::tempdir().unwrap();
        std::fs::write(docker.path().join("Dockerfile"), "FROM scratch\n").unwrap();
        assert_eq!(
            detect_toolchain(docker.path(), false).unwrap(),
            Toolchain::Container
        );

        // Explicit container flags override language manifests.
        assert_eq!(
            detect_toolchain(rust.path(), true).unwrap(),
            Toolchain::Container
        );

        let empty = tempfile::tempdir().unwrap();
        assert!(detect_toolchain(empty.path(), false).is_err());
    }

    #[test]
    fn resolves_local_serve_fallbacks_for_bun_go_rust_and_python() {
        let bun_proj = tempfile::tempdir().unwrap();
        std::fs::write(
            bun_proj.path().join("package.json"),
            r#"{"scripts":{"dev":"bun run src/dev.ts"}}"#,
        )
        .unwrap();
        let (p, a) = local_serve_fallback(bun_proj.path(), Toolchain::Bun, None).unwrap();
        assert!(p.contains("bun"));
        assert_eq!(a, ["run", "dev"]);

        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            local_serve_fallback(tmp.path(), Toolchain::Go, None).unwrap(),
            ("go".into(), vec!["run".into(), ".".into()])
        );
        assert_eq!(
            local_serve_fallback(tmp.path(), Toolchain::Rust, None).unwrap(),
            ("cargo".into(), vec!["run".into()])
        );

        std::fs::write(tmp.path().join("main.py"), "print('ok')\n").unwrap();
        assert_eq!(
            local_serve_fallback(tmp.path(), Toolchain::Python, None).unwrap(),
            ("uv".into(), vec!["run".into(), "main.py".into()])
        );
    }

    #[test]
    fn builds_structured_cloud_payloads_for_build_test_and_serve() {
        let dir = tempfile::tempdir().unwrap();

        let bp = build_cloud_payload(
            &CloudBuildRequest {
                dir: dir.path(),
                repo: Some("hanzoai/app"),
                git_ref: Some("main"),
                lang: Some("bun"),
                kind: Some("web"),
                tag: Some("v1.2.3"),
                json: true,
            },
            "bun",
        );
        assert_eq!(bp["repo"], json!("hanzoai/app"));
        assert_eq!(bp["ref"], json!("main"));
        assert_eq!(bp["dir"], json!("."));
        assert_eq!(bp["lang"], json!("bun"));
        assert_eq!(bp["kind"], json!("web"));
        assert_eq!(bp["tag"], json!("v1.2.3"));

        let extra = vec!["--bail".to_string()];
        let tp = test_cloud_payload(
            &CloudTestRequest {
                dir: dir.path(),
                repo: Some("hanzoai/app"),
                git_ref: Some("main"),
                lang: Some("go"),
                filter: Some("login"),
                args: &extra,
                json: true,
            },
            "go",
        );
        assert_eq!(tp["repo"], json!("hanzoai/app"));
        assert_eq!(tp["ref"], json!("main"));
        assert_eq!(tp["lang"], json!("go"));
        assert_eq!(tp["filter"], json!("login"));
        assert_eq!(tp["args"], json!(["--bail"]));

        let s = TestServeCli::try_parse_from([
            "serve",
            "--cloud",
            "--repo",
            "hanzoai/app",
            "--ref",
            "main",
            "--domain",
            "app.hanzo.ai",
            "--entrypoint",
            "bun run start",
        ])
        .unwrap()
        .args;
        let sp = serve_cloud_payload(&s, dir.path(), "bun");
        assert_eq!(sp["repo"], json!("hanzoai/app"));
        assert_eq!(sp["ref"], json!("main"));
        assert_eq!(sp["lang"], json!("bun"));
        assert_eq!(sp["domain"], json!("app.hanzo.ai"));
        assert_eq!(sp["entrypoint"], json!("bun run start"));
    }

    #[tokio::test]
    async fn cloud_post_dispatches_build_test_and_serve_and_enforces_exit_code() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let body = match path {
                        "/v1/build" => json!({
                            "status": "succeeded",
                            "buildJobId": "bld_test_1",
                            "digest": "sha256:abc123",
                            "duration_ms": 142
                        }),
                        "/v1/test" if req.contains("fail_case") => json!({
                            "status": "failed",
                            "exit_code": 1,
                            "passed": 3,
                            "failed": 1,
                            "duration_ms": 88,
                            "stderr": "assertion failed"
                        }),
                        "/v1/test" => json!({
                            "status": "passed",
                            "exit_code": 0,
                            "passed": 4,
                            "failed": 0,
                            "duration_ms": 45
                        }),
                        "/v1/serve" => json!({
                            "status": "live",
                            "url": "https://demo.hanzo.ai"
                        }),
                        _ => json!({"error": "not found"}),
                    }
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let seam = Seam::for_http_test(format!("http://{addr}"), "tok-test", Some("hanzo".into()));

        let build_resp = seam
            .send(
                Method::POST,
                CLOUD_BUILD_ROUTE,
                &[],
                Some(json!({"lang": "bun"})),
            )
            .await
            .unwrap()
            .body;
        emit_cloud_build_result(&build_resp, true, 10).unwrap();

        let pass_resp = seam
            .send(
                Method::POST,
                CLOUD_TEST_ROUTE,
                &[],
                Some(json!({"lang": "rust"})),
            )
            .await
            .unwrap()
            .body;
        emit_cloud_test_result(&pass_resp, true, 10).unwrap();

        let fail_resp = seam
            .send(
                Method::POST,
                CLOUD_TEST_ROUTE,
                &[],
                Some(json!({"lang": "rust", "filter": "fail_case"})),
            )
            .await
            .unwrap()
            .body;
        assert!(emit_cloud_test_result(&fail_resp, true, 10).is_err());

        let serve_resp = seam
            .send(
                Method::POST,
                CLOUD_SERVE_ROUTE,
                &[],
                Some(json!({"lang": "bun", "domain": "demo.hanzo.ai"})),
            )
            .await
            .unwrap()
            .body;
        emit_cloud_serve_result(&serve_resp, true, 10).unwrap();
    }
}
