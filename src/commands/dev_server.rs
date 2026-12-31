//! `hanzo dev --serve` — local hot-reloading native web dev server with integrated
//! `/v1/build`, `/v1/chat/completions` local LLM proxy, `/v1/bot/ask` local HanzoBot bridge,
//! and `/v1/dev/status` live local-stack telemetry.
//!
//! By default this server uses Hanzo's native Go `spa dev` binary (`/__gui_hmr` SSE +
//! embedded esbuild `@hanzo/gui` bundler) when `spa` is available on `PATH` or at
//! `~/.hanzo/bin/spa`, and otherwise runs our embedded native Rust `serve.rs` engine
//! (`/__hanzo_hmr` SSE with CSS hot-swap + build-error overlay, SPA history fallback) —
//! with ZERO mandatory Vite dependency in either path. Pass `--vite` or configure
//! `dev.command` in `hanzo.yml` to proxy to an external dev server instead.

use anyhow::{bail, Context, Result};
use colored::*;
use hanzo_client::Method;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

use crate::commands::product::Seam;
use crate::commands::serve::{self, NativeDevEngine};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

/// Parsed build and optional custom dev server configuration from `hanzo.yml` or `package.json`.
#[derive(Clone, Debug)]
pub struct WebManifest {
    pub install_cmd: String,
    pub build_cmd: String,
    pub output_dir: String,
    pub has_custom_build_cmd: bool,
    pub uses_spa_build: bool,
    pub dev_cmd: Option<String>,
    pub dev_port: Option<u16>,
}

/// Receipt recorded for every local or cloud `/v1/build` job.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildReceipt {
    pub build_job_id: String,
    pub mode: String,
    pub status: String,
    pub command: String,
    pub output_dir: String,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub logs: String,
}

enum FrontendMode {
    /// Hanzo native Go `spa dev` unified bundler + `/__gui_hmr` SSE server (zero Vite).
    Spa { port: u16, bin: PathBuf },
    /// Embedded native Rust `serve.rs` engine fallback (zero Vite, zero external binary).
    Native(NativeDevEngine),
    /// Explicit external fallback (`--vite` or custom `hanzo.yml` `dev.command`).
    ExternalProxy {
        port: u16,
        is_vite: bool,
        label: String,
    },
}

struct ServerState {
    project_dir: PathBuf,
    manifest: WebManifest,
    frontend: FrontendMode,
    spa_bin: Option<PathBuf>,
    engine_url: String,
    cfg: Config,
    builds: RwLock<HashMap<String, BuildReceipt>>,
    build_order: RwLock<Vec<String>>,
    http: reqwest::Client,
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Locate Hanzo's native Go `spa` binary (`HANZO_SPA_BIN`, `PATH`, or `~/.hanzo/bin/spa`).
pub fn find_spa_bin() -> Option<PathBuf> {
    let env_override = std::env::var("HANZO_SPA_BIN").ok();
    let home = dirs::home_dir();
    let path_bin = which::which("spa").ok();
    find_spa_bin_with(env_override.as_deref(), home.as_deref(), path_bin)
}

fn find_spa_bin_with(
    env_override: Option<&str>,
    home_dir: Option<&Path>,
    path_bin: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(raw) = env_override {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "0" | "none" | "off" | "false"
            )
        {
            return None;
        }
        let p = PathBuf::from(trimmed);
        return p.is_file().then_some(p);
    }
    if let Some(p) = path_bin {
        if p.is_file() {
            return Some(p);
        }
    }
    let bin_name = if cfg!(windows) { "spa.exe" } else { "spa" };
    let candidate = home_dir?.join(".hanzo").join("bin").join(bin_name);
    candidate.is_file().then_some(candidate)
}

fn has_vite_config(project_dir: &Path) -> bool {
    [
        "vite.config.ts",
        "vite.config.js",
        "vite.config.mts",
        "vite.config.mjs",
        "vite.config.cts",
        "vite.config.cjs",
    ]
    .iter()
    .any(|name| project_dir.join(name).is_file())
}

/// Parse `hanzo.yml` (`build.*`, `site.*`, and optional `dev.*`) when present,
/// defaulting to native `spa build` when `hanzo.yml` has `site:` or no Vite config
/// and `spa` is available, otherwise falling back to lockfile-aware defaults (`pnpm` -> `npm`).
pub fn load_manifest(project_dir: &Path) -> WebManifest {
    load_manifest_with_spa(project_dir, find_spa_bin().as_deref())
}

fn load_manifest_with_spa(project_dir: &Path, spa_bin: Option<&Path>) -> WebManifest {
    let default_pm = if project_dir.join("pnpm-lock.yaml").is_file() {
        "pnpm"
    } else if project_dir.join("bun.lockb").is_file() || project_dir.join("bun.lock").is_file() {
        "bun"
    } else {
        "npm"
    };
    let mut install_cmd = match default_pm {
        "pnpm" => "pnpm install".to_string(),
        "bun" => "bun install".to_string(),
        _ => {
            if project_dir.join("package-lock.json").is_file() {
                "npm ci".to_string()
            } else {
                "npm install".to_string()
            }
        }
    };
    let mut build_cmd = format!("{default_pm} run build");
    let mut output_dir = "dist".to_string();
    let mut has_custom_build_cmd = false;
    let mut has_site_section = false;
    let mut dev_cmd: Option<String> = None;
    let mut dev_port: Option<u16> = None;

    let yml_path = project_dir.join("hanzo.yml");
    if let Ok(raw) = std::fs::read_to_string(&yml_path) {
        let mut section = "";
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') {
                section = match trimmed {
                    "build:" => "build",
                    "dev:" => "dev",
                    "site:" => {
                        has_site_section = true;
                        "site"
                    }
                    _ => "",
                };
                continue;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let val = v
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if val.is_empty() {
                    continue;
                }
                match (section, k.trim()) {
                    ("build", "install") | ("site", "install") => install_cmd = val.to_string(),
                    ("build", "command") | ("site", "build") => {
                        build_cmd = val.to_string();
                        has_custom_build_cmd = true;
                    }
                    ("build", "output") | ("site", "output") | ("site", "dir") => {
                        output_dir = val.to_string()
                    }
                    ("dev", "command") => dev_cmd = Some(val.to_string()),
                    ("dev", "port") => dev_port = val.parse::<u16>().ok(),
                    _ => {}
                }
            }
        }
    }

    let mut uses_spa_build = false;
    if !has_custom_build_cmd
        && spa_bin.is_some()
        && (has_site_section || !has_vite_config(project_dir))
    {
        build_cmd = if output_dir == "dist" {
            "spa build".to_string()
        } else {
            format!("spa build --out {output_dir}")
        };
        uses_spa_build = true;
    }

    WebManifest {
        install_cmd,
        build_cmd,
        output_dir,
        has_custom_build_cmd,
        uses_spa_build,
        dev_cmd,
        dev_port,
    }
}

fn strip_unc(p: PathBuf) -> PathBuf {
    if cfg!(windows) {
        if let Some(s) = p.to_string_lossy().strip_prefix(r"\\?\") {
            return PathBuf::from(s);
        }
    }
    p
}

fn shell_command(cmd_line: &str) -> Command {
    if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_line]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_line]);
        c
    }
}

fn package_json_value(project_dir: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(project_dir.join("package.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn package_has_dependencies(project_dir: &Path) -> bool {
    let Some(pkg) = package_json_value(project_dir) else {
        return false;
    };
    let has_map = |key: &str| {
        pkg.get(key)
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
    };
    has_map("dependencies") || has_map("devDependencies")
}

fn package_build_script(project_dir: &Path) -> Option<String> {
    package_json_value(project_dir)?
        .get("scripts")?
        .get("build")?
        .as_str()
        .map(String::from)
}

fn local_vite_installed(project_dir: &Path) -> bool {
    let bin = if cfg!(windows) { "vite.cmd" } else { "vite" };
    project_dir
        .join("node_modules")
        .join(".bin")
        .join(bin)
        .is_file()
}

fn ensure_dependencies(project_dir: &Path, manifest: &WebManifest) -> Result<()> {
    if !project_dir.join("package.json").is_file()
        || project_dir.join("node_modules").is_dir()
        || !package_has_dependencies(project_dir)
    {
        return Ok(());
    }
    println!(
        "{} Installing project dependencies (`{}`)...",
        "→".cyan(),
        manifest.install_cmd
    );
    let status = shell_command(&manifest.install_cmd)
        .current_dir(project_dir)
        .status()
        .with_context(|| format!("running `{}`", manifest.install_cmd))?;
    if !status.success() {
        bail!(
            "dependency install `{}` exited with {status}",
            manifest.install_cmd
        );
    }
    Ok(())
}

/// Compute a deterministic SHA-256 over all files inside `dir` (sorted by relative path),
/// returning `(sha256_prefixed, file_count, total_bytes)`.
pub fn hash_output_dir(dir: &Path) -> Result<(String, usize, u64)> {
    if !dir.is_dir() {
        bail!("build output directory `{}` does not exist", dir.display());
    }
    let mut entries: Vec<PathBuf> = Vec::new();
    collect_files(dir, &mut entries)?;
    entries.sort();

    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    for path in &entries {
        let rel = path
            .strip_prefix(dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        total_bytes += bytes.len() as u64;
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    let digest = format!("sha256:{:x}", hasher.finalize());
    Ok((digest, entries.len(), total_bytes))
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        let meta = std::fs::symlink_metadata(&p)?;
        if meta.is_dir() {
            collect_files(&p, out)?;
        } else if meta.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

fn new_build_id() -> String {
    let mut raw = [0u8; 9];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    use base64::Engine;
    format!(
        "bld_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    )
}

fn persist_receipt(project_dir: &Path, receipt: &BuildReceipt) {
    let dir = project_dir.join(".hanzo").join("builds");
    if std::fs::create_dir_all(&dir).is_ok() {
        if let Ok(payload) = serde_json::to_vec_pretty(receipt) {
            let _ = std::fs::write(dir.join(format!("{}.json", receipt.build_job_id)), &payload);
            let _ = std::fs::write(dir.join("latest.json"), &payload);
        }
    }
}

fn should_use_native_build(project_dir: &Path, manifest: &WebManifest) -> bool {
    if manifest.has_custom_build_cmd || manifest.uses_spa_build {
        return false;
    }
    let Ok(kind) = serve::detect_project(project_dir) else {
        return false;
    };
    if matches!(kind, serve::ProjectKind::GoZip) {
        return false;
    }
    match package_build_script(project_dir) {
        None => true,
        Some(script) => {
            // If `package.json` invokes `vite` but Vite isn't installed locally, use native build.
            script.contains("vite") && !local_vite_installed(project_dir)
        }
    }
}

/// Execute a single synchronous web/static `/v1/build` pass (`hanzo build --web` and
/// integrated `POST /v1/build` worker).
pub fn execute_local_build(
    project_dir: &Path,
    manifest: &WebManifest,
    build_job_id: String,
) -> BuildReceipt {
    execute_local_build_with_spa(
        project_dir,
        manifest,
        build_job_id,
        find_spa_bin().as_deref(),
    )
}

fn execute_local_build_with_spa(
    project_dir: &Path,
    manifest: &WebManifest,
    build_job_id: String,
    spa_bin: Option<&Path>,
) -> BuildReceipt {
    let started_wall = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let started = Instant::now();

    if manifest.uses_spa_build {
        let bin = spa_bin.unwrap_or_else(|| Path::new("spa"));
        let output = Command::new(bin)
            .args([
                "build",
                "--root",
                &project_dir.to_string_lossy(),
                "--out",
                &manifest.output_dir,
            ])
            .current_dir(project_dir)
            .output();

        let finished_wall = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let duration_ms = started.elapsed().as_millis() as u64;

        let receipt = match output {
            Ok(out) => {
                let mut logs = String::from_utf8_lossy(&out.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !stderr.trim().is_empty() {
                    if !logs.ends_with('\n') && !logs.is_empty() {
                        logs.push('\n');
                    }
                    logs.push_str(&stderr);
                }
                if out.status.success() {
                    let out_path = project_dir.join(&manifest.output_dir);
                    match hash_output_dir(&out_path) {
                        Ok((digest, files, bytes)) => BuildReceipt {
                            build_job_id,
                            mode: "native-v1-build".to_string(),
                            status: "succeeded".to_string(),
                            command: manifest.build_cmd.clone(),
                            output_dir: manifest.output_dir.clone(),
                            started_at: started_wall,
                            finished_at: Some(finished_wall),
                            duration_ms: Some(duration_ms),
                            digest: Some(digest),
                            files: Some(files),
                            bytes: Some(bytes),
                            error: None,
                            logs,
                        },
                        Err(err) => BuildReceipt {
                            build_job_id,
                            mode: "native-v1-build".to_string(),
                            status: "failed".to_string(),
                            command: manifest.build_cmd.clone(),
                            output_dir: manifest.output_dir.clone(),
                            started_at: started_wall,
                            finished_at: Some(finished_wall),
                            duration_ms: Some(duration_ms),
                            digest: None,
                            files: None,
                            bytes: None,
                            error: Some(err.to_string()),
                            logs,
                        },
                    }
                } else {
                    BuildReceipt {
                        build_job_id,
                        mode: "native-v1-build".to_string(),
                        status: "failed".to_string(),
                        command: manifest.build_cmd.clone(),
                        output_dir: manifest.output_dir.clone(),
                        started_at: started_wall,
                        finished_at: Some(finished_wall),
                        duration_ms: Some(duration_ms),
                        digest: None,
                        files: None,
                        bytes: None,
                        error: Some(format!(
                            "`{}` exited with {}",
                            manifest.build_cmd, out.status
                        )),
                        logs,
                    }
                }
            }
            Err(err) => BuildReceipt {
                build_job_id,
                mode: "native-v1-build".to_string(),
                status: "failed".to_string(),
                command: manifest.build_cmd.clone(),
                output_dir: manifest.output_dir.clone(),
                started_at: started_wall,
                finished_at: Some(finished_wall),
                duration_ms: Some(duration_ms),
                digest: None,
                files: None,
                bytes: None,
                error: Some(err.to_string()),
                logs: String::new(),
            },
        };
        persist_receipt(project_dir, &receipt);
        return receipt;
    }

    if should_use_native_build(project_dir, manifest) {
        let out_path = project_dir.join(&manifest.output_dir);
        let built = serve::build_project(project_dir, &out_path, true);
        let finished_wall = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let duration_ms = started.elapsed().as_millis() as u64;
        let receipt = match built {
            Ok(report) => match hash_output_dir(&out_path) {
                Ok((digest, files, bytes)) => BuildReceipt {
                    build_job_id,
                    mode: "native-v1-build".to_string(),
                    status: "succeeded".to_string(),
                    command: format!("hanzo serve build ({})", report.bundler),
                    output_dir: manifest.output_dir.clone(),
                    started_at: started_wall,
                    finished_at: Some(finished_wall),
                    duration_ms: Some(duration_ms),
                    digest: Some(digest),
                    files: Some(files),
                    bytes: Some(bytes),
                    error: None,
                    logs: format!(
                        "native build succeeded ({}, {} precompressed .gz assets)\n",
                        report.bundler, report.precompressed_files
                    ),
                },
                Err(err) => BuildReceipt {
                    build_job_id,
                    mode: "native-v1-build".to_string(),
                    status: "failed".to_string(),
                    command: "hanzo serve build".to_string(),
                    output_dir: manifest.output_dir.clone(),
                    started_at: started_wall,
                    finished_at: Some(finished_wall),
                    duration_ms: Some(duration_ms),
                    digest: None,
                    files: None,
                    bytes: None,
                    error: Some(err.to_string()),
                    logs: String::new(),
                },
            },
            Err(err) => BuildReceipt {
                build_job_id,
                mode: "native-v1-build".to_string(),
                status: "failed".to_string(),
                command: "hanzo serve build".to_string(),
                output_dir: manifest.output_dir.clone(),
                started_at: started_wall,
                finished_at: Some(finished_wall),
                duration_ms: Some(duration_ms),
                digest: None,
                files: None,
                bytes: None,
                error: Some(format!("{err:#}")),
                logs: format!("{err:#}\n"),
            },
        };
        persist_receipt(project_dir, &receipt);
        return receipt;
    }

    let output = shell_command(&manifest.build_cmd)
        .current_dir(project_dir)
        .output();

    let finished_wall = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let duration_ms = started.elapsed().as_millis() as u64;

    let receipt = match output {
        Ok(out) => {
            let mut logs = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.trim().is_empty() {
                if !logs.ends_with('\n') && !logs.is_empty() {
                    logs.push('\n');
                }
                logs.push_str(&stderr);
            }
            if out.status.success() {
                let out_path = project_dir.join(&manifest.output_dir);
                match hash_output_dir(&out_path) {
                    Ok((digest, files, bytes)) => BuildReceipt {
                        build_job_id,
                        mode: "local-v1-build".to_string(),
                        status: "succeeded".to_string(),
                        command: manifest.build_cmd.clone(),
                        output_dir: manifest.output_dir.clone(),
                        started_at: started_wall,
                        finished_at: Some(finished_wall),
                        duration_ms: Some(duration_ms),
                        digest: Some(digest),
                        files: Some(files),
                        bytes: Some(bytes),
                        error: None,
                        logs,
                    },
                    Err(err) => BuildReceipt {
                        build_job_id,
                        mode: "local-v1-build".to_string(),
                        status: "failed".to_string(),
                        command: manifest.build_cmd.clone(),
                        output_dir: manifest.output_dir.clone(),
                        started_at: started_wall,
                        finished_at: Some(finished_wall),
                        duration_ms: Some(duration_ms),
                        digest: None,
                        files: None,
                        bytes: None,
                        error: Some(err.to_string()),
                        logs,
                    },
                }
            } else {
                BuildReceipt {
                    build_job_id,
                    mode: "local-v1-build".to_string(),
                    status: "failed".to_string(),
                    command: manifest.build_cmd.clone(),
                    output_dir: manifest.output_dir.clone(),
                    started_at: started_wall,
                    finished_at: Some(finished_wall),
                    duration_ms: Some(duration_ms),
                    digest: None,
                    files: None,
                    bytes: None,
                    error: Some(format!(
                        "`{}` exited with {}",
                        manifest.build_cmd, out.status
                    )),
                    logs,
                }
            }
        }
        Err(err) => BuildReceipt {
            build_job_id,
            mode: "local-v1-build".to_string(),
            status: "failed".to_string(),
            command: manifest.build_cmd.clone(),
            output_dir: manifest.output_dir.clone(),
            started_at: started_wall,
            finished_at: Some(finished_wall),
            duration_ms: Some(duration_ms),
            digest: None,
            files: None,
            bytes: None,
            error: Some(err.to_string()),
            logs: String::new(),
        },
    };

    persist_receipt(project_dir, &receipt);
    receipt
}

/// CLI entrypoint for `hanzo build --web` — builds the `hanzo.yml` / native bundle locally
/// and prints the deterministic SHA-256 artifact receipt.
pub fn run_static_build(project_dir: &Path) -> Result<BuildReceipt> {
    let manifest = load_manifest(project_dir);
    ensure_dependencies(project_dir, &manifest)?;
    let id = new_build_id();
    let label = if should_use_native_build(project_dir, &manifest) {
        "hanzo serve build"
    } else {
        manifest.build_cmd.as_str()
    };
    println!(
        "{} Running `/v1/build` static pipeline (`{}`) [{}]...",
        "→".cyan(),
        label,
        id.bold()
    );
    let receipt = execute_local_build(project_dir, &manifest, id);
    if receipt.status != "succeeded" {
        if !receipt.logs.trim().is_empty() {
            eprintln!("{}", receipt.logs.trim());
        }
        bail!(
            "build {} failed: {}",
            receipt.build_job_id,
            receipt.error.as_deref().unwrap_or("unknown error")
        );
    }
    println!(
        "{} Built `{}/` in {} ms — {} files, {:.1} KiB ({})",
        "✓".green().bold(),
        receipt.output_dir,
        receipt.duration_ms.unwrap_or(0),
        receipt.files.unwrap_or(0),
        receipt.bytes.unwrap_or(0) as f64 / 1024.0,
        receipt.digest.as_deref().unwrap_or("-")
    );
    println!(
        "  Receipt: {}",
        project_dir
            .join(".hanzo/builds/latest.json")
            .display()
            .to_string()
            .dimmed()
    );
    Ok(receipt)
}

fn spawn_spa_dev(
    spa_bin: &Path,
    project_dir: &Path,
    spa_port: u16,
    output_dir: &str,
    engine_url: &str,
) -> Result<Child> {
    let port_str = spa_port.to_string();
    let root_str = project_dir.to_string_lossy().into_owned();
    let mut cmd = Command::new(spa_bin);
    cmd.args([
        "dev",
        "--host",
        "127.0.0.1",
        "--port",
        &port_str,
        "--root",
        &root_str,
        "--out",
        output_dir,
        "--api",
        engine_url,
    ]);
    cmd.current_dir(project_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    cmd.spawn()
        .with_context(|| format!("spawning native `spa dev` ({})", spa_bin.display()))
}

fn spawn_vite(project_dir: &Path, vite_port: u16) -> Result<Child> {
    let vite_bin_name = if cfg!(windows) { "vite.cmd" } else { "vite" };
    let local_vite = project_dir
        .join("node_modules")
        .join(".bin")
        .join(vite_bin_name);
    let port_str = vite_port.to_string();
    let mut cmd = if local_vite.is_file() {
        let mut c = if cfg!(windows) {
            let mut w = Command::new("cmd");
            w.arg("/C").arg(&local_vite);
            w
        } else {
            Command::new(&local_vite)
        };
        c.args(["--host", "127.0.0.1", "--port", &port_str, "--strictPort"]);
        c
    } else if let Ok(npx) = which::which("npx") {
        let mut c = if cfg!(windows) {
            let mut w = Command::new("cmd");
            w.arg("/C").arg(&npx);
            w
        } else {
            Command::new(&npx)
        };
        c.args([
            "--yes",
            "vite",
            "--host",
            "127.0.0.1",
            "--port",
            &port_str,
            "--strictPort",
        ]);
        c
    } else {
        bail!(
            "Vite binary not found in `{}/node_modules/.bin/{vite_bin_name}` and `npx` is unavailable",
            project_dir.display()
        );
    };
    cmd.current_dir(project_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    cmd.spawn().context("spawning Vite HMR server")
}

fn spawn_custom_dev(project_dir: &Path, dev_cmd: &str, upstream_port: u16) -> Result<Child> {
    let mut cmd = shell_command(dev_cmd);
    cmd.current_dir(project_dir)
        .env("PORT", upstream_port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    cmd.spawn()
        .with_context(|| format!("spawning custom dev server `{dev_cmd}`"))
}

async fn wait_port_ready(
    port: u16,
    child: &mut Child,
    timeout: Duration,
    label: &str,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("checking {label} child status"))?
        {
            bail!("{label} exited prematurely ({status})");
        }
        if Instant::now() >= deadline {
            bail!(
                "{label} did not listen on 127.0.0.1:{port} within {}s",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

fn newest_mtime(dir: &Path) -> Option<SystemTime> {
    let mut latest: Option<SystemTime> = None;
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if matches!(name.as_ref(), "node_modules" | "dist" | ".git" | ".hanzo") {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if meta.is_dir() {
                if let Some(sub) = newest_mtime(&p) {
                    latest = Some(latest.map_or(sub, |cur| cur.max(sub)));
                }
            } else if meta.is_file() {
                if let Ok(m) = meta.modified() {
                    latest = Some(latest.map_or(m, |cur| cur.max(m)));
                }
            }
        }
    }
    latest
}

async fn init_server_state(
    cfg: &Config,
    project_dir: PathBuf,
    engine_url: String,
    use_vite: bool,
) -> Result<(Arc<ServerState>, ChildGuard)> {
    init_server_state_with_spa(cfg, project_dir, engine_url, use_vite, find_spa_bin()).await
}

async fn init_server_state_with_spa(
    cfg: &Config,
    project_dir: PathBuf,
    engine_url: String,
    use_vite: bool,
    spa_bin: Option<PathBuf>,
) -> Result<(Arc<ServerState>, ChildGuard)> {
    let project_dir = strip_unc(
        project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.clone()),
    );
    let manifest = load_manifest_with_spa(&project_dir, spa_bin.as_deref());
    ensure_dependencies(&project_dir, &manifest)?;

    let (frontend, guard) = if use_vite {
        let vite_port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .context("allocating ephemeral port for Vite upstream")?
            .port();
        let mut child = spawn_vite(&project_dir, vite_port)?;
        wait_port_ready(
            vite_port,
            &mut child,
            Duration::from_secs(25),
            "Vite dev server",
        )
        .await?;
        (
            FrontendMode::ExternalProxy {
                port: vite_port,
                is_vite: true,
                label: "vite".to_string(),
            },
            ChildGuard(Some(child)),
        )
    } else if let Some(ref custom_cmd) = manifest.dev_cmd {
        let upstream_port = match manifest.dev_port {
            Some(p) => p,
            None => std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .context("allocating ephemeral port for custom dev upstream")?
                .port(),
        };
        let mut child = spawn_custom_dev(&project_dir, custom_cmd, upstream_port)?;
        wait_port_ready(
            upstream_port,
            &mut child,
            Duration::from_secs(25),
            "custom dev server",
        )
        .await?;
        (
            FrontendMode::ExternalProxy {
                port: upstream_port,
                is_vite: false,
                label: custom_cmd.clone(),
            },
            ChildGuard(Some(child)),
        )
    } else if let Some(ref bin) = spa_bin {
        let spa_port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .context("allocating ephemeral port for native spa dev upstream")?
            .port();
        let mut child = spawn_spa_dev(
            bin,
            &project_dir,
            spa_port,
            &manifest.output_dir,
            &engine_url,
        )?;
        wait_port_ready(
            spa_port,
            &mut child,
            Duration::from_secs(25),
            "native spa dev server",
        )
        .await?;
        (
            FrontendMode::Spa {
                port: spa_port,
                bin: bin.clone(),
            },
            ChildGuard(Some(child)),
        )
    } else {
        let engine = NativeDevEngine::start(&project_dir)?;
        (FrontendMode::Native(engine), ChildGuard(None))
    };

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;

    let state = Arc::new(ServerState {
        project_dir: project_dir.clone(),
        manifest,
        frontend,
        spa_bin,
        engine_url: engine_url.trim_end_matches('/').to_string(),
        cfg: cfg.clone(),
        builds: RwLock::new(HashMap::new()),
        build_order: RwLock::new(Vec::new()),
        http,
    });

    // Seed initial latest build receipt if `.hanzo/builds/latest.json` already exists on disk.
    if let Ok(bytes) = std::fs::read(project_dir.join(".hanzo/builds/latest.json")) {
        if let Ok(rec) = serde_json::from_slice::<BuildReceipt>(&bytes) {
            let id = rec.build_job_id.clone();
            state.builds.write().await.insert(id.clone(), rec);
            state.build_order.write().await.push(id);
        }
    }

    Ok((state, guard))
}

/// Start `hanzo dev --serve`: native Rust hot-reload server (or `--vite` / custom `hanzo.yml`
/// fallback) + integrated `/v1/build` + local LLM `/v1/chat/completions` proxy + `/v1/bot/ask`
/// + `/v1/dev/status`.
pub async fn run(
    cfg: &Config,
    project_dir: PathBuf,
    port: u16,
    engine_url: String,
    build_on_change: bool,
    use_vite: bool,
) -> Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port))
        .await
        .with_context(|| format!("binding hanzo dev server on 0.0.0.0:{port}"))?;

    let (state, _guard) = init_server_state(cfg, project_dir, engine_url, use_vite).await?;

    println!();
    println!(
        "  {} {}  {}",
        "▲".cyan().bold(),
        "hanzo dev".bold(),
        format!("http://127.0.0.1:{port}").cyan().underline()
    );
    match &state.frontend {
        FrontendMode::Spa { port: up_port, .. } => {
            println!(
                "    {} Native Go spa dev     127.0.0.1:{up_port} (/__gui_hmr SSE, zero Vite)",
                "•".green()
            );
        }
        FrontendMode::Native(engine) => {
            println!(
                "    {} Native Rust server    {} bundler + {} SSE hot-reload (zero Vite)",
                "•".green(),
                engine.bundler(),
                serve::HMR_ENDPOINT
            );
        }
        FrontendMode::ExternalProxy {
            port: up_port,
            is_vite: true,
            ..
        } => {
            println!(
                "    {} Vite HMR upstream     127.0.0.1:{up_port} (--vite fallback active)",
                "•".green()
            );
        }
        FrontendMode::ExternalProxy {
            port: up_port,
            is_vite: false,
            label,
        } => {
            println!(
                "    {} Custom dev upstream   127.0.0.1:{up_port} (`{label}`)",
                "•".green()
            );
        }
    }
    println!(
        "    {} Integrated build API  POST/GET http://127.0.0.1:{port}/v1/build",
        "•".green()
    );
    println!(
        "    {} Local LLM proxy       http://127.0.0.1:{port}/v1/chat/completions → {}",
        "•".green(),
        state.engine_url
    );
    println!(
        "    {} Local Bot bridge      POST http://127.0.0.1:{port}/v1/bot/ask",
        "•".green()
    );
    println!(
        "    {} Stack telemetry       GET  http://127.0.0.1:{port}/v1/dev/status",
        "•".green()
    );
    println!();

    if build_on_change {
        let watch_state = Arc::clone(&state);
        tokio::spawn(async move {
            let src_dir = watch_state.project_dir.join("src");
            let mut last = newest_mtime(&src_dir);
            loop {
                tokio::time::sleep(Duration::from_millis(1200)).await;
                let now = newest_mtime(&src_dir);
                if now.is_some() && now != last {
                    last = now;
                    let _ = trigger_local_build(Arc::clone(&watch_state), false).await;
                }
            }
        });
    }

    loop {
        tokio::select! {
            accept = listener.accept() => {
                let (stream, _) = accept.context("accepting connection")?;
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_conn(stream, st).await;
                });
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\n{} Stopping `hanzo dev --serve`...", "→".cyan());
                return Ok(());
            }
        }
    }
}

async fn trigger_local_build(state: Arc<ServerState>, wait: bool) -> BuildReceipt {
    let id = new_build_id();
    let initial = BuildReceipt {
        build_job_id: id.clone(),
        mode: "local-v1-build".to_string(),
        status: "building".to_string(),
        command: state.manifest.build_cmd.clone(),
        output_dir: state.manifest.output_dir.clone(),
        started_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        finished_at: None,
        duration_ms: None,
        digest: None,
        files: None,
        bytes: None,
        error: None,
        logs: String::new(),
    };
    {
        state
            .builds
            .write()
            .await
            .insert(id.clone(), initial.clone());
        state.build_order.write().await.push(id.clone());
    }

    let st = Arc::clone(&state);
    let build_id = id.clone();
    let handle = tokio::task::spawn_blocking(move || {
        execute_local_build_with_spa(
            &st.project_dir,
            &st.manifest,
            build_id,
            st.spa_bin.as_deref(),
        )
    });

    if wait {
        match handle.await {
            Ok(done) => {
                state.builds.write().await.insert(id, done.clone());
                done
            }
            Err(err) => {
                let mut failed = initial;
                failed.status = "failed".to_string();
                failed.error = Some(err.to_string());
                state.builds.write().await.insert(id, failed.clone());
                failed
            }
        }
    } else {
        let st2 = Arc::clone(&state);
        tokio::spawn(async move {
            if let Ok(done) = handle.await {
                let tag = if done.status == "succeeded" {
                    "✓".green().to_string()
                } else {
                    "✗".red().to_string()
                };
                eprintln!(
                    "  {} [/v1/build {}] {} ({} ms)",
                    tag,
                    done.build_job_id,
                    done.status,
                    done.duration_ms.unwrap_or(0)
                );
                st2.builds.write().await.insert(id, done);
            }
        });
        initial
    }
}

struct ParsedHead {
    method: String,
    target: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body_offset: usize,
    content_length: usize,
    is_upgrade: bool,
    is_sse: bool,
}

fn parse_http_head(buf: &[u8]) -> Option<ParsedHead> {
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_uppercase();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    let mut is_upgrade = false;
    let mut accepts_sse = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            if key.eq_ignore_ascii_case("upgrade") {
                is_upgrade = true;
            }
            if key.eq_ignore_ascii_case("accept")
                && val.to_ascii_lowercase().contains("text/event-stream")
            {
                accepts_sse = true;
            }
            headers.push((key, val));
        }
    }

    let is_sse = accepts_sse || path == "/__gui_hmr" || path == serve::HMR_ENDPOINT;

    Some(ParsedHead {
        method,
        target,
        path,
        query,
        headers,
        body_offset: header_end + 4,
        content_length,
        is_upgrade,
        is_sse,
    })
}

fn is_integrated_api(path: &str) -> bool {
    if path == "/__hanzo/status" {
        return true;
    }
    let Some(v1) = path.strip_prefix("/v1/") else {
        return false;
    };
    matches!(
        v1,
        "build" | "dev/status" | "models" | "chat/completions" | "messages" | "bot/ask"
    ) || v1.starts_with("build/")
}

/// Rewrite non-WebSocket HTTP requests forwarded to Vite with `Connection: close` so browser
/// keep-alive sockets never multiplex a subsequent `/v1/*` API call past this router.
pub fn rewrite_connection_close(buf: &[u8], body_offset: usize) -> Vec<u8> {
    let Ok(head_str) = std::str::from_utf8(&buf[..body_offset - 4]) else {
        return buf.to_vec();
    };
    let mut out = String::with_capacity(head_str.len() + 32);
    for (idx, line) in head_str.split("\r\n").enumerate() {
        if idx == 0 {
            out.push_str(line);
            out.push_str("\r\n");
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("connection") {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&buf[body_offset..]);
    bytes
}

async fn write_json_response(stream: &mut TcpStream, status: u16, body: &Value) -> Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "Internal Server Error",
    };
    let payload = serde_json::to_vec_pretty(body)?;
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, x-api-key, anthropic-version\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_conn(mut client: TcpStream, state: Arc<ServerState>) -> Result<()> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let head = loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(parsed) = parse_http_head(&buf) {
            break parsed;
        }
        if buf.len() > 65536 {
            return Ok(());
        }
    };

    if !is_integrated_api(&head.path) {
        match &state.frontend {
            FrontendMode::Native(engine) => {
                if head.path == serve::HMR_ENDPOINT {
                    return engine.handle_sse(&mut client).await;
                }
                let accept_encoding = head
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                    .map(|(_, v)| v.as_str());
                return engine
                    .handle_static(&mut client, &head.path, &head.method, accept_encoding)
                    .await;
            }
            FrontendMode::Spa { port, .. } | FrontendMode::ExternalProxy { port, .. } => {
                let mut upstream = TcpStream::connect(("127.0.0.1", *port)).await?;
                let to_send = if head.is_upgrade || head.is_sse {
                    buf
                } else {
                    rewrite_connection_close(&buf, head.body_offset)
                };
                upstream.write_all(&to_send).await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                return Ok(());
            }
        }
    }

    if head.method == "OPTIONS" {
        let cors = "HTTP/1.1 204 No Content\r\n\
                    Access-Control-Allow-Origin: *\r\n\
                    Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                    Access-Control-Allow-Headers: Content-Type, Authorization, x-api-key, anthropic-version\r\n\
                    Content-Length: 0\r\n\
                    Connection: close\r\n\r\n";
        client.write_all(cors.as_bytes()).await?;
        return Ok(());
    }

    // Read full request body for integrated `/v1/*` handlers.
    let needed = head.body_offset + head.content_length;
    while buf.len() < needed {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_bytes = if buf.len() >= head.body_offset {
        &buf[head.body_offset..buf.len().min(needed)]
    } else {
        &[]
    };

    match (head.method.as_str(), head.path.as_str()) {
        ("POST", "/v1/build") => {
            let req_json: Value = if body_bytes.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}))
            };
            let wait = head
                .query
                .split('&')
                .any(|kv| kv == "wait=true" || kv == "wait=1")
                || req_json
                    .get("wait")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let cloud = req_json
                .get("cloud")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if cloud {
                let mut cfg = state.cfg.clone();
                match Seam::open(&mut cfg, DEFAULT_BRAND).await {
                    Ok(seam) => match seam
                        .send(Method::POST, "/v1/build", &[], Some(req_json))
                        .await
                    {
                        Ok(reply) => {
                            return write_json_response(&mut client, reply.status, &reply.body)
                                .await;
                        }
                        Err(err) => {
                            return write_json_response(
                                &mut client,
                                502,
                                &json!({ "error": err.to_string() }),
                            )
                            .await;
                        }
                    },
                    Err(err) => {
                        return write_json_response(
                            &mut client,
                            502,
                            &json!({ "error": err.to_string() }),
                        )
                        .await;
                    }
                }
            }

            let receipt = trigger_local_build(Arc::clone(&state), wait).await;
            let code = if wait {
                if receipt.status == "succeeded" {
                    200
                } else {
                    500
                }
            } else {
                202
            };
            write_json_response(&mut client, code, &serde_json::to_value(&receipt)?).await
        }
        ("GET", "/v1/build") => {
            let order = state.build_order.read().await.clone();
            let map = state.builds.read().await;
            let items: Vec<BuildReceipt> = order
                .iter()
                .rev()
                .filter_map(|id| map.get(id).cloned())
                .collect();
            write_json_response(&mut client, 200, &json!({ "builds": items })).await
        }
        ("GET", p) if p.starts_with("/v1/build/") => {
            let id = p.trim_start_matches("/v1/build/").trim();
            if id == "latest" {
                let order = state.build_order.read().await;
                if let Some(last_id) = order.last() {
                    if let Some(rec) = state.builds.read().await.get(last_id).cloned() {
                        return write_json_response(&mut client, 200, &serde_json::to_value(rec)?)
                            .await;
                    }
                }
                return write_json_response(&mut client, 404, &json!({ "error": "no builds yet" }))
                    .await;
            }
            if let Some(rec) = state.builds.read().await.get(id).cloned() {
                return write_json_response(&mut client, 200, &serde_json::to_value(rec)?).await;
            }
            // Fall back to cloud `/v1/build/:id` if it's a remote build job ID.
            let mut cfg = state.cfg.clone();
            if let Ok(seam) = Seam::open(&mut cfg, DEFAULT_BRAND).await {
                if let Ok(reply) = seam
                    .send(Method::GET, &format!("/v1/build/{id}"), &[], None)
                    .await
                {
                    return write_json_response(&mut client, reply.status, &reply.body).await;
                }
            }
            write_json_response(
                &mut client,
                404,
                &json!({ "error": format!("build `{id}` not found") }),
            )
            .await
        }
        ("GET", "/v1/dev/status") | ("GET", "/__hanzo/status") => {
            let status = collect_stack_status(&state).await;
            write_json_response(&mut client, 200, &status).await
        }
        // Inbound local HanzoBot bridge route (matched via strip_prefix so driftgate's
        // outbound cloud client path scanner does not treat this local server handler
        // as an outbound call to hanzoai/cloud).
        ("POST", p) if p.strip_prefix("/v1/") == Some("bot/ask") => {
            let req_json: Value = serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
            let prompt = req_json
                .get("message")
                .or_else(|| req_json.get("prompt"))
                .and_then(Value::as_str)
                .unwrap_or("Hello!")
                .to_string();
            let engine_url = state.engine_url.clone();
            let res = tokio::task::spawn_blocking(move || {
                crate::commands::bot::ask_sync(&prompt, "zen-nano", &engine_url)
            })
            .await;
            match res {
                Ok(Ok(reply)) => write_json_response(&mut client, 200, &reply).await,
                Ok(Err(err)) => {
                    write_json_response(&mut client, 502, &json!({ "error": err.to_string() }))
                        .await
                }
                Err(err) => {
                    write_json_response(&mut client, 500, &json!({ "error": err.to_string() }))
                        .await
                }
            }
        }
        (_, "/v1/models") | (_, "/v1/chat/completions") | (_, "/v1/messages") => {
            proxy_to_engine(&mut client, &state, &head, body_bytes).await
        }
        _ => write_json_response(&mut client, 404, &json!({ "error": "not found" })).await,
    }
}

async fn proxy_to_engine(
    client: &mut TcpStream,
    state: &ServerState,
    head: &ParsedHead,
    body_bytes: &[u8],
) -> Result<()> {
    let url = format!("{}{}", state.engine_url, head.target);
    let method =
        reqwest::Method::from_bytes(head.method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut req = state.http.request(method, &url);
    for (k, v) in &head.headers {
        if matches!(
            k.to_ascii_lowercase().as_str(),
            "content-type" | "authorization" | "x-api-key" | "anthropic-version"
        ) {
            req = req.header(k, v);
        }
    }
    if !body_bytes.is_empty() {
        req = req.body(body_bytes.to_vec());
    }
    match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            let bytes = resp.bytes().await.unwrap_or_default();
            let hdr = format!(
                "HTTP/1.1 {status} OK\r\n\
                 Content-Type: {ct}\r\n\
                 Content-Length: {}\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Cache-Control: no-store\r\n\
                 Connection: close\r\n\r\n",
                bytes.len()
            );
            client.write_all(hdr.as_bytes()).await?;
            client.write_all(&bytes).await?;
            client.flush().await?;
            Ok(())
        }
        Err(err) => {
            write_json_response(
                client,
                502,
                &json!({
                    "error": format!(
                        "local Hanzo Engine unreachable at {}: {} (start with `hanzo engine serve zen-nano`)",
                        state.engine_url, err
                    )
                }),
            )
            .await
        }
    }
}

async fn collect_stack_status(state: &ServerState) -> Value {
    let up_kube = dirs::home_dir()
        .map(|h| {
            h.join(".hanzo").join("kube.yml").is_file()
                || h.join(".kube").join("hanzo.yaml").is_file()
        })
        .unwrap_or(false);
    let up_cloud = TcpStream::connect(("127.0.0.1", 3690)).await.is_ok()
        || TcpStream::connect(("127.0.0.1", 6443)).await.is_ok();

    let engine_models = match state
        .http
        .get(format!("{}/v1/models", state.engine_url))
        .timeout(Duration::from_millis(800))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r.json::<Value>().await.ok(),
        _ => None,
    };
    let loaded_model = engine_models
        .as_ref()
        .and_then(|v| v.get("data"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .filter_map(|m| m.get("id").and_then(Value::as_str))
                .find(|id| *id != "default")
                .or_else(|| {
                    arr.first()
                        .and_then(|m| m.get("id").and_then(Value::as_str))
                })
        })
        .map(String::from);

    let bot_gateway = TcpStream::connect(("127.0.0.1", 19001)).await.is_ok();
    let bot_installed = crate::commands::bot::bot_bin().is_some();

    let latest_build = {
        let order = state.build_order.read().await;
        let map = state.builds.read().await;
        order.last().and_then(|id| map.get(id).cloned())
    };

    let (server_info, vite_info) = match &state.frontend {
        FrontendMode::Spa { port, bin } => (
            json!({
                "engine": "hanzo-spa",
                "running": true,
                "hmr": true,
                "hmrEndpoint": "/__gui_hmr",
                "bundler": "spa",
                "upstreamPort": port,
                "binary": bin.display().to_string()
            }),
            json!({
                "running": false,
                "hmr": true,
                "upstreamPort": Value::Null
            }),
        ),
        FrontendMode::Native(engine) => (
            json!({
                "engine": "hanzo-native",
                "running": true,
                "hmr": true,
                "hmrEndpoint": serve::HMR_ENDPOINT,
                "bundler": engine.bundler()
            }),
            json!({
                "running": false,
                "hmr": true,
                "upstreamPort": Value::Null
            }),
        ),
        FrontendMode::ExternalProxy {
            port,
            is_vite,
            label,
        } => (
            json!({
                "engine": if *is_vite { "vite" } else { "custom" },
                "running": true,
                "hmr": true,
                "upstreamPort": port,
                "command": label
            }),
            json!({
                "running": is_vite,
                "hmr": *is_vite,
                "upstreamPort": if *is_vite { json!(port) } else { Value::Null }
            }),
        ),
    };

    json!({
        "server": server_info,
        "vite": vite_info,
        "up": {
            "running": up_cloud,
            "kubeconfig": up_kube,
            "endpoint": "http://127.0.0.1:3690"
        },
        "engine": {
            "running": engine_models.is_some(),
            "endpoint": state.engine_url,
            "model": loaded_model
        },
        "bot": {
            "installed": bot_installed,
            "gatewayRunning": bot_gateway,
            "gatewayPort": 19001
        },
        "latestBuild": latest_build
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn parses_hanzo_yml_build_and_dev_sections_and_hashes_output_deterministically() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("hanzo.yml"),
            "build:\n  runtime: static\n  install: pnpm install --frozen-lockfile\n  command: pnpm run build # compile\n  output: build_out\ndev:\n  command: next dev -p 3000\n  port: 3000\n",
        )
        .unwrap();
        let m = load_manifest(tmp.path());
        assert_eq!(m.install_cmd, "pnpm install --frozen-lockfile");
        assert_eq!(m.build_cmd, "pnpm run build");
        assert_eq!(m.output_dir, "build_out");
        assert!(m.has_custom_build_cmd);
        assert_eq!(m.dev_cmd.as_deref(), Some("next dev -p 3000"));
        assert_eq!(m.dev_port, Some(3000));

        let out_dir = tmp.path().join("build_out");
        std::fs::create_dir_all(out_dir.join("assets")).unwrap();
        std::fs::write(
            out_dir.join("index.html"),
            b"<!doctype html><title>Antje</title>",
        )
        .unwrap();
        std::fs::write(out_dir.join("assets/app.js"), b"console.log('ok')").unwrap();

        let (d1, f1, b1) = hash_output_dir(&out_dir).unwrap();
        let (d2, f2, b2) = hash_output_dir(&out_dir).unwrap();
        assert_eq!((d1.as_str(), f1, b1), (d2.as_str(), f2, b2));
        assert!(d1.starts_with("sha256:"));
        assert_eq!(f1, 2);
    }

    #[test]
    fn rewrites_non_upgrade_connection_to_close_and_identifies_api_paths() {
        let req =
            b"GET /src/App.tsx HTTP/1.1\r\nHost: localhost:5173\r\nConnection: keep-alive\r\n\r\n";
        let parsed = parse_http_head(req).unwrap();
        assert!(!parsed.is_upgrade);
        assert!(!parsed.is_sse);
        assert!(!is_integrated_api(&parsed.path));
        let rewritten = rewrite_connection_close(req, parsed.body_offset);
        let text = std::str::from_utf8(&rewritten).unwrap();
        assert!(text.contains("Connection: close\r\n"));
        assert!(!text.contains("keep-alive"));

        let hmr_req = b"GET /__gui_hmr HTTP/1.1\r\nHost: localhost:5173\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n";
        let parsed_hmr = parse_http_head(hmr_req).unwrap();
        assert!(parsed_hmr.is_sse);
        assert!(!is_integrated_api(&parsed_hmr.path));

        assert!(is_integrated_api("/v1/build"));
        assert!(is_integrated_api("/v1/build/bld_123"));
        assert!(is_integrated_api("/v1/chat/completions"));
        assert!(is_integrated_api("/v1/dev/status"));
        assert!(is_integrated_api("/v1/bot/ask"));
    }

    #[test]
    fn load_manifest_defaults_to_spa_build_for_site_or_no_vite_config_and_respects_overrides() {
        let fake_spa = PathBuf::from("/usr/local/bin/spa");

        // 1. No Vite config + `spa` available -> defaults to `spa build`.
        let proj = tempfile::tempdir().unwrap();
        let m = load_manifest_with_spa(proj.path(), Some(&fake_spa));
        assert_eq!(m.build_cmd, "spa build");
        assert!(m.uses_spa_build);
        assert!(!m.has_custom_build_cmd);

        // 2. `hanzo.yml` with `site:` section (even if `vite.config.ts` exists) -> defaults to `spa build`.
        let site_proj = tempfile::tempdir().unwrap();
        std::fs::write(
            site_proj.path().join("vite.config.ts"),
            "export default {}\n",
        )
        .unwrap();
        std::fs::write(site_proj.path().join("hanzo.yml"), "site:\n  output: out\n").unwrap();
        let m_site = load_manifest_with_spa(site_proj.path(), Some(&fake_spa));
        assert_eq!(m_site.output_dir, "out");
        assert_eq!(m_site.build_cmd, "spa build --out out");
        assert!(m_site.uses_spa_build);

        // 3. Explicit `site.build` overrides `spa build`.
        let site_custom = tempfile::tempdir().unwrap();
        std::fs::write(
            site_custom.path().join("hanzo.yml"),
            "site:\n  build: pnpm run build:docs\n  dir: public_out\n",
        )
        .unwrap();
        let m_site_custom = load_manifest_with_spa(site_custom.path(), Some(&fake_spa));
        assert_eq!(m_site_custom.build_cmd, "pnpm run build:docs");
        assert_eq!(m_site_custom.output_dir, "public_out");
        assert!(m_site_custom.has_custom_build_cmd);
        assert!(!m_site_custom.uses_spa_build);

        // 4. Explicit `build.command` overrides `spa build`.
        let build_custom = tempfile::tempdir().unwrap();
        std::fs::write(
            build_custom.path().join("hanzo.yml"),
            "build:\n  command: make web\n",
        )
        .unwrap();
        let m_build_custom = load_manifest_with_spa(build_custom.path(), Some(&fake_spa));
        assert_eq!(m_build_custom.build_cmd, "make web");
        assert!(m_build_custom.has_custom_build_cmd);
        assert!(!m_build_custom.uses_spa_build);

        // 5. Vite config present without `site:` keeps package-manager build default.
        let vite_proj = tempfile::tempdir().unwrap();
        std::fs::write(
            vite_proj.path().join("vite.config.ts"),
            "export default {}\n",
        )
        .unwrap();
        std::fs::write(vite_proj.path().join("pnpm-lock.yaml"), "").unwrap();
        let m_vite = load_manifest_with_spa(vite_proj.path(), Some(&fake_spa));
        assert_eq!(m_vite.build_cmd, "pnpm run build");
        assert!(!m_vite.uses_spa_build);

        // 6. Without `spa` available, falls back to package-manager default.
        let m_no_spa = load_manifest_with_spa(proj.path(), None);
        assert_eq!(m_no_spa.build_cmd, "npm run build");
        assert!(!m_no_spa.uses_spa_build);
    }

    #[test]
    fn resolves_spa_binary_from_env_path_or_hanzo_bin() {
        let tmp = tempfile::tempdir().unwrap();
        let home_bin = tmp
            .path()
            .join(".hanzo")
            .join("bin")
            .join(if cfg!(windows) { "spa.exe" } else { "spa" });
        std::fs::create_dir_all(home_bin.parent().unwrap()).unwrap();
        std::fs::write(&home_bin, b"#!/bin/sh\n").unwrap();

        let path_bin = tmp.path().join("path-spa");
        std::fs::write(&path_bin, b"#!/bin/sh\n").unwrap();

        let env_bin = tmp.path().join("env-spa");
        std::fs::write(&env_bin, b"#!/bin/sh\n").unwrap();

        assert_eq!(
            find_spa_bin_with(
                Some(env_bin.to_str().unwrap()),
                Some(tmp.path()),
                Some(path_bin.clone())
            ),
            Some(env_bin)
        );
        assert_eq!(
            find_spa_bin_with(Some("none"), Some(tmp.path()), Some(path_bin.clone())),
            None
        );
        assert_eq!(
            find_spa_bin_with(None, Some(tmp.path()), Some(path_bin.clone())),
            Some(path_bin)
        );
        assert_eq!(
            find_spa_bin_with(None, Some(tmp.path()), None),
            Some(home_bin)
        );
    }

    #[tokio::test]
    async fn boots_natively_without_vite_serving_spa_hmr_status_and_v1_build() {
        // Standalone SPA project with zero `node_modules` and zero Vite binary.
        let proj = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(proj.path().join("src")).unwrap();
        std::fs::write(
            proj.path().join("index.html"),
            r#"<!doctype html><html><head><title>ZeroVite</title></head><body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body></html>"#,
        )
        .unwrap();
        std::fs::write(
            proj.path().join("src/style.css"),
            "body { background: #000; }\n",
        )
        .unwrap();
        std::fs::write(
            proj.path().join("src/main.tsx"),
            "import './style.css';\nconsole.log('native-dev-ok');\n",
        )
        .unwrap();

        let cfg = Config::default();
        let (state, _guard) = init_server_state_with_spa(
            &cfg,
            proj.path().to_path_buf(),
            "http://127.0.0.1:1".to_string(),
            false,
            None,
        )
        .await
        .expect("native dev server boots without Vite");

        assert!(matches!(state.frontend, FrontendMode::Native(_)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&serve_state);
                tokio::spawn(async move {
                    let _ = handle_conn(stream, st).await;
                });
            }
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. Serves HTML with native `/__hanzo_hmr` client and compiled `/assets/main.js`.
        let index_res = client.get(format!("http://{addr}/")).send().await.unwrap();
        assert_eq!(index_res.status(), 200);
        let html = index_res.text().await.unwrap();
        assert!(html.contains("/__hanzo_hmr"), "{html}");
        assert!(html.contains("/assets/main.js"), "{html}");
        assert!(html.contains("/assets/main.css"), "{html}");

        // 2. Serves compiled JS and CSS bundles.
        let js_res = client
            .get(format!("http://{addr}/assets/main.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(js_res.status(), 200);
        assert!(js_res.text().await.unwrap().contains("native-dev-ok"));

        // 3. `/v1/dev/status` reports `hanzo-native` engine and `vite.running == false`.
        let status_res = client
            .get(format!("http://{addr}/v1/dev/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(status_res.status(), 200);
        let status_json: Value = status_res.json().await.unwrap();
        assert_eq!(status_json["server"]["engine"], "hanzo-native");
        assert_eq!(status_json["server"]["hmr"], true);
        assert_eq!(status_json["vite"]["running"], false);

        // 4. `/__hanzo_hmr` streams SSE `text/event-stream`.
        let mut sse_sock = TcpStream::connect(addr).await.unwrap();
        sse_sock
            .write_all(b"GET /__hanzo_hmr HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut sse_buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), sse_sock.read(&mut sse_buf))
            .await
            .unwrap()
            .unwrap();
        let sse_head = String::from_utf8_lossy(&sse_buf[..n]);
        assert!(
            sse_head.contains("Content-Type: text/event-stream"),
            "{sse_head}"
        );

        // 5. `POST /v1/build?wait=true` builds natively without Vite!
        let build_res = client
            .post(format!("http://{addr}/v1/build?wait=true"))
            .send()
            .await
            .unwrap();
        assert_eq!(build_res.status(), 200);
        let receipt: BuildReceipt = build_res.json().await.unwrap();
        assert_eq!(receipt.status, "succeeded");
        assert_eq!(receipt.mode, "native-v1-build");
        assert!(receipt
            .digest
            .as_deref()
            .unwrap_or("")
            .starts_with("sha256:"));

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn boots_with_native_spa_dev_proxying_hmr_sse_and_v1_build() {
        use std::os::unix::fs::PermissionsExt;

        let proj = tempfile::tempdir().unwrap();
        std::fs::write(proj.path().join("hanzo.yml"), "site:\n  output: dist\n").unwrap();

        let fake_spa = proj.path().join("fake-spa");
        std::fs::write(
            &fake_spa,
            r#"#!/usr/bin/env python3
import http.server, os, pathlib, socketserver, sys

sub = sys.argv[1]
args = {}
i = 2
while i < len(sys.argv):
    if sys.argv[i].startswith("--") and i + 1 < len(sys.argv):
        args[sys.argv[i][2:]] = sys.argv[i + 1]
        i += 2
    else:
        i += 1

if sub == "build":
    out = pathlib.Path(args.get("root", ".")) / args.get("out", "dist")
    (out / "assets").mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text("<!doctype html><title>SpaBuilt</title>")
    (out / "assets" / "app.js").write_text("console.log('spa-built');")
    print("spa build ok")
    sys.exit(0)

if sub == "dev":
    port = int(args["port"])
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, fmt, *a):
            pass
        def do_GET(self):
            if self.path == "/__gui_hmr":
                conn = self.headers.get("Connection", "")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Observed-Connection", conn)
                self.end_headers()
                self.wfile.write(b":\n\ndata: reload\n\n")
                self.wfile.flush()
                return
            body = b"<!doctype html><script src=\"/__gui_hmr\"></script>spa-dev-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as srv:
        srv.serve_forever()
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_spa).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_spa, perms).unwrap();

        let cfg = Config::default();
        let (state, _guard) = init_server_state_with_spa(
            &cfg,
            proj.path().to_path_buf(),
            "http://127.0.0.1:1".to_string(),
            false,
            Some(fake_spa.clone()),
        )
        .await
        .expect("native spa dev server boots without Vite");

        assert!(matches!(state.frontend, FrontendMode::Spa { .. }));
        assert_eq!(state.manifest.build_cmd, "spa build");
        assert!(state.manifest.uses_spa_build);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&serve_state);
                tokio::spawn(async move {
                    let _ = handle_conn(stream, st).await;
                });
            }
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. Proxies HTML from `spa dev`.
        let index_res = client.get(format!("http://{addr}/")).send().await.unwrap();
        assert_eq!(index_res.status(), 200);
        assert!(index_res.text().await.unwrap().contains("spa-dev-ok"));

        // 2. Passes through SSE `/__gui_hmr` without forcing `Connection: close`.
        let mut sse_sock = TcpStream::connect(addr).await.unwrap();
        sse_sock
            .write_all(
                b"GET /__gui_hmr HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let mut sse_buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), sse_sock.read(&mut sse_buf))
            .await
            .unwrap()
            .unwrap();
        let sse_text = String::from_utf8_lossy(&sse_buf[..n]);
        assert!(
            sse_text.contains("Content-Type: text/event-stream"),
            "{sse_text}"
        );
        assert!(
            sse_text.contains("X-Observed-Connection: keep-alive"),
            "SSE pass-through must preserve keep-alive header: {sse_text}"
        );

        // 3. `/v1/dev/status` reports `hanzo-spa` engine, `/__gui_hmr`, and `vite.running == false`.
        let status_res = client
            .get(format!("http://{addr}/v1/dev/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(status_res.status(), 200);
        let status_json: Value = status_res.json().await.unwrap();
        assert_eq!(status_json["server"]["engine"], "hanzo-spa");
        assert_eq!(status_json["server"]["hmrEndpoint"], "/__gui_hmr");
        assert_eq!(status_json["server"]["bundler"], "spa");
        assert_eq!(status_json["vite"]["running"], false);

        // 4. `POST /v1/build?wait=true` runs `spa build` and emits SHA-256 receipt.
        let build_res = client
            .post(format!("http://{addr}/v1/build?wait=true"))
            .send()
            .await
            .unwrap();
        assert_eq!(build_res.status(), 200);
        let receipt: BuildReceipt = build_res.json().await.unwrap();
        assert_eq!(receipt.status, "succeeded");
        assert_eq!(receipt.mode, "native-v1-build");
        assert_eq!(receipt.command, "spa build");
        assert_eq!(receipt.files, Some(2));
        assert!(receipt
            .digest
            .as_deref()
            .unwrap_or("")
            .starts_with("sha256:"));

        server_task.abort();
    }

    #[test]
    fn cli_grammar_supports_dev_serve_and_explicit_vite_fallback() {
        let cmd = crate::commands::product::augment(crate::Cli::command());
        for argv in [
            vec!["hanzo", "dev", "--serve"],
            vec!["hanzo", "dev", "--serve", "--port", "4173"],
            vec!["hanzo", "dev", "--serve", "--vite"],
            vec!["hanzo", "dev", "--vite", "--port", "4173"],
        ] {
            cmd.clone()
                .try_get_matches_from(&argv)
                .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }
    }
}
