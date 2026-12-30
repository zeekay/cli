//! Pure-Rust unified native polyglot `hanzo build` & `hanzo test` engine.
//!
//! Replaces slow Python/JS/Jest/shell wrapper scripts with one native Rust
//! orchestrator supporting Rust (`cargo` / `cargo-nextest` + `sccache`), Go
//! (`go1.27.1` + `-race`), C++ (`cmake -G Ninja` + `ctest`), TypeScript
//! (pure `bun build` / `bun test` + `--strict-native`), Python (`uv build` /
//! `uv run pytest`), pure-Rust `HIPs/` & `ZIPs/` spec corpus validation,
//! BuildKit container delegation, and `--cloud` (`POST /v1/build`, `POST /v1/test`).

use anyhow::{bail, Context, Result};
use colored::Colorize;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

mod specs;
mod toolchains;
#[cfg(test)]
mod tests;

pub use specs::validate_spec_corpus;
#[cfg(test)]
pub use toolchains::{check_strict_native_deps, resolve_go_toolchain_from};

use crate::commands;
use crate::config::Config;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Rust,
    Go,
    Cpp,
    TypeScript,
    Python,
    SpecCorpus,
    Container,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Cpp => "cpp",
            Self::TypeScript => "ts",
            Self::Python => "python",
            Self::SpecCorpus => "specs",
            Self::Container => "container",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" | "cargo" => Ok(Self::Rust),
            "go" | "golang" => Ok(Self::Go),
            "cpp" | "c++" | "cmake" => Ok(Self::Cpp),
            "ts" | "typescript" | "js" | "bun" => Ok(Self::TypeScript),
            "python" | "py" | "uv" => Ok(Self::Python),
            "specs" | "spec" | "hips" | "zips" => Ok(Self::SpecCorpus),
            "container" | "docker" | "image" => Ok(Self::Container),
            other => bail!(
                "unknown target `{other}` (expected one of: rust, go, cpp, ts, python, specs, container)"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeRunReceipt {
    pub kind: String,
    pub toolchain: String,
    pub target: String,
    pub ok: bool,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub peak_rss_kib: Option<u64>,
    pub git_sha: Option<String>,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub results: Vec<NativeRunReceipt>,
}

#[derive(clap::Args, Debug, Clone)]
#[command(subcommand_precedence_over_arg = true)]
pub struct BuildArgs {
    /// Project directory or build context [default: .]
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Build with release optimizations
    #[arg(long)]
    pub release: bool,

    /// Build all detected polyglot targets in PATH
    #[arg(long)]
    pub all: bool,

    /// Target architectures for Go cross-compilation (e.g. amd64,arm64)
    #[arg(long, value_delimiter = ',')]
    pub arch: Vec<String>,

    /// Explicit target (`rust|go|cpp|ts|python|container`) or Dockerfile stage when building an image
    #[arg(long, value_name = "TARGET")]
    pub target: Option<String>,

    /// Emit structured JSON (`NativeRunReceipt`)
    #[arg(long)]
    pub json: bool,

    /// Build a container image with BuildKit inside `hanzo-vm`
    #[arg(long)]
    pub image: bool,

    /// Build in Hanzo Cloud (`POST /v1/build`)
    #[arg(long)]
    pub cloud: bool,

    /// Repository override (`owner/name` or URL) for `--cloud`
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,

    /// Git ref/branch/SHA override for `--cloud`
    #[arg(long = "ref", value_name = "REF")]
    pub git_ref: Option<String>,

    /// Project language override (`bun`, `go`, `rust`, `python`, `container`)
    #[arg(long, value_name = "LANG")]
    pub lang: Option<String>,

    /// Build artifact kind for `--cloud` (e.g. `binary`, `image`, `web`)
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,

    /// Build a static web project (`dist/`) via native Bun bundler
    #[arg(long, visible_alias = "static")]
    pub web: bool,

    /// The Dockerfile [default: <PATH>/Dockerfile]
    #[arg(short, long, value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Name the container image, as registry/repository:tag (repeatable)
    #[arg(short = 't', long = "tag", value_name = "REF")]
    pub tags: Vec<String>,

    /// Push the container image to its registry
    #[arg(long)]
    pub push: bool,

    /// Write the container image to FILE as an OCI archive
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Target container platforms, e.g. linux/amd64,linux/arm64
    #[arg(long, value_delimiter = ',')]
    pub platform: Vec<String>,

    /// A container build argument (repeatable)
    #[arg(long = "build-arg", value_name = "KEY=VALUE")]
    pub build_args: Vec<String>,

    /// A secret for `RUN --mount=type=secret`: id=NAME,env=VAR or id=NAME,src=FILE
    #[arg(long, value_name = "SPEC")]
    pub secret: Vec<String>,

    /// CPUs for the BuildKit microVM
    #[arg(long)]
    pub cpus: Option<u32>,

    /// Memory for the BuildKit microVM, in MB
    #[arg(long)]
    pub memory: Option<u64>,

    /// Disk for the BuildKit microVM, in MB
    #[arg(long)]
    pub disk_size: Option<u64>,
}

impl BuildArgs {
    pub fn wants_container_or_web(&self) -> bool {
        self.image
            || self.web
            || self.cloud
            || self.file.is_some()
            || !self.tags.is_empty()
            || self.push
            || self.output.is_some()
            || !self.platform.is_empty()
            || !self.build_args.is_empty()
            || !self.secret.is_empty()
            || self
                .target
                .as_deref()
                .is_some_and(|t| matches!(t.to_ascii_lowercase().as_str(), "container" | "docker" | "image"))
    }
}

#[derive(clap::Args, Debug, Clone)]
pub struct TestArgs {
    /// Project directory to test [default: .]
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Filter tests by name/pattern
    #[arg(short = 'f', long, value_name = "PATTERN")]
    pub filter: Option<String>,

    /// Run tests for all detected polyglot targets in PATH
    #[arg(long)]
    pub all: bool,

    /// Disable test result caching (e.g. Go `-count=1`)
    #[arg(long)]
    pub no_cache: bool,

    /// Enable race detector (default for Go unless `--no-race` is set)
    #[arg(long, conflicts_with = "no_race")]
    pub race: bool,

    /// Disable race detector for Go tests
    #[arg(long, conflicts_with = "race")]
    pub no_race: bool,

    /// Reject legacy JS/Node frameworks (`jest`, `ts-jest`, `@swc/jest`, `playwright`, `puppeteer`)
    #[arg(long)]
    pub strict_native: bool,

    /// Emit structured JSON (`NativeRunReceipt`)
    #[arg(long)]
    pub json: bool,

    /// Explicit target (`rust|go|cpp|ts|python|specs`)
    #[arg(long, value_name = "TARGET")]
    pub target: Option<String>,

    /// Run tests in Hanzo Cloud (`POST /v1/test`)
    #[arg(long)]
    pub cloud: bool,

    /// Repository override (`owner/name` or URL) for `--cloud`
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,

    /// Git ref/branch/SHA override for `--cloud`
    #[arg(long = "ref", value_name = "REF")]
    pub git_ref: Option<String>,

    /// Project language override (`bun`, `go`, `rust`, `python`)
    #[arg(long, value_name = "LANG")]
    pub lang: Option<String>,

    /// Additional filter or runner arguments passed through after `--`
    #[arg(last = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// Detect all native project targets in `root`.
/// Container (`Dockerfile`) is intentionally excluded from default detection and
/// only activated when container/BuildKit flags are explicitly passed to `hanzo build`.
pub fn detect_targets(root: &Path) -> Vec<TargetKind> {
    let mut out = Vec::new();
    if root.join("Cargo.toml").is_file() {
        out.push(TargetKind::Rust);
    }
    if root.join("go.mod").is_file() {
        out.push(TargetKind::Go);
    }
    if root.join("CMakeLists.txt").is_file() {
        out.push(TargetKind::Cpp);
    }
    if root.join("bun.lock").is_file()
        || root.join("bun.lockb").is_file()
        || root.join("package.json").is_file()
    {
        out.push(TargetKind::TypeScript);
    }
    if root.join("pyproject.toml").is_file() {
        out.push(TargetKind::Python);
    }
    if specs::find_spec_corpus(root).is_some() {
        out.push(TargetKind::SpecCorpus);
    }
    out
}

/// Entry point for `hanzo build`.
pub async fn run_build(config: &mut Config, args: BuildArgs) -> Result<()> {
    if args.cloud {
        if (args.image || args.file.is_some() || !args.platform.is_empty())
            && !args.tags.is_empty()
        {
            return commands::factory::build(
                config,
                &args.path,
                args.file.as_deref(),
                &args.tags[0],
                &args.platform,
                args.json,
            )
            .await;
        }
        let lang = args.lang.as_deref().or(args.target.as_deref());
        return commands::project::run_cloud_build(
            config,
            commands::project::CloudBuildRequest {
                dir: &args.path,
                repo: args.repo.as_deref(),
                git_ref: args.git_ref.as_deref(),
                lang,
                kind: args.kind.as_deref(),
                tag: args.tags.first().map(String::as_str),
                json: args.json,
            },
        )
        .await;
    }

    if args.wants_container_or_web() {
        let stage_target = args.target.clone().filter(|t| {
            !matches!(
                t.to_ascii_lowercase().as_str(),
                "container" | "docker" | "image"
            )
        });
        let cpus = args
            .cpus
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get() as u32));
        return commands::build::run(commands::build::Args {
            context: args.path,
            file: args.file,
            tags: args.tags,
            push: args.push,
            output: args.output,
            platform: args.platform,
            build_args: args.build_args,
            target: stage_target,
            secret: args.secret,
            cpus,
            memory: args.memory.unwrap_or(8192),
            disk_size: args.disk_size.unwrap_or(32768),
            web: args.web,
        })
        .await;
    }

    let root = resolve_root(&args.path)?;
    let explicit = args.lang.as_deref().or(args.target.as_deref());
    let targets = select_targets(&root, explicit, args.all, false)?;
    let git_sha = current_git_sha(&root);
    let started = Instant::now();

    let mut receipts = Vec::with_capacity(targets.len());
    for target in targets {
        let r = execute_build_target(&root, target, &args, git_sha.clone())?;
        let ok = r.ok;
        receipts.push(r);
        if !ok && !args.all {
            break;
        }
    }

    let receipt = aggregate_receipts("build", receipts, started.elapsed(), git_sha);
    emit_receipt(&receipt, args.json)?;
    if !receipt.ok {
        bail!("hanzo build failed (exit {})", receipt.exit_code);
    }
    Ok(())
}

/// Entry point for `hanzo test`.
pub async fn run_test(config: &mut Config, args: TestArgs) -> Result<()> {
    if args.cloud {
        let lang = args.lang.as_deref().or(args.target.as_deref());
        return commands::project::run_cloud_test(
            config,
            commands::project::CloudTestRequest {
                dir: &args.path,
                repo: args.repo.as_deref(),
                git_ref: args.git_ref.as_deref(),
                lang,
                filter: args.filter.as_deref(),
                args: &args.args,
                json: args.json,
            },
        )
        .await;
    }

    let root = resolve_root(&args.path)?;
    let explicit = args.lang.as_deref().or(args.target.as_deref());
    let targets = select_targets(&root, explicit, args.all, true)?;
    let git_sha = current_git_sha(&root);
    let started = Instant::now();

    let mut receipts = Vec::with_capacity(targets.len());
    for target in targets {
        let r = execute_test_target(&root, target, &args, git_sha.clone())?;
        let ok = r.ok;
        receipts.push(r);
        if !ok && !args.all {
            break;
        }
    }

    let receipt = aggregate_receipts("test", receipts, started.elapsed(), git_sha);
    emit_receipt(&receipt, args.json)?;
    if !receipt.ok {
        bail!("hanzo test failed (exit {})", receipt.exit_code);
    }
    Ok(())
}

fn resolve_root(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        bail!("path does not exist: {}", path.display());
    }
    let dir = if path.is_file() {
        path.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        path.to_path_buf()
    };
    Ok(std::fs::canonicalize(&dir).unwrap_or(dir))
}

fn select_targets(
    root: &Path,
    explicit: Option<&str>,
    all: bool,
    allow_specs: bool,
) -> Result<Vec<TargetKind>> {
    if let Some(raw) = explicit {
        return Ok(vec![TargetKind::parse(raw)?]);
    }
    let mut detected = detect_targets(root);
    if !allow_specs {
        detected.retain(|t| *t != TargetKind::SpecCorpus);
    }
    if detected.is_empty() {
        bail!(
            "no native project detected in {} (expected Cargo.toml, go.mod, CMakeLists.txt, bun.lock/package.json, pyproject.toml{})",
            root.display(),
            if allow_specs { ", or HIPs/ZIPs corpus" } else { "" }
        );
    }
    if all {
        Ok(detected)
    } else {
        Ok(vec![detected[0]])
    }
}

fn execute_build_target(
    root: &Path,
    target: TargetKind,
    args: &BuildArgs,
    git_sha: Option<String>,
) -> Result<NativeRunReceipt> {
    match target {
        TargetKind::Rust => toolchains::build_rust(root, args, git_sha),
        TargetKind::Go => toolchains::build_go(root, args, git_sha),
        TargetKind::Cpp => toolchains::build_cpp(root, args, git_sha),
        TargetKind::TypeScript => toolchains::build_ts(root, args, git_sha),
        TargetKind::Python => toolchains::build_python(root, args, git_sha),
        TargetKind::SpecCorpus => {
            let report = validate_spec_corpus(root)?;
            Ok(specs::receipt_from_spec_report("build", report, git_sha))
        }
        TargetKind::Container => {
            bail!("use `--image`, `-f`, or `-t` for container builds")
        }
    }
}

fn execute_test_target(
    root: &Path,
    target: TargetKind,
    args: &TestArgs,
    git_sha: Option<String>,
) -> Result<NativeRunReceipt> {
    match target {
        TargetKind::Rust => toolchains::test_rust(root, args, git_sha),
        TargetKind::Go => toolchains::test_go(root, args, git_sha),
        TargetKind::Cpp => toolchains::test_cpp(root, args, git_sha),
        TargetKind::TypeScript => toolchains::test_ts(root, args, git_sha),
        TargetKind::Python => toolchains::test_python(root, args, git_sha),
        TargetKind::SpecCorpus => {
            let report = validate_spec_corpus(root)?;
            Ok(specs::receipt_from_spec_report("test", report, git_sha))
        }
        TargetKind::Container => bail!("container target does not support `hanzo test`"),
    }
}

// ── Subprocess, Git, Hashing & Output Helpers ────────────────────────────────

pub(super) fn run_command(cmd: &mut Command, quiet_stdout: bool) -> Result<(i32, String)> {
    if quiet_stdout {
        let out = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("spawning {:?}", cmd.get_program()))?;
        let code = out.status.code().unwrap_or(1);
        let combined = if out.stderr.is_empty() {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let tail = last_nonempty_line(&combined);
        Ok((code, tail))
    } else {
        let status = cmd
            .status()
            .with_context(|| format!("spawning {:?}", cmd.get_program()))?;
        Ok((status.code().unwrap_or(1), String::new()))
    }
}

fn last_nonempty_line(text: &str) -> String {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

fn current_git_sha(root: &Path) -> Option<String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--short=12", "HEAD"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!sha.is_empty()).then_some(sha)
}

pub(super) fn sha256_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn aggregate_receipts(
    kind: &str,
    receipts: Vec<NativeRunReceipt>,
    elapsed: std::time::Duration,
    git_sha: Option<String>,
) -> NativeRunReceipt {
    if receipts.len() == 1 {
        return receipts.into_iter().next().unwrap();
    }
    let ok = receipts.iter().all(|r| r.ok);
    let exit_code = receipts
        .iter()
        .find(|r| !r.ok)
        .map(|r| r.exit_code)
        .unwrap_or(0);
    let toolchains: Vec<&str> = receipts.iter().map(|r| r.toolchain.as_str()).collect();
    let passed = receipts.iter().filter(|r| r.ok).count();
    let peak_rss_kib = receipts.iter().filter_map(|r| r.peak_rss_kib).max();
    NativeRunReceipt {
        kind: kind.to_string(),
        toolchain: toolchains.join("+"),
        target: "polyglot".to_string(),
        ok,
        duration_ms: elapsed.as_millis() as u64,
        peak_rss_kib,
        git_sha,
        exit_code,
        artifact_sha256: None,
        summary: Some(format!("{passed}/{} targets succeeded", receipts.len())),
        results: receipts,
    }
}

fn emit_receipt(receipt: &NativeRunReceipt, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(receipt)?);
        return Ok(());
    }
    let rows: Vec<&NativeRunReceipt> = if receipt.results.is_empty() {
        vec![receipt]
    } else {
        receipt.results.iter().collect()
    };
    println!();
    println!(
        "{:<10} {:<20} {:<8} {:<10} {:<12} {}",
        "TARGET".bold(),
        "TOOLCHAIN".bold(),
        "STATUS".bold(),
        "DURATION".bold(),
        "PEAK RSS".bold(),
        "DETAILS".bold()
    );
    for r in rows {
        let status = if r.ok {
            "PASS".green().bold().to_string()
        } else {
            format!("FAIL({})", r.exit_code).red().bold().to_string()
        };
        let rss = r
            .peak_rss_kib
            .filter(|k| *k > 0)
            .map(|k| format!("{:.1} MiB", k as f64 / 1024.0))
            .unwrap_or_else(|| "-".to_string());
        let details = r.summary.as_deref().unwrap_or("-");
        println!(
            "{:<10} {:<20} {:<8} {:<10} {:<12} {}",
            r.target,
            r.toolchain,
            status,
            format!("{}ms", r.duration_ms),
            rss,
            details
        );
    }
    Ok(())
}

