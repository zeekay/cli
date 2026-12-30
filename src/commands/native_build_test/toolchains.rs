//! Native toolchain runners for Rust, Go, C++, and TypeScript.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use super::{run_command, sha256_file, BuildArgs, NativeRunReceipt, TargetKind, TestArgs};
use crate::commands::project::read_children_peak_rss_kib;
use crate::commands::serve;

/// Legacy JS/Node test and browser frameworks rejected under `--strict-native`.
const BANNED_LEGACY_JS_DEPS: &[&str] = &[
    "jest",
    "ts-jest",
    "@swc/jest",
    "playwright",
    "@playwright/test",
    "puppeteer",
    "puppeteer-core",
];

// ── Rust Toolchain ───────────────────────────────────────────────────────────

fn apply_sccache(cmd: &mut Command) -> bool {
    if std::env::var_os("RUSTC_WRAPPER").is_some() {
        return true;
    }
    if which::which("sccache").is_ok() {
        cmd.env("RUSTC_WRAPPER", "sccache");
        return true;
    }
    false
}

pub(super) fn build_rust(root: &Path, args: &BuildArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).arg("build");
    if args.release {
        cmd.arg("--release");
    }
    let sccache = apply_sccache(&mut cmd);
    let (code, tail) = run_command(&mut cmd, args.json)?;
    let ok = code == 0;
    let (artifact_sha256, artifact_note) = if ok {
        match find_rust_artifact_sha256(root, args.release) {
            Some((name, digest)) => (Some(digest.clone()), format!("{name} sha256:{digest}")),
            None => (None, "build complete".to_string()),
        }
    } else {
        (None, tail)
    };
    let toolchain = if sccache { "cargo+sccache" } else { "cargo" };
    Ok(NativeRunReceipt {
        kind: "build".to_string(),
        toolchain: toolchain.to_string(),
        target: TargetKind::Rust.as_str().to_string(),
        ok,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256,
        summary: Some(artifact_note),
        results: Vec::new(),
    })
}

pub(super) fn test_rust(root: &Path, args: &TestArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let has_nextest = which::which("cargo-nextest").is_ok();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root);
    let toolchain = if has_nextest {
        cmd.args(["nextest", "run", "--no-fail-fast"]);
        if let Some(f) = &args.filter {
            cmd.arg(f);
        }
        cmd.args(&args.args);
        "cargo-nextest"
    } else {
        cmd.args(["test", "--no-fail-fast"]);
        if let Some(f) = &args.filter {
            cmd.arg(f);
        }
        cmd.args(&args.args);
        "cargo-test"
    };
    apply_sccache(&mut cmd);
    let (code, tail) = run_command(&mut cmd, args.json)?;
    Ok(NativeRunReceipt {
        kind: "test".to_string(),
        toolchain: toolchain.to_string(),
        target: TargetKind::Rust.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

fn find_rust_artifact_sha256(root: &Path, release: bool) -> Option<(String, String)> {
    let profile = if release { "release" } else { "debug" };
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
        .join(profile);
    let manifest_text = std::fs::read_to_string(root.join("Cargo.toml")).ok()?;
    let manifest: toml::Value = toml::from_str(&manifest_text).ok()?;

    let mut candidates = Vec::new();
    if let Some(bins) = manifest.get("bin").and_then(toml::Value::as_array) {
        for bin in bins {
            if let Some(name) = bin.get("name").and_then(toml::Value::as_str) {
                candidates.push(name.to_string());
            }
        }
    }
    if let Some(name) = manifest
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
    {
        candidates.push(name.to_string());
    }

    for name in candidates {
        let exe = if cfg!(windows) {
            format!("{name}.exe")
        } else {
            name.clone()
        };
        let path = target_dir.join(&exe);
        if path.is_file() {
            if let Ok(digest) = sha256_file(&path) {
                return Some((exe, digest));
            }
        }
    }
    None
}

// ── Go Toolchain ─────────────────────────────────────────────────────────────

pub fn resolve_go_toolchain_from(
    go1271: Option<PathBuf>,
    go_default: Option<PathBuf>,
) -> Result<(&'static str, PathBuf)> {
    if let Some(p) = go1271 {
        return Ok(("go1.27.1", p));
    }
    if let Some(p) = go_default {
        return Ok(("go", p));
    }
    bail!("neither `go1.27.1` nor `go` was found on PATH")
}

pub fn resolve_go_toolchain() -> Result<(&'static str, PathBuf)> {
    resolve_go_toolchain_from(which::which("go1.27.1").ok(), which::which("go").ok())
}

pub(super) fn build_go(root: &Path, args: &BuildArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let (toolchain, go_bin) = resolve_go_toolchain()?;
    let mut exit_code = 0;
    let mut summary = String::new();

    if args.arch.is_empty() {
        let mut cmd = Command::new(&go_bin);
        cmd.current_dir(root)
            .env("GOWORK", "off")
            .args(["build", "./..."]);
        let (code, tail) = run_command(&mut cmd, args.json)?;
        exit_code = code;
        summary = if code == 0 {
            "go build ./... ok".to_string()
        } else {
            tail
        };
    } else {
        let mut built = Vec::new();
        for raw_arch in &args.arch {
            let goarch = raw_arch.trim().strip_prefix("linux/").unwrap_or(raw_arch.trim());
            let mut cmd = Command::new(&go_bin);
            cmd.current_dir(root)
                .env("GOWORK", "off")
                .env("CGO_ENABLED", "0")
                .env("GOOS", "linux")
                .env("GOARCH", goarch)
                .args(["build", "./..."]);
            let (code, tail) = run_command(&mut cmd, args.json)?;
            if code != 0 {
                exit_code = code;
                summary = format!("linux/{goarch} failed: {tail}");
                break;
            }
            built.push(format!("linux/{goarch}"));
        }
        if exit_code == 0 {
            summary = format!("built {}", built.join(", "));
        }
    }

    Ok(NativeRunReceipt {
        kind: "build".to_string(),
        toolchain: toolchain.to_string(),
        target: TargetKind::Go.as_str().to_string(),
        ok: exit_code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code,
        artifact_sha256: None,
        summary: Some(summary),
        results: Vec::new(),
    })
}

pub(super) fn test_go(root: &Path, args: &TestArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let (toolchain, go_bin) = resolve_go_toolchain()?;
    let mut cmd = Command::new(&go_bin);
    cmd.current_dir(root).env("GOWORK", "off").arg("test");
    if !args.no_race {
        cmd.arg("-race");
    }
    if args.no_cache {
        cmd.arg("-count=1");
    }
    if let Some(f) = &args.filter {
        cmd.args(["-run", f]);
    }
    cmd.args(&args.args);
    cmd.arg("./...");
    let (code, tail) = run_command(&mut cmd, args.json)?;
    Ok(NativeRunReceipt {
        kind: "test".to_string(),
        toolchain: toolchain.to_string(),
        target: TargetKind::Go.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

// ── C++ Toolchain ────────────────────────────────────────────────────────────

pub(super) fn build_cpp(root: &Path, args: &BuildArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let build_dir = root.join("build");
    let has_ninja = which::which("ninja").is_ok();
    let has_sccache = which::which("sccache").is_ok();

    let mut cfg = Command::new("cmake");
    cfg.current_dir(root)
        .args(["-S", ".", "-B"])
        .arg(&build_dir);
    if has_ninja {
        cfg.args(["-G", "Ninja"]);
    }
    if args.release {
        cfg.arg("-DCMAKE_BUILD_TYPE=Release");
    }
    if has_sccache {
        cfg.arg("-DCMAKE_C_COMPILER_LAUNCHER=sccache")
            .arg("-DCMAKE_CXX_COMPILER_LAUNCHER=sccache");
    }
    let (cfg_code, cfg_tail) = run_command(&mut cfg, args.json)?;
    let toolchain = if has_ninja { "cmake+ninja" } else { "cmake" };
    if cfg_code != 0 {
        return Ok(NativeRunReceipt {
            kind: "build".to_string(),
            toolchain: toolchain.to_string(),
            target: TargetKind::Cpp.as_str().to_string(),
            ok: false,
            duration_ms: started.elapsed().as_millis() as u64,
            peak_rss_kib: read_children_peak_rss_kib(),
            git_sha,
            exit_code: cfg_code,
            artifact_sha256: None,
            summary: Some(cfg_tail),
            results: Vec::new(),
        });
    }

    let mut bld = Command::new("cmake");
    bld.current_dir(root)
        .arg("--build")
        .arg(&build_dir)
        .arg("--parallel");
    let (code, tail) = run_command(&mut bld, args.json)?;
    Ok(NativeRunReceipt {
        kind: "build".to_string(),
        toolchain: toolchain.to_string(),
        target: TargetKind::Cpp.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

pub(super) fn test_cpp(root: &Path, args: &TestArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let mut cmd = Command::new("ctest");
    cmd.current_dir(root)
        .args(["--test-dir", "build", "--output-on-failure", "--parallel"]);
    if let Some(f) = &args.filter {
        cmd.args(["-R", f]);
    }
    cmd.args(&args.args);
    let (code, tail) = run_command(&mut cmd, args.json)?;
    Ok(NativeRunReceipt {
        kind: "test".to_string(),
        toolchain: "ctest".to_string(),
        target: TargetKind::Cpp.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

// ── TypeScript / Pure Bun Toolchain ──────────────────────────────────────────

/// Scan `package.json` for banned legacy JS/Node test & browser frameworks.
pub fn check_strict_native_deps(package_json: &Path) -> Result<Vec<String>> {
    let raw = std::fs::read_to_string(package_json)
        .with_context(|| format!("reading {}", package_json.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing {}", package_json.display()))?;

    let mut found = BTreeSet::new();
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if let Some(obj) = val.get(section).and_then(serde_json::Value::as_object) {
            for dep in obj.keys() {
                if BANNED_LEGACY_JS_DEPS.contains(&dep.as_str()) {
                    found.insert(dep.clone());
                }
            }
        }
    }
    if let Some(scripts) = val.get("scripts").and_then(serde_json::Value::as_object) {
        for (name, cmd) in scripts {
            if let Some(s) = cmd.as_str() {
                for tok in s.split(|c: char| c.is_whitespace() || c == '&' || c == '|' || c == ';')
                {
                    if matches!(tok, "jest" | "playwright" | "puppeteer") {
                        found.insert(format!("scripts.{name} ({tok})"));
                    }
                }
            }
        }
    }
    Ok(found.into_iter().collect())
}

pub(super) fn build_ts(root: &Path, args: &BuildArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let pkg_path = root.join("package.json");
    let has_build_script = std::fs::read_to_string(&pkg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("scripts")
                .and_then(|s| s.get("build"))
                .and_then(serde_json::Value::as_str)
                .map(|s| !s.trim().is_empty())
        })
        .unwrap_or(false);

    if !has_build_script
        && matches!(
            serve::detect_project(root),
            Ok(serve::ProjectKind::WebSpa { .. } | serve::ProjectKind::Static)
        )
    {
        let out_dir = root.join("dist");
        let report = serve::build_project(root, &out_dir, true)?;
        return Ok(NativeRunReceipt {
            kind: "build".to_string(),
            toolchain: report.bundler.to_string(),
            target: TargetKind::TypeScript.as_str().to_string(),
            ok: true,
            duration_ms: started.elapsed().as_millis() as u64,
            peak_rss_kib: read_children_peak_rss_kib(),
            git_sha,
            exit_code: 0,
            artifact_sha256: None,
            summary: Some(format!("built {}", report.out_dir.display())),
            results: Vec::new(),
        });
    }

    let bun = serve::find_bun()
        .context("`bun` not found on PATH or ~/.bun/bin (native Bun is required for TS/JS builds)")?;

    let direct_entry = [
        "src/index.tsx",
        "src/index.ts",
        "src/main.tsx",
        "src/main.ts",
        "index.tsx",
        "index.ts",
    ]
    .iter()
    .map(|p| root.join(p))
    .find(|p| p.is_file());

    let (toolchain, mut cmd) = if has_build_script {
        let mut c = Command::new(&bun);
        c.current_dir(root).args(["run", "build"]);
        ("bun", c)
    } else if let Some(entry) = direct_entry {
        let mut c = Command::new(&bun);
        c.current_dir(root)
            .arg("build")
            .arg(entry)
            .args(["--outdir", "dist"]);
        if args.release {
            c.arg("--minify");
        }
        ("bun-build", c)
    } else {
        let mut c = Command::new(&bun);
        c.current_dir(root).args(["run", "build"]);
        ("bun", c)
    };

    let (code, tail) = run_command(&mut cmd, args.json)?;
    Ok(NativeRunReceipt {
        kind: "build".to_string(),
        toolchain: toolchain.to_string(),
        target: TargetKind::TypeScript.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

pub(super) fn test_ts(root: &Path, args: &TestArgs, git_sha: Option<String>) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    if args.strict_native {
        let violations = check_strict_native_deps(&root.join("package.json"))?;
        if !violations.is_empty() {
            return Ok(NativeRunReceipt {
                kind: "test".to_string(),
                toolchain: "bun-test".to_string(),
                target: TargetKind::TypeScript.as_str().to_string(),
                ok: false,
                duration_ms: started.elapsed().as_millis() as u64,
                peak_rss_kib: None,
                git_sha,
                exit_code: 1,
                artifact_sha256: None,
                summary: Some(format!(
                    "--strict-native violation: retire legacy JS deps: {}",
                    violations.join(", ")
                )),
                results: Vec::new(),
            });
        }
    }

    let bun = serve::find_bun()
        .context("`bun` not found on PATH or ~/.bun/bin (native Zig `bun test` is required for TypeScript tests)")?;
    let mut cmd = Command::new(bun);
    cmd.current_dir(root).arg("test");
    if let Some(f) = &args.filter {
        cmd.arg(f);
    }
    cmd.args(&args.args);
    let (code, tail) = run_command(&mut cmd, args.json)?;
    Ok(NativeRunReceipt {
        kind: "test".to_string(),
        toolchain: "bun-test".to_string(),
        target: TargetKind::TypeScript.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

// ── Python (uv) Toolchain ────────────────────────────────────────────────────

pub(super) fn build_python(
    root: &Path,
    args: &BuildArgs,
    git_sha: Option<String>,
) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let uv = which::which("uv").context("`uv` not found on PATH for Python build")?;
    let mut cmd = Command::new(uv);
    cmd.current_dir(root).arg("build");
    let (code, tail) = run_command(&mut cmd, args.json)?;
    Ok(NativeRunReceipt {
        kind: "build".to_string(),
        toolchain: "uv-build".to_string(),
        target: TargetKind::Python.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

pub(super) fn test_python(
    root: &Path,
    args: &TestArgs,
    git_sha: Option<String>,
) -> Result<NativeRunReceipt> {
    let started = Instant::now();
    let uv = which::which("uv").context("`uv` not found on PATH for Python tests")?;
    let mut cmd = Command::new(uv);
    cmd.current_dir(root).args(["run", "pytest"]);
    if let Some(f) = &args.filter {
        cmd.args(["-k", f]);
    }
    cmd.args(&args.args);
    let (code, tail) = run_command(&mut cmd, args.json)?;
    Ok(NativeRunReceipt {
        kind: "test".to_string(),
        toolchain: "uv-pytest".to_string(),
        target: TargetKind::Python.as_str().to_string(),
        ok: code == 0,
        duration_ms: started.elapsed().as_millis() as u64,
        peak_rss_kib: read_children_peak_rss_kib(),
        git_sha,
        exit_code: code,
        artifact_sha256: None,
        summary: (!tail.is_empty()).then_some(tail),
        results: Vec::new(),
    })
}

