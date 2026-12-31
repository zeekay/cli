//! `hanzo serve` — native local project detector, dev server, bundler, and preview server.
//!
//! Replaces external frontend dev/build toolchains with a single sovereign
//! command that auto-detects the project in the working directory:
//! - Web SPA / React / TypeScript (`index.html` + `src/main.tsx` / `src/index.tsx` / `src/App.tsx`):
//!   transpiles & bundles TypeScript/TSX/JSX/CSS via native `bun build` (with pure-Rust
//!   built-in fallback only when `bun` is absent), serves `index.html` + `public/` + SPA
//!   history fallback (`/*`), streams live-reload events over `GET /__hanzo_hmr`, and
//!   proxies `/v1/*`, `/mcp`, and `/api/*` to `HANZO_API`.
//! - Go `hanzo.ai/zip` service (`go.mod` referencing `hanzo.ai/zip`): runs `go run .` with
//!   live reload on `.go` edits and prints `/docs`, `/.well-known/openapi.json`, and `/mcp`.
//! - Static directory (`index.html` with no TS entrypoint): serves static assets with live
//!   reload and `/v1` API proxy.

use anyhow::{anyhow, bail, Context, Result};
use colored::Colorize;
use flate2::{write::GzEncoder, Compression};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as TokioStream};
use tokio::sync::{broadcast, RwLock};

use crate::config::Config;

pub const HMR_ENDPOINT: &str = "/__hanzo_hmr";

const DEV_WATCH_POLL_INTERVAL: Duration = Duration::from_millis(40);

/// Typed hot-reload SSE event pushed over `/__hanzo_hmr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HmrEvent {
    /// Only CSS changed — hot-swap `<link rel="stylesheet">` in place with zero state loss.
    Css,
    /// JS/TS/HTML/config changed — perform a full browser reload.
    Reload,
    /// Rebuild failed — render the monochrome build-error overlay until the next clean build.
    Error(String),
}

impl HmrEvent {
    /// Serialize into a spec-compliant Server-Sent Events frame (`data: ...\n\n`).
    pub fn to_sse_frame(&self) -> String {
        match self {
            HmrEvent::Css => "data: css\n\n".to_string(),
            HmrEvent::Reload => "data: reload\n\n".to_string(),
            HmrEvent::Error(msg) => {
                let normalized = msg.replace("\r\n", "\n").replace('\r', "\n");
                let mut lines = normalized.lines();
                let first = lines.next().unwrap_or("build failed");
                let mut frame = format!("data: error:{first}\n");
                for line in lines {
                    frame.push_str("data: ");
                    frame.push_str(line);
                    frame.push('\n');
                }
                frame.push('\n');
                frame
            }
        }
    }
}

const HMR_CLIENT_SNIPPET: &str = r##"<script data-hanzo-hmr>
(() => {
  if (typeof EventSource === "undefined") return;
  const ID = "__hanzo_hmr_err";
  const clear = () => { const el = document.getElementById(ID); if (el) el.remove(); };
  const show = (msg) => {
    clear();
    const el = document.createElement("div");
    el.id = ID;
    el.style.cssText = "position:fixed;inset:0;z-index:2147483647;background:rgba(0,0,0,.92);color:#fafafa;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;padding:32px;overflow:auto;box-sizing:border-box";
    el.innerHTML = '<div style="max-width:860px;margin:0 auto;border:1px solid #333;background:#0a0a0a;padding:20px 24px"><div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #262626;padding-bottom:12px;margin-bottom:14px"><strong style="letter-spacing:.04em">HANZO BUILD ERROR</strong><button id="__hanzo_hmr_x" style="background:none;border:1px solid #444;color:#ccc;padding:2px 8px;cursor:pointer;font:inherit">ESC</button></div><pre style="margin:0;white-space:pre-wrap;word-break:break-word;color:#e5e5e5"></pre></div>';
    el.querySelector("pre").textContent = msg;
    el.querySelector("#__hanzo_hmr_x").onclick = clear;
    document.body.appendChild(el);
  };
  window.addEventListener("keydown", (e) => { if (e.key === "Escape") clear(); });
  const es = new EventSource("/__hanzo_hmr");
  es.onmessage = (ev) => {
    const d = ev.data || "";
    if (d === "css") {
      clear();
      const ts = String(Date.now());
      document.querySelectorAll('link[rel="stylesheet"]').forEach((l) => {
        try {
          const u = new URL(l.href, location.href);
          if (u.origin !== location.origin) return;
          u.searchParams.set("t", ts);
          const next = l.cloneNode();
          next.href = u.toString();
          next.onload = () => l.remove();
          l.parentNode.insertBefore(next, l.nextSibling);
        } catch {}
      });
    } else if (d === "reload") {
      clear();
      window.location.reload();
    } else if (d.startsWith("error:")) {
      show(d.slice(6));
    }
  };
})();
</script>"##;

#[derive(clap::Args, Debug, Clone)]
#[command(subcommand_precedence_over_arg = true)]
pub struct Args {
    /// Project directory to serve (defaults to current working directory)
    #[arg(value_name = "DIR")]
    pub dir: Option<PathBuf>,

    /// Local port to listen on
    #[arg(short, long, default_value_t = 3300)]
    pub port: u16,

    /// Local bind address
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,

    /// Upstream Hanzo API origin for `/v1/*`, `/mcp`, and `/api/*` proxy
    #[arg(long, value_name = "URL")]
    pub api: Option<String>,

    /// Deploy and serve this project in Hanzo Cloud (`POST /v1/serve`)
    #[arg(long)]
    pub cloud: bool,

    /// Custom domain when serving in Hanzo Cloud (`--cloud`)
    #[arg(long, value_name = "DOMAIN")]
    pub domain: Option<String>,

    /// Entrypoint command or file when serving in Hanzo Cloud (`--cloud`)
    #[arg(long, value_name = "ENTRYPOINT")]
    pub entrypoint: Option<String>,

    /// Repository override (`owner/name` or URL) when serving in Hanzo Cloud (`--cloud`)
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,

    /// Git ref/branch/SHA override when serving in Hanzo Cloud (`--cloud`)
    #[arg(long = "ref", value_name = "REF")]
    pub git_ref: Option<String>,

    /// Project language/toolchain override (`bun`, `go`, `rust`, `python`)
    #[arg(long, value_name = "LANG")]
    pub lang: Option<String>,

    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<ServeCommand>,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum ServeCommand {
    /// Bundle a local project into an optimized production directory (`dist/`)
    Build {
        /// Project directory to build (defaults to current working directory)
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,

        /// Output directory (relative to project root or absolute)
        #[arg(short, long, default_value = "dist")]
        out: PathBuf,
    },
    /// Serve a production build (`dist/`) locally with SPA fallback and `/v1` API proxy
    Preview {
        /// Project directory (defaults to current working directory)
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,

        /// Built output directory to preview
        #[arg(short, long, default_value = "dist")]
        out: PathBuf,

        /// Local port to listen on
        #[arg(short, long, default_value_t = 3300)]
        port: u16,

        /// Local bind address
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Upstream Hanzo API origin for `/v1/*`, `/mcp`, and `/api/*` proxy
        #[arg(long, value_name = "URL")]
        api: Option<String>,
    },
}

/// Detected project archetype in a local directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectKind {
    /// Web SPA / React / TypeScript (`index.html` + TS/TSX/JSX module entrypoint)
    WebSpa { entry: PathBuf },
    /// Go `hanzo.ai/zip` application (`go.mod` referencing `hanzo.ai/zip`)
    GoZip,
    /// Static directory (`index.html` without a TypeScript/JSX entrypoint)
    Static,
}

/// Result of bundling a Web SPA or static project into an output directory.
#[derive(Debug, Clone)]
pub struct BuildReport {
    pub kind: ProjectKind,
    pub out_dir: PathBuf,
    pub js_bundle: Option<String>,
    pub css_bundle: Option<String>,
    pub preload_chunks: Vec<String>,
    pub precompressed_files: usize,
    pub bundler: &'static str,
}

pub async fn run(args: Args, _config: &Config) -> Result<()> {
    match args.command {
        Some(ServeCommand::Build { dir, out }) => {
            let root = resolve_project_dir(dir)?;
            let out_dir = resolve_out_dir(&root, &out);
            let started = std::time::Instant::now();
            let report = build_project(&root, &out_dir, true)?;
            let elapsed_ms = started.elapsed().as_millis();
            println!(
                "{} Built {} project into {} ({}, {} ms)",
                "✓".green().bold(),
                kind_label(&report.kind),
                report.out_dir.display().to_string().bold(),
                report.bundler,
                elapsed_ms
            );
            if let Some(js) = &report.js_bundle {
                println!("  • JS:  /assets/{js}");
            }
            if let Some(css) = &report.css_bundle {
                println!("  • CSS: /assets/{css}");
            }
            if report.preload_chunks.len() > 1 {
                println!(
                    "  • Chunks: {} modulepreload chunks",
                    report.preload_chunks.len()
                );
            }
            if report.precompressed_files > 0 {
                println!(
                    "  • Gzip: {} precompressed .gz assets",
                    report.precompressed_files
                );
            }
            Ok(())
        }
        Some(ServeCommand::Preview {
            dir,
            out,
            port,
            host,
            api,
        }) => {
            let root = resolve_project_dir(dir)?;
            let out_dir = resolve_out_dir(&root, &out);
            if !out_dir.join("index.html").is_file() {
                println!(
                    "{} No build found at {}; building first...",
                    "→".cyan(),
                    out_dir.display()
                );
                build_project(&root, &out_dir, true)?;
            }
            let upstream = resolve_upstream_api(api.as_deref());
            serve_http(
                ServeState {
                    serve_root: Arc::new(RwLock::new(out_dir)),
                    upstream_api: upstream.clone(),
                    dev_mode: false,
                    hmr_tx: None,
                    last_error: Arc::new(RwLock::new(None)),
                    client: build_http_client()?,
                },
                &host,
                port,
                "preview",
                &upstream,
            )
            .await
        }
        None => {
            let root = resolve_project_dir(args.dir)?;
            let kind = detect_project(&root)?;
            let upstream = resolve_upstream_api(args.api.as_deref());
            match kind {
                ProjectKind::GoZip => serve_go_zip(&root, &args.host, args.port).await,
                ProjectKind::WebSpa { .. } => {
                    serve_web_spa_dev(&root, &args.host, args.port, &upstream).await
                }
                ProjectKind::Static => {
                    serve_static_dev(&root, &args.host, args.port, &upstream).await
                }
            }
        }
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

fn resolve_project_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    let raw = match dir {
        Some(d) => d,
        None => std::env::current_dir().context("determine current working directory")?,
    };
    let canon = std::fs::canonicalize(&raw)
        .with_context(|| format!("project directory not found: {}", raw.display()))?;
    Ok(strip_unc(canon))
}

fn resolve_out_dir(root: &Path, out: &Path) -> PathBuf {
    if out.is_absolute() {
        out.to_path_buf()
    } else {
        root.join(out)
    }
}

fn kind_label(kind: &ProjectKind) -> &'static str {
    match kind {
        ProjectKind::WebSpa { .. } => "Web SPA",
        ProjectKind::GoZip => "Go hanzo.ai/zip",
        ProjectKind::Static => "Static Web",
    }
}

/// Auto-detect the local project type in `dir`.
pub fn detect_project(dir: &Path) -> Result<ProjectKind> {
    let go_mod = dir.join("go.mod");
    if go_mod.is_file() {
        if let Ok(contents) = std::fs::read_to_string(&go_mod) {
            if contents.contains("hanzo.ai/zip") {
                return Ok(ProjectKind::GoZip);
            }
        }
    }

    let index_html = dir.join("index.html");
    if index_html.is_file() {
        let html = std::fs::read_to_string(&index_html)
            .with_context(|| format!("read {}", index_html.display()))?;
        if let Some(script_src) = extract_module_script_src(&html) {
            let rel = script_src.trim_start_matches('/').trim_start_matches("./");
            let rel_clean = rel.split('?').next().unwrap_or(rel);
            let candidate = dir.join(rel_clean);
            if candidate.is_file() && is_bundle_entrypoint(rel_clean) {
                return Ok(ProjectKind::WebSpa {
                    entry: PathBuf::from(rel_clean),
                });
            }
        }

        for candidate in [
            "src/main.tsx",
            "src/index.tsx",
            "src/App.tsx",
            "src/main.ts",
            "src/index.ts",
            "src/main.jsx",
            "src/index.jsx",
        ] {
            if dir.join(candidate).is_file() {
                return Ok(ProjectKind::WebSpa {
                    entry: PathBuf::from(candidate),
                });
            }
        }

        return Ok(ProjectKind::Static);
    }

    bail!(
        "could not detect a servable project in {} (expected `index.html` or `go.mod` referencing `hanzo.ai/zip`)",
        dir.display()
    )
}

fn is_bundle_entrypoint(rel: &str) -> bool {
    rel.starts_with("src/")
        || rel.ends_with(".tsx")
        || rel.ends_with(".ts")
        || rel.ends_with(".jsx")
        || rel.ends_with(".mts")
}

/// Extract the `src="..."` attribute of the first `<script ... type="module" ...>` tag in `html`.
pub fn extract_module_script_src(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(rel_idx) = lower[offset..].find("<script") {
        let start = offset + rel_idx;
        let Some(end_rel) = lower[start..].find('>') else {
            break;
        };
        let end = start + end_rel;
        let open_tag = &html[start..=end];
        let open_lower = &lower[start..=end];
        if open_lower.contains("type=\"module\"") || open_lower.contains("type='module'") {
            if let Some(src) = extract_attr(open_tag, "src") {
                if !src.starts_with("http://") && !src.starts_with("https://") {
                    return Some(src);
                }
            }
        }
        offset = end + 1;
    }
    None
}

fn extract_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle_dq = format!("{attr_name}=\"");
    if let Some(pos) = lower.find(&needle_dq) {
        let val_start = pos + needle_dq.len();
        let rest = &tag[val_start..];
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_string());
        }
    }
    let needle_sq = format!("{attr_name}='");
    if let Some(pos) = lower.find(&needle_sq) {
        let val_start = pos + needle_sq.len();
        let rest = &tag[val_start..];
        if let Some(end) = rest.find('\'') {
            return Some(rest[..end].to_string());
        }
    }
    None
}

/// Determine whether a request path should proxy to `HANZO_API`.
///
/// Proxies `/v1` (`/*`), `/mcp` (`/*`), and `/api` (`/*`) while keeping SPA routes
/// like `/velocity` or `/compose` local.
pub fn is_proxy_path(path: &str) -> bool {
    has_segment_prefix(path, b"/v1")
        || has_segment_prefix(path, b"/mcp")
        || has_segment_prefix(path, b"/api")
}

fn has_segment_prefix(path: &str, prefix: &[u8]) -> bool {
    let bytes = path.as_bytes();
    bytes == prefix
        || (bytes.len() > prefix.len()
            && &bytes[..prefix.len()] == prefix
            && bytes[prefix.len()] == b'/')
}

/// Resolve the upstream Hanzo API origin (`--api`, `HANZO_API`, local `:3690`, or `https://api.hanzo.ai`).
pub fn resolve_upstream_api(explicit: Option<&str>) -> String {
    if let Some(url) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return url.trim_end_matches('/').to_string();
    }
    for var in ["HANZO_API", "VITE_HANZO_API"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.trim_end_matches('/').to_string();
            }
        }
    }
    let local_up = SocketAddr::from(([127, 0, 0, 1], 3690));
    if TcpStream::connect_timeout(&local_up, Duration::from_millis(25)).is_ok() {
        return "http://127.0.0.1:3690".to_string();
    }
    "https://api.hanzo.ai".to_string()
}

/// Rewrite `index.html` to reference compiled `/assets/...` JS & CSS bundles,
/// inject `<link rel="modulepreload">` for entry/split chunks, and optionally inject HMR.
pub fn rewrite_index_html(
    html: &str,
    js_bundle: Option<&str>,
    css_bundle: Option<&str>,
    preload_chunks: &[String],
    inject_hmr: bool,
) -> String {
    let mut out = html.to_string();

    if let Some(js) = js_bundle {
        let replacement_script =
            format!("<script type=\"module\" crossorigin src=\"/assets/{js}\"></script>");
        if let Some((span_start, span_end)) = find_module_script_span(&out) {
            out.replace_range(span_start..span_end, &replacement_script);
        } else if let Some(pos) = find_case_insensitive(&out, "</body>") {
            out.insert_str(pos, &format!("  {replacement_script}\n"));
        } else {
            out.push('\n');
            out.push_str(&replacement_script);
        }
    }

    let mut head_tags = String::new();
    let mut seen_preloads = HashSet::new();
    for chunk in preload_chunks {
        if seen_preloads.insert(chunk.as_str()) {
            head_tags.push_str(&format!(
                "  <link rel=\"modulepreload\" crossorigin href=\"/assets/{chunk}\" />\n"
            ));
        }
    }
    if let Some(css) = css_bundle {
        head_tags.push_str(&format!(
            "  <link rel=\"stylesheet\" crossorigin href=\"/assets/{css}\" />\n"
        ));
    }

    if !head_tags.is_empty() {
        if let Some(pos) = find_case_insensitive(&out, "</head>") {
            out.insert_str(pos, &head_tags);
        } else {
            out = format!("{head_tags}{out}");
        }
    }

    if inject_hmr && !out.contains("data-hanzo-hmr") {
        if let Some(pos) = find_case_insensitive(&out, "</body>") {
            out.insert_str(pos, &format!("  {HMR_CLIENT_SNIPPET}\n"));
        } else {
            out.push('\n');
            out.push_str(HMR_CLIENT_SNIPPET);
        }
    }

    out
}

fn find_module_script_span(html: &str) -> Option<(usize, usize)> {
    let lower = html.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(rel_idx) = lower[offset..].find("<script") {
        let start = offset + rel_idx;
        let open_end = start + lower[start..].find('>')?;
        let open_lower = &lower[start..=open_end];
        let is_mod = open_lower.contains("type=\"module\"") || open_lower.contains("type='module'");
        let has_src = open_lower.contains("src=");
        if is_mod && has_src {
            if open_lower.ends_with("/>") {
                return Some((start, open_end + 1));
            }
            if let Some(close_rel) = lower[open_end + 1..].find("</script>") {
                let close_end = open_end + 1 + close_rel + "</script>".len();
                return Some((start, close_end));
            }
        }
        offset = open_end + 1;
    }
    None
}

fn find_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    haystack.to_ascii_lowercase().find(needle_lower)
}

/// Build `root` into `out_dir`. When `production` is true, enables ESM code-splitting,
/// minification, `<link rel="modulepreload">` injection, `404.html`, and precompressed `.gz` assets;
/// when false (dev mode), emits stable unminified bundles and injects the live-reload SSE client.
pub fn build_project(root: &Path, out_dir: &Path, production: bool) -> Result<BuildReport> {
    let kind = detect_project(root)?;
    match &kind {
        ProjectKind::WebSpa { entry } => {
            if out_dir.exists() {
                std::fs::remove_dir_all(out_dir)
                    .with_context(|| format!("clean output directory {}", out_dir.display()))?;
            }
            let assets_dir = out_dir.join("assets");
            std::fs::create_dir_all(&assets_dir)
                .with_context(|| format!("create {}", assets_dir.display()))?;

            let public_dir = root.join("public");
            if public_dir.is_dir() {
                copy_dir_recursive(&public_dir, out_dir)?;
            }

            let env_defines = load_env_defines(root, production);

            let (js_bundle, mut css_bundle, preload_chunks, bundler) =
                if let Some(bun) = find_bun() {
                    let out = run_bun_build(&bun, root, entry, out_dir, production, &env_defines)?;
                    (Some(out.js), out.css, out.preload_chunks, "bun")
                } else {
                    let aliases = load_tsconfig_aliases(root);
                    let out = bundle_builtin_ts(
                        root,
                        entry,
                        &assets_dir,
                        production,
                        &aliases,
                        &env_defines,
                    )?;
                    (Some(out.js), out.css, out.preload_chunks, "hanzo-builtin")
                };

            if let Some(ref css_name) = css_bundle {
                if let Some(updated) =
                    maybe_compile_tailwind_css(root, &assets_dir, css_name, production)
                {
                    css_bundle = Some(updated);
                }
            }

            let raw_html = std::fs::read_to_string(root.join("index.html"))
                .context("read project index.html")?;
            let rendered_html = rewrite_index_html(
                &raw_html,
                js_bundle.as_deref(),
                css_bundle.as_deref(),
                if production { &preload_chunks } else { &[] },
                !production,
            );
            std::fs::write(out_dir.join("index.html"), &rendered_html)
                .context("write built index.html")?;
            if production {
                std::fs::write(out_dir.join("404.html"), &rendered_html)
                    .context("write SPA fallback 404.html")?;
            }

            let precompressed_files = if production {
                precompress_gzip_assets(out_dir)?
            } else {
                0
            };

            Ok(BuildReport {
                kind,
                out_dir: out_dir.to_path_buf(),
                js_bundle,
                css_bundle,
                preload_chunks,
                precompressed_files,
                bundler,
            })
        }
        ProjectKind::Static => {
            if out_dir != root {
                if out_dir.exists() {
                    std::fs::remove_dir_all(out_dir)?;
                }
                std::fs::create_dir_all(out_dir)?;
                copy_dir_recursive(root, out_dir)?;
                if production
                    && out_dir.join("index.html").is_file()
                    && !out_dir.join("404.html").exists()
                {
                    std::fs::copy(out_dir.join("index.html"), out_dir.join("404.html"))?;
                }
            }
            let precompressed_files = if production && out_dir != root {
                precompress_gzip_assets(out_dir)?
            } else {
                0
            };
            Ok(BuildReport {
                kind,
                out_dir: out_dir.to_path_buf(),
                js_bundle: None,
                css_bundle: None,
                preload_chunks: Vec::new(),
                precompressed_files,
                bundler: "static-copy",
            })
        }
        ProjectKind::GoZip => {
            std::fs::create_dir_all(out_dir)?;
            let bin_name = if cfg!(windows) {
                "server.exe"
            } else {
                "server"
            };
            let bin_out = out_dir.join(bin_name);
            let status = std::process::Command::new("go")
                .current_dir(root)
                .arg("build")
                .arg("-o")
                .arg(&bin_out)
                .arg(".")
                .status()
                .context("invoke `go build` for hanzo.ai/zip project")?;
            if !status.success() {
                bail!("`go build` failed with status {status}");
            }
            Ok(BuildReport {
                kind,
                out_dir: out_dir.to_path_buf(),
                js_bundle: None,
                css_bundle: None,
                preload_chunks: Vec::new(),
                precompressed_files: 0,
                bundler: "go-build",
            })
        }
    }
}

struct BundleOutput {
    js: String,
    css: Option<String>,
    preload_chunks: Vec<String>,
}

/// Locate the native `bun` executable (`PATH`, then `~/.bun/bin/bun`).
pub fn find_bun() -> Option<PathBuf> {
    if let Ok(found) = which::which("bun") {
        return Some(found);
    }
    let bin_name = if cfg!(windows) { "bun.exe" } else { "bun" };
    let candidate = dirs::home_dir()?.join(".bun").join("bin").join(bin_name);
    candidate.is_file().then_some(candidate)
}

/// Extract path aliases from `tsconfig.json` (plus `extends` / `references` like `tsconfig.app.json`).
/// Returns mappings suitable for `--alias:<key>=<target>` (e.g. `@` -> `./src`).
pub fn load_tsconfig_aliases(project_dir: &Path) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    let mut visited = HashSet::new();
    let root_cfg = project_dir.join("tsconfig.json");
    if root_cfg.is_file() {
        collect_tsconfig_aliases(&root_cfg, project_dir, &mut visited, &mut aliases);
    }
    if project_dir.join("src").is_dir() {
        aliases
            .entry("~".to_string())
            .or_insert_with(|| "./src".to_string());
    }
    aliases
}

fn collect_tsconfig_aliases(
    cfg_path: &Path,
    project_dir: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut BTreeMap<String, String>,
) {
    let Ok(canon) = std::fs::canonicalize(cfg_path) else {
        return;
    };
    if !visited.insert(canon.clone()) {
        return;
    }
    let Ok(raw) = std::fs::read_to_string(&canon) else {
        return;
    };
    let cleaned = strip_jsonc(&raw);
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return;
    };
    let cfg_dir = canon.parent().unwrap_or(project_dir);

    // Follow `"extends"` first so child paths override parent paths.
    if let Some(ext) = doc.get("extends").and_then(|v| v.as_str()) {
        if ext.starts_with('.') {
            let mut target = cfg_dir.join(ext);
            if !target.is_file() && target.extension().is_none() {
                target.set_extension("json");
            }
            if target.is_file() {
                collect_tsconfig_aliases(&target, project_dir, visited, out);
            }
        }
    }

    // Follow `"references"` (e.g. Vite templates with `tsconfig.app.json`).
    if let Some(refs) = doc.get("references").and_then(|v| v.as_array()) {
        for r in refs {
            if let Some(rel) = r.get("path").and_then(|v| v.as_str()) {
                let candidate = cfg_dir.join(rel);
                let target = if candidate.is_dir() {
                    candidate.join("tsconfig.json")
                } else {
                    candidate
                };
                if target.is_file() {
                    collect_tsconfig_aliases(&target, project_dir, visited, out);
                }
            }
        }
    }

    if let Some(opts) = doc.get("compilerOptions").and_then(|v| v.as_object()) {
        let base_url = opts.get("baseUrl").and_then(|v| v.as_str()).unwrap_or(".");
        let base_dir = cfg_dir.join(base_url);
        if let Some(paths) = opts.get("paths").and_then(|v| v.as_object()) {
            for (pattern, targets) in paths {
                let Some(first_target) = targets
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                else {
                    continue;
                };
                let key = pattern
                    .strip_suffix("/*")
                    .or_else(|| pattern.strip_suffix('*'))
                    .unwrap_or(pattern)
                    .trim_end_matches('/');
                let val_clean = first_target
                    .strip_suffix("/*")
                    .or_else(|| first_target.strip_suffix('*'))
                    .unwrap_or(first_target)
                    .trim_end_matches('/');
                if key.is_empty() || val_clean.is_empty() {
                    continue;
                }
                let resolved = base_dir.join(val_clean);
                let rel_str = if let Ok(rel) = resolved.strip_prefix(project_dir) {
                    let s = rel.to_string_lossy().replace('\\', "/");
                    let trimmed = s.trim_start_matches("./");
                    if trimmed.is_empty() {
                        ".".to_string()
                    } else {
                        format!("./{trimmed}")
                    }
                } else {
                    let s = val_clean.replace('\\', "/");
                    if s.starts_with("./") || s.starts_with("../") || s.starts_with('/') {
                        s
                    } else {
                        format!("./{s}")
                    }
                };
                out.insert(key.to_string(), rel_str);
            }
        }
    }
}

/// Strip `//` line comments, `/* */` block comments, and trailing commas from JSONC (`tsconfig.json`).
fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            no_comments.push(b as char);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        no_comments.push(b as char);
        i += 1;
    }

    // Remove trailing commas before `}` or `]` outside strings.
    let mut out = String::with_capacity(no_comments.len());
    let chars: Vec<char> = no_comments.chars().collect();
    let mut idx = 0;
    in_string = false;
    escaped = false;
    while idx < chars.len() {
        let c = chars[idx];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            idx += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            idx += 1;
            continue;
        }
        if c == ',' {
            let mut look = idx + 1;
            while look < chars.len() && chars[look].is_whitespace() {
                look += 1;
            }
            if look < chars.len() && matches!(chars[look], '}' | ']') {
                idx += 1;
                continue;
            }
        }
        out.push(c);
        idx += 1;
    }
    out
}

/// Load client-safe `VITE_*` and `HANZO_*` build-time defines from `.env*` files + process env.
pub fn load_env_defines(project_dir: &Path, production: bool) -> BTreeMap<String, String> {
    let mut env_defines: BTreeMap<String, String> = BTreeMap::new();
    for key in [
        "VITE_HANZO_API",
        "VITE_HANZO_IAM",
        "VITE_HANZO_CLIENT_ID",
        "HANZO_API",
        "HANZO_IAM",
        "HANZO_CLIENT_ID",
    ] {
        env_defines.insert(key.to_string(), String::new());
    }

    let mode = if production {
        "production"
    } else {
        "development"
    };
    let env_files = [
        ".env".to_string(),
        ".env.local".to_string(),
        format!(".env.{mode}"),
        format!(".env.{mode}.local"),
    ];
    for file in &env_files {
        let path = project_dir.join(file);
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                for (k, v) in parse_dotenv(&raw) {
                    if is_public_client_env_key(&k) {
                        env_defines.insert(k, v);
                    }
                }
            }
        }
    }

    // Process environment overrides `.env*` files (standard Vite / 12-factor precedence).
    for (k, v) in std::env::vars() {
        if is_public_client_env_key(&k) {
            env_defines.insert(k, v);
        }
    }

    env_defines
}

fn parse_dotenv(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = body.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let val_trimmed = v.trim();
        let val = if (val_trimmed.starts_with('"')
            && val_trimmed.ends_with('"')
            && val_trimmed.len() >= 2)
            || (val_trimmed.starts_with('\'')
                && val_trimmed.ends_with('\'')
                && val_trimmed.len() >= 2)
        {
            val_trimmed[1..val_trimmed.len() - 1].to_string()
        } else {
            val_trimmed
                .split(" #")
                .next()
                .unwrap_or(val_trimmed)
                .trim()
                .to_string()
        };
        out.push((key.to_string(), val));
    }
    out
}

fn is_public_client_env_key(key: &str) -> bool {
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    // Never leak credentials or private secrets into browser bundles.
    if upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("PRIVATE")
        || upper.ends_with("_KEY")
        || upper.contains("API_KEY")
    {
        return false;
    }
    key.starts_with("VITE_") || key.starts_with("HANZO_")
}

pub(crate) struct BunBuildOptions<'a> {
    pub project_dir: &'a Path,
    pub entry: &'a Path,
    pub assets_dir: &'a Path,
    pub meta_path: &'a Path,
    pub production: bool,
    pub splitting: bool,
    pub env_defines: &'a BTreeMap<String, String>,
}

pub(crate) fn build_bun_command(bun: &Path, opts: &BunBuildOptions<'_>) -> std::process::Command {
    let mut cmd = std::process::Command::new(bun);

    let mode = if opts.production {
        "production"
    } else {
        "development"
    };
    let prod_bool = if opts.production { "true" } else { "false" };
    let dev_bool = if opts.production { "false" } else { "true" };
    let entry_naming = if opts.production {
        "--entry-naming=[name]-[hash].[ext]"
    } else {
        "--entry-naming=[name].[ext]"
    };

    cmd.current_dir(opts.project_dir)
        .arg("build")
        .arg(opts.entry)
        .arg("--target=browser")
        .arg("--format=esm")
        .arg("--sourcemap=linked")
        .arg(format!("--outdir={}", opts.assets_dir.display()))
        .arg("--public-path=/assets/")
        .arg(entry_naming)
        .arg("--chunk-naming=[name]-[hash].[ext]")
        .arg("--asset-naming=[name]-[hash].[ext]")
        .arg(format!("--metafile={}", opts.meta_path.display()))
        .args(["--define", "global=globalThis"])
        .args(["--define", "process.env={}"])
        .args(["--define", &format!("process.env.NODE_ENV=\"{mode}\"")])
        .args(["--define", "process.env.GUI_TARGET=\"web\""])
        .args(["--define", "import.meta.env={}"])
        .args(["--define", &format!("import.meta.env.MODE=\"{mode}\"")])
        .args(["--define", &format!("import.meta.env.PROD={prod_bool}")])
        .args(["--define", &format!("import.meta.env.DEV={dev_bool}")])
        .args(["--define", "import.meta.env.BASE_URL=\"/\""]);

    if opts.splitting {
        cmd.arg("--splitting");
    }

    for (k, v) in opts.env_defines {
        let json_val = serde_json::to_string(v).unwrap_or_else(|_| "\"\"".to_string());
        cmd.args(["--define", &format!("import.meta.env.{k}={json_val}")]);
        cmd.args(["--define", &format!("process.env.{k}={json_val}")]);
    }

    if opts.production {
        cmd.arg("--minify");
    }

    cmd
}

fn run_bun_build(
    bun: &Path,
    project_dir: &Path,
    entry: &Path,
    out_dir: &Path,
    production: bool,
    env_defines: &BTreeMap<String, String>,
) -> Result<BundleOutput> {
    let assets_dir = out_dir.join("assets");
    let meta_path = out_dir.join(".hanzo-meta.json");

    // Enable native ESM code-splitting in production, with clean non-splitting fallback.
    let output = if production {
        let split_opts = BunBuildOptions {
            project_dir,
            entry,
            assets_dir: &assets_dir,
            meta_path: &meta_path,
            production: true,
            splitting: true,
            env_defines,
        };
        let split_out = build_bun_command(bun, &split_opts)
            .output()
            .context("execute bun build bundler")?;
        if split_out.status.success() {
            split_out
        } else {
            // Retry cleanly without `--splitting` in case the project uses a construct
            // incompatible with ESM code splitting; if this still fails, surface the error.
            let _ = std::fs::remove_dir_all(&assets_dir);
            std::fs::create_dir_all(&assets_dir)?;
            let fallback_opts = BunBuildOptions {
                splitting: false,
                ..split_opts
            };
            build_bun_command(bun, &fallback_opts)
                .output()
                .context("execute bun build bundler (fallback)")?
        }
    } else {
        let dev_opts = BunBuildOptions {
            project_dir,
            entry,
            assets_dir: &assets_dir,
            meta_path: &meta_path,
            production: false,
            splitting: false,
            env_defines,
        };
        build_bun_command(bun, &dev_opts)
            .output()
            .context("execute bun build bundler")?
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        bail!("bun build failed:\n{detail}");
    }

    let meta_bytes = std::fs::read(&meta_path).context("read bun build metafile")?;
    let _ = std::fs::remove_file(&meta_path);
    let meta: serde_json::Value =
        serde_json::from_slice(&meta_bytes).context("parse bun build metafile")?;

    let outputs = meta
        .get("outputs")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("bun build metafile missing `outputs` map"))?;

    let normalized_entry = entry
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();

    // Match the primary entry output specifically (when `--splitting` is enabled, lazy dynamic
    // import chunks also carry an `entryPoint` field in the metafile).
    let mut primary_entry_key: Option<String> = None;
    let mut fallback_entry_key: Option<String> = None;
    for (out_key, info) in outputs {
        if !out_key.ends_with(".js") {
            continue;
        }
        if let Some(ep) = info.get("entryPoint").and_then(|v| v.as_str()) {
            let ep_norm = ep.replace('\\', "/").trim_start_matches("./").to_string();
            if ep_norm == normalized_entry {
                primary_entry_key = Some(out_key.clone());
                break;
            }
            if fallback_entry_key.is_none() {
                fallback_entry_key = Some(out_key.clone());
            }
        }
    }

    let entry_key = primary_entry_key
        .or(fallback_entry_key)
        .ok_or_else(|| anyhow!("bun build produced no JavaScript entry bundle"))?;
    let entry_info = &outputs[&entry_key];

    let js = Path::new(&entry_key)
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .ok_or_else(|| anyhow!("invalid bun build entry output path: {entry_key}"))?;

    let mut css = entry_info
        .get("cssBundle")
        .and_then(|v| v.as_str())
        .and_then(|k| Path::new(k).file_name())
        .map(|f| f.to_string_lossy().to_string());

    if css.is_none() {
        for out_key in outputs.keys() {
            if out_key.ends_with(".css") {
                css = Path::new(out_key)
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string());
                break;
            }
        }
    }

    // Collect entry chunk + all statically imported ESM split chunks for `<link rel="modulepreload">`.
    let mut preload_chunks = vec![js.clone()];
    let mut visited_keys = HashSet::new();
    let mut queue = VecDeque::new();
    visited_keys.insert(entry_key.clone());
    queue.push_back(entry_key);
    while let Some(curr_key) = queue.pop_front() {
        if let Some(imports) = outputs
            .get(&curr_key)
            .and_then(|v| v.get("imports"))
            .and_then(|v| v.as_array())
        {
            for imp in imports {
                let kind = imp.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let Some(path) = imp.get("path").and_then(|v| v.as_str()) else {
                    continue;
                };
                if kind == "import-statement"
                    && path.ends_with(".js")
                    && visited_keys.insert(path.to_string())
                {
                    if let Some(fname) = Path::new(path).file_name() {
                        preload_chunks.push(fname.to_string_lossy().to_string());
                    }
                    queue.push_back(path.to_string());
                }
            }
        }
    }

    Ok(BundleOutput {
        js,
        css,
        preload_chunks,
    })
}

/// Pure-Rust zero-dependency TypeScript/TSX/CSS bundler fallback used only when `bun`
/// is not installed in `PATH` or `~/.bun/bin` (e.g., hermetic minimal containers).
fn bundle_builtin_ts(
    project_dir: &Path,
    entry: &Path,
    assets_dir: &Path,
    production: bool,
    aliases: &BTreeMap<String, String>,
    env_defines: &BTreeMap<String, String>,
) -> Result<BundleOutput> {
    let mut visited = HashSet::new();
    let mut js_chunks = Vec::new();
    let mut css_chunks = Vec::new();
    let entry_abs = project_dir.join(entry);
    collect_builtin_modules(
        project_dir,
        &entry_abs,
        aliases,
        &mut visited,
        &mut js_chunks,
        &mut css_chunks,
    )?;

    let mut js_source = format!("(function() {{\n{}\n}})();\n", js_chunks.join("\n"));
    let mode = if production {
        "production"
    } else {
        "development"
    };
    js_source = js_source
        .replace("import.meta.env.MODE", &format!("\"{mode}\""))
        .replace(
            "import.meta.env.PROD",
            if production { "true" } else { "false" },
        )
        .replace(
            "import.meta.env.DEV",
            if production { "false" } else { "true" },
        )
        .replace("process.env.NODE_ENV", &format!("\"{mode}\""));
    for (k, v) in env_defines {
        let json_val = serde_json::to_string(v).unwrap_or_else(|_| "\"\"".to_string());
        js_source = js_source
            .replace(&format!("import.meta.env.{k}"), &json_val)
            .replace(&format!("process.env.{k}"), &json_val);
    }

    let js_name = if production {
        let js_hash = short_sha256(js_source.as_bytes());
        format!("main-{js_hash}.js")
    } else {
        "main.js".to_string()
    };
    std::fs::write(assets_dir.join(&js_name), js_source.as_bytes())
        .context("write built-in JS bundle")?;

    let css_name = if css_chunks.is_empty() {
        None
    } else {
        let css_source = css_chunks.join("\n");
        let name = if production {
            let css_hash = short_sha256(css_source.as_bytes());
            format!("main-{css_hash}.css")
        } else {
            "main.css".to_string()
        };
        std::fs::write(assets_dir.join(&name), css_source.as_bytes())
            .context("write built-in CSS bundle")?;
        Some(name)
    };

    let preload_chunks = vec![js_name.clone()];
    Ok(BundleOutput {
        js: js_name,
        css: css_name,
        preload_chunks,
    })
}

fn resolve_alias_import(
    project_dir: &Path,
    spec: &str,
    aliases: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    // Prefer longest matching prefix so `@ui/...` wins over `@/...`.
    let mut best: Option<(&str, &str)> = None;
    for (prefix, target) in aliases {
        let matched = spec == prefix
            || spec
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
        if matched && best.is_none_or(|(b, _)| prefix.len() > b.len()) {
            best = Some((prefix.as_str(), target.as_str()));
        }
    }
    let (prefix, target) = best?;
    let rest = spec
        .strip_prefix(prefix)
        .unwrap_or("")
        .trim_start_matches('/');
    let base = project_dir.join(target.trim_start_matches("./"));
    if rest.is_empty() {
        Some(base)
    } else {
        Some(base.join(rest))
    }
}

fn collect_builtin_modules(
    project_dir: &Path,
    file_path: &Path,
    aliases: &BTreeMap<String, String>,
    visited: &mut HashSet<PathBuf>,
    js_chunks: &mut Vec<String>,
    css_chunks: &mut Vec<String>,
) -> Result<()> {
    let canonical = std::fs::canonicalize(file_path)
        .with_context(|| format!("resolve module {}", file_path.display()))?;
    if !visited.insert(canonical.clone()) {
        return Ok(());
    }
    let ext = canonical
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    let raw = std::fs::read_to_string(&canonical)
        .with_context(|| format!("read {}", canonical.display()))?;

    if ext.eq_ignore_ascii_case("css") {
        css_chunks.push(raw);
        return Ok(());
    }

    let parent = canonical.parent().unwrap_or(project_dir);
    let mut body_lines = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("import type ") {
            continue;
        }
        if let Some(spec) = parse_import_specifier(trimmed) {
            let target_base = if spec.starts_with('.') {
                Some(parent.join(&spec))
            } else {
                resolve_alias_import(project_dir, &spec, aliases)
            };
            if let Some(base) = target_base {
                if let Some(resolved) = resolve_local_module(&base) {
                    collect_builtin_modules(
                        project_dir,
                        &resolved,
                        aliases,
                        visited,
                        js_chunks,
                        css_chunks,
                    )?;
                    continue;
                }
            }
        }
        body_lines.push(strip_ts_line(line));
    }

    js_chunks.push(body_lines.join("\n"));
    Ok(())
}

/// If the emitted CSS contains Tailwind directives and a local `tailwindcss` CLI exists,
/// compile utility classes in place (re-hashing in production). Silently no-ops otherwise.
fn maybe_compile_tailwind_css(
    project_dir: &Path,
    assets_dir: &Path,
    css_name: &str,
    production: bool,
) -> Option<String> {
    let css_path = assets_dir.join(css_name);
    let content = std::fs::read_to_string(&css_path).ok()?;
    let uses_tailwind = content.contains("@tailwind ")
        || content.contains("@import \"tailwindcss\"")
        || content.contains("@import 'tailwindcss'");
    if !uses_tailwind {
        return None;
    }

    let tw_bin_name = if cfg!(windows) {
        "tailwindcss.cmd"
    } else {
        "tailwindcss"
    };
    let local_tw = project_dir
        .join("node_modules")
        .join(".bin")
        .join(tw_bin_name);
    let tw_bin = if local_tw.is_file() {
        local_tw
    } else {
        which::which("tailwindcss").ok()?
    };

    let tmp_out = assets_dir.join(".tailwind-compiled.css");
    let mut cmd = if cfg!(windows)
        && tw_bin
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    {
        let mut w = std::process::Command::new("cmd");
        w.arg("/C").arg(&tw_bin);
        w
    } else {
        std::process::Command::new(&tw_bin)
    };
    cmd.current_dir(project_dir)
        .arg("-i")
        .arg(&css_path)
        .arg("-o")
        .arg(&tmp_out);
    if production {
        cmd.arg("--minify");
    }

    let ok = cmd.output().is_ok_and(|o| o.status.success());
    if !ok || !tmp_out.is_file() {
        let _ = std::fs::remove_file(&tmp_out);
        return None;
    }

    let compiled = std::fs::read(&tmp_out).ok()?;
    let _ = std::fs::remove_file(&tmp_out);
    if production {
        let hash = short_sha256(&compiled);
        let new_name = format!("main-{hash}.css");
        let _ = std::fs::remove_file(&css_path);
        std::fs::write(assets_dir.join(&new_name), &compiled).ok()?;
        Some(new_name)
    } else {
        std::fs::write(&css_path, &compiled).ok()?;
        Some(css_name.to_string())
    }
}

/// Precompress static web assets into sibling `.gz` files for zero-overhead serving.
pub fn precompress_gzip_assets(out_dir: &Path) -> Result<usize> {
    let mut count = 0usize;
    precompress_walk(out_dir, &mut count)?;
    Ok(count)
}

fn is_compressible_asset(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some(
            "html"
                | "htm"
                | "js"
                | "mjs"
                | "css"
                | "svg"
                | "json"
                | "xml"
                | "txt"
                | "wasm"
                | "map"
                | "ico"
        )
    )
}

fn precompress_walk(dir: &Path, count: &mut usize) -> Result<()> {
    let entries = std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            precompress_walk(&path, count)?;
        } else if ft.is_file() && is_compressible_asset(&path) {
            let raw = std::fs::read(&path)
                .with_context(|| format!("read {} for gzip", path.display()))?;
            if raw.is_empty() {
                continue;
            }
            let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
            encoder.write_all(&raw)?;
            let compressed = encoder.finish()?;
            let mut gz_os = path.as_os_str().to_os_string();
            gz_os.push(".gz");
            std::fs::write(PathBuf::from(gz_os), &compressed)
                .with_context(|| format!("write {}.gz", path.display()))?;
            *count += 1;
        }
    }
    Ok(())
}

fn parse_import_specifier(trimmed: &str) -> Option<String> {
    if !trimmed.starts_with("import ") {
        return None;
    }
    let quote_pos = trimmed.rfind('"').or_else(|| trimmed.rfind('\''))?;
    let quote_char = trimmed.as_bytes()[quote_pos] as char;
    let before = &trimmed[..quote_pos];
    let start_pos = before.rfind(quote_char)?;
    Some(before[start_pos + 1..].to_string())
}

fn resolve_local_module(base: &Path) -> Option<PathBuf> {
    if base.is_file() {
        return Some(base.to_path_buf());
    }
    for ext in ["tsx", "ts", "jsx", "js", "css", "mts", "mjs"] {
        let with_ext = base.with_extension(ext);
        if with_ext.is_file() {
            return Some(with_ext);
        }
    }
    if base.is_dir() {
        for idx in ["index.tsx", "index.ts", "index.jsx", "index.js"] {
            let candidate = base.join(idx);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Lightweight TypeScript/ESM line transform for the zero-node built-in fallback.
fn strip_ts_line(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.starts_with("interface ") || trimmed.starts_with("export interface ") {
        return String::new();
    }
    if (trimmed.starts_with("type ") || trimmed.starts_with("export type "))
        && trimmed.contains('=')
        && trimmed.ends_with(';')
    {
        return String::new();
    }
    let mut out = if let Some(rest) = trimmed.strip_prefix("export default ") {
        rest.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("export ") {
        rest.to_string()
    } else {
        line.to_string()
    };

    // Strip simple `const name: Type = ...` / `let name: Type = ...` annotations.
    for kw in ["const ", "let ", "var "] {
        if let Some(pos) = out.find(kw) {
            let after = &out[pos + kw.len()..];
            if let Some(eq_idx) = after.find('=') {
                let lhs = &after[..eq_idx];
                if let Some(colon_idx) = lhs.find(':') {
                    let ident = lhs[..colon_idx].trim();
                    if !ident.is_empty()
                        && ident
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                    {
                        out = format!("{}{kw}{ident} ={}", &out[..pos], &after[eq_idx + 1..]);
                    }
                }
            }
        }
    }
    out
}

fn short_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(8);
    for b in &digest[..4] {
        out.push_str(&format!("{b:02X}"));
    }
    out
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    for entry in std::fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if matches!(
            name.as_ref(),
            ".git" | "node_modules" | "dist" | "target" | ".DS_Store"
        ) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&file_name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            std::fs::create_dir_all(&dst_path)?;
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

// ── Dev / Preview HTTP + SSE + Proxy Server ───────────────────────────────────

/// Reusable native Rust dev engine powering both `hanzo serve` and `hanzo dev --serve`.
/// Handles initial bundling, sub-50ms file watching with CSS-only vs full-reload classification,
/// `/__hanzo_hmr` SSE streaming with build-error overlay, and static/SPA serving.
pub struct NativeDevEngine {
    serve_root: Arc<RwLock<PathBuf>>,
    hmr_tx: broadcast::Sender<HmrEvent>,
    last_error: Arc<RwLock<Option<String>>>,
    bundler: &'static str,
    _stage_dir: Option<tempfile::TempDir>,
    watcher: tokio::task::JoinHandle<()>,
}

impl Drop for NativeDevEngine {
    fn drop(&mut self) {
        self.watcher.abort();
    }
}

impl NativeDevEngine {
    /// Start the native Rust dev engine for a Web SPA or Static project at `root`.
    pub fn start(root: &Path) -> Result<Self> {
        let kind = detect_project(root)?;
        let (hmr_tx, _) = broadcast::channel::<HmrEvent>(32);
        let last_error = Arc::new(RwLock::new(None));

        match &kind {
            ProjectKind::WebSpa { .. } => {
                let mut last_snap = workspace_snapshot(root);
                let stage_parent =
                    tempfile::TempDir::new().context("create dev build staging directory")?;
                let mut build_seq = 0u64;
                let initial_dir = stage_parent.path().join(format!("b{build_seq}"));
                let report = build_project(root, &initial_dir, false)?;

                let serve_root = Arc::new(RwLock::new(initial_dir));
                let watch_root = root.to_path_buf();
                let stage_base = stage_parent.path().to_path_buf();
                let serve_root_clone = Arc::clone(&serve_root);
                let hmr_tx_clone = hmr_tx.clone();
                let last_error_clone = Arc::clone(&last_error);

                let watcher = tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(DEV_WATCH_POLL_INTERVAL).await;
                        let next_snap = workspace_snapshot(&watch_root);
                        if let Some(kind_event) = classify_change(&last_snap, &next_snap) {
                            last_snap = next_snap;
                            build_seq += 1;
                            let next_dir = stage_base.join(format!("b{build_seq}"));
                            let root_for_build = watch_root.clone();
                            let dir_for_build = next_dir.clone();
                            let built = tokio::task::spawn_blocking(move || {
                                build_project(&root_for_build, &dir_for_build, false)
                            })
                            .await;
                            match built {
                                Ok(Ok(_)) => {
                                    let prev = {
                                        let mut guard = serve_root_clone.write().await;
                                        std::mem::replace(&mut *guard, next_dir)
                                    };
                                    let _ = std::fs::remove_dir_all(prev);
                                    let had_err = last_error_clone.write().await.take().is_some();
                                    let ev = if had_err {
                                        HmrEvent::Reload
                                    } else {
                                        kind_event
                                    };
                                    let label = match &ev {
                                        HmrEvent::Css => "CSS hot-swap",
                                        _ => "live reload",
                                    };
                                    let _ = hmr_tx_clone.send(ev);
                                    eprintln!("{} Rebuilt & pushed {label}", "↻".cyan());
                                }
                                Ok(Err(err)) => {
                                    let _ = std::fs::remove_dir_all(&next_dir);
                                    let msg = format!("{err:#}");
                                    *last_error_clone.write().await = Some(msg.clone());
                                    let _ = hmr_tx_clone.send(HmrEvent::Error(msg));
                                    eprintln!("{} Rebuild error: {err:#}", "!".red().bold());
                                }
                                Err(err) => {
                                    let msg = format!("rebuild task panicked: {err}");
                                    *last_error_clone.write().await = Some(msg.clone());
                                    let _ = hmr_tx_clone.send(HmrEvent::Error(msg));
                                }
                            }
                        }
                    }
                });

                Ok(Self {
                    serve_root,
                    hmr_tx,
                    last_error,
                    bundler: report.bundler,
                    _stage_dir: Some(stage_parent),
                    watcher,
                })
            }
            ProjectKind::Static => {
                let mut last_snap = workspace_snapshot(root);
                let serve_root = Arc::new(RwLock::new(root.to_path_buf()));
                let watch_root = root.to_path_buf();
                let hmr_tx_clone = hmr_tx.clone();
                let watcher = tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(DEV_WATCH_POLL_INTERVAL).await;
                        let next_snap = workspace_snapshot(&watch_root);
                        if let Some(ev) = classify_change(&last_snap, &next_snap) {
                            last_snap = next_snap;
                            let label = match &ev {
                                HmrEvent::Css => "CSS hot-swap",
                                _ => "live reload",
                            };
                            let _ = hmr_tx_clone.send(ev);
                            eprintln!("{} Static file updated — pushed {label}", "↻".cyan());
                        }
                    }
                });

                Ok(Self {
                    serve_root,
                    hmr_tx,
                    last_error,
                    bundler: "static",
                    _stage_dir: None,
                    watcher,
                })
            }
            ProjectKind::GoZip => {
                bail!(
                    "`{}` is a Go hanzo.ai/zip service; run `hanzo serve` directly for Go live-reload",
                    root.display()
                )
            }
        }
    }

    pub fn bundler(&self) -> &'static str {
        self.bundler
    }

    #[cfg(test)]
    pub fn subscribe_hmr(&self) -> broadcast::Receiver<HmrEvent> {
        self.hmr_tx.subscribe()
    }

    /// Stream `/__hanzo_hmr` SSE events (`css`, `reload`, `error:<msg>`) on `stream`.
    pub async fn handle_sse(&self, stream: &mut TokioStream) -> Result<()> {
        stream_hmr_sse(stream, &self.hmr_tx, &self.last_error).await
    }

    /// Serve built assets, static files, and SPA history fallback (`/* -> index.html`).
    pub async fn handle_static(
        &self,
        stream: &mut TokioStream,
        raw_path: &str,
        method: &str,
        accept_encoding: Option<&str>,
    ) -> Result<()> {
        let root = self.serve_root.read().await.clone();
        serve_static_or_spa(stream, &root, raw_path, method, true, accept_encoding).await
    }
}

#[derive(Clone)]
struct ServeState {
    serve_root: Arc<RwLock<PathBuf>>,
    upstream_api: String,
    dev_mode: bool,
    hmr_tx: Option<broadcast::Sender<HmrEvent>>,
    last_error: Arc<RwLock<Option<String>>>,
    client: reqwest::Client,
}

fn build_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .context("initialize upstream proxy HTTP client")
}

async fn serve_web_spa_dev(root: &Path, host: &str, port: u16, upstream: &str) -> Result<()> {
    let started = std::time::Instant::now();
    let engine = NativeDevEngine::start(root)?;
    println!(
        "{} Bundled {} with {} ({} ms)",
        "✓".green().bold(),
        root.display(),
        engine.bundler().cyan(),
        started.elapsed().as_millis()
    );

    serve_http(
        ServeState {
            serve_root: Arc::clone(&engine.serve_root),
            upstream_api: upstream.to_string(),
            dev_mode: true,
            hmr_tx: Some(engine.hmr_tx.clone()),
            last_error: Arc::clone(&engine.last_error),
            client: build_http_client()?,
        },
        host,
        port,
        "dev (SPA)",
        upstream,
    )
    .await
}

async fn serve_static_dev(root: &Path, host: &str, port: u16, upstream: &str) -> Result<()> {
    let engine = NativeDevEngine::start(root)?;

    serve_http(
        ServeState {
            serve_root: Arc::clone(&engine.serve_root),
            upstream_api: upstream.to_string(),
            dev_mode: true,
            hmr_tx: Some(engine.hmr_tx.clone()),
            last_error: Arc::clone(&engine.last_error),
            client: build_http_client()?,
        },
        host,
        port,
        "dev (static)",
        upstream,
    )
    .await
}

async fn serve_go_zip(root: &Path, host: &str, port: u16) -> Result<()> {
    let base = format!("http://{host}:{port}");
    println!(
        "{} {} ({})",
        "Hanzo Serve".bold().cyan(),
        "Go hanzo.ai/zip".bold(),
        root.display()
    );
    println!("  • Server:   {}", base.bold().green());
    println!("  • Docs:     {base}/docs  ({base}/docs/llms.txt)");
    println!("  • OpenAPI:  {base}/.well-known/openapi.json");
    println!("  • MCP:      {base}/mcp");

    let addr = format!("{host}:{port}");
    let mut last_sig = go_workspace_signature(root);
    loop {
        let mut child = tokio::process::Command::new("go")
            .current_dir(root)
            .arg("run")
            .arg(".")
            .env("PORT", port.to_string())
            .env("ADDR", &addr)
            .spawn()
            .context("spawn `go run .` for hanzo.ai/zip service")?;

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    let _ = child.kill().await;
                    return Ok(());
                }
                status = child.wait() => {
                    let st = status?;
                    if !st.success() {
                        eprintln!("{} `go run .` exited ({st}); waiting for .go change...", "!".yellow());
                    }
                    while go_workspace_signature(root) == last_sig {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => return Ok(()),
                            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                        }
                    }
                    last_sig = go_workspace_signature(root);
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(300)) => {
                    let next_sig = go_workspace_signature(root);
                    if next_sig != last_sig {
                        last_sig = next_sig;
                        eprintln!("{} Go source changed — restarting `go run .`...", "↻".cyan());
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        break;
                    }
                }
            }
        }
    }
}

async fn serve_http(
    state: ServeState,
    host: &str,
    port: u16,
    mode_label: &str,
    upstream: &str,
) -> Result<()> {
    let listener = TcpListener::bind((host, port))
        .await
        .with_context(|| format!("bind local server on {host}:{port}"))?;
    let local_addr = listener.local_addr()?;
    println!(
        "{} [{}] listening on {}",
        "Hanzo Serve".bold().cyan(),
        mode_label,
        format!("http://{local_addr}").bold().green()
    );
    println!("  • API proxy (/v1, /mcp, /api) → {}", upstream.cyan());
    if state.dev_mode {
        println!("  • Live reload SSE             → {HMR_ENDPOINT}");
    }

    serve_listener(listener, state).await
}

async fn serve_listener(listener: TcpListener, state: ServeState) -> Result<()> {
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let conn_state = state.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, conn_state).await;
                });
            }
        }
    }
}

async fn stream_hmr_sse(
    stream: &mut TokioStream,
    tx: &broadcast::Sender<HmrEvent>,
    last_error: &Arc<RwLock<Option<String>>>,
) -> Result<()> {
    let mut rx = tx.subscribe();
    let head = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream\r\n",
        "Cache-Control: no-cache\r\n",
        "Connection: keep-alive\r\n",
        "Access-Control-Allow-Origin: *\r\n\r\n",
        ": connected\n\n"
    );
    stream.write_all(head.as_bytes()).await?;
    if let Some(err_msg) = last_error.read().await.clone() {
        let frame = HmrEvent::Error(err_msg).to_sse_frame();
        stream.write_all(frame.as_bytes()).await?;
    }
    stream.flush().await?;
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(ev) => {
                        let frame = ev.to_sse_frame();
                        if stream.write_all(frame.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = stream.write_all(HmrEvent::Reload.to_sse_frame().as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(15)) => {
                if stream.write_all(b": keepalive\n\n").await.is_err() {
                    break;
                }
            }
        }
    }
    Ok(())
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TokioStream) -> Result<Option<ParsedRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            bail!("HTTP request header exceeds 64 KiB");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF reading HTTP headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end]).context("invalid UTF-8 in HTTP head")?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow!("empty request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP request target"))?
        .to_string();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let k = name.trim().to_string();
            let v = val.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        body.extend_from_slice(&buf[body_start..]);
    }
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    if body.len() > content_length {
        body.truncate(content_length);
    }

    Ok(Some(ParsedRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn handle_connection(mut stream: TokioStream, state: ServeState) -> Result<()> {
    let Some(req) = read_http_request(&mut stream).await? else {
        return Ok(());
    };

    let path = req.target.split('?').next().unwrap_or("/");

    // 1. Live-reload SSE endpoint in dev mode.
    if state.dev_mode && path == HMR_ENDPOINT {
        if let Some(tx) = &state.hmr_tx {
            return stream_hmr_sse(&mut stream, tx, &state.last_error).await;
        }
    }

    // 2. Upstream API / MCP reverse proxy (`/v1/*`, `/mcp`, `/api/*`).
    if is_proxy_path(path) {
        return proxy_to_upstream(&mut stream, &state, &req).await;
    }

    // 3. Static asset & SPA history fallback (`/* -> index.html`).
    let accept_encoding = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
        .map(|(_, v)| v.as_str());
    let root = state.serve_root.read().await.clone();
    serve_static_or_spa(
        &mut stream,
        &root,
        path,
        &req.method,
        state.dev_mode,
        accept_encoding,
    )
    .await
}

async fn proxy_to_upstream(
    stream: &mut TokioStream,
    state: &ServeState,
    req: &ParsedRequest,
) -> Result<()> {
    let url = format!("{}{}", state.upstream_api, req.target);
    let method = reqwest::Method::from_bytes(req.method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut builder = state.client.request(method, &url);

    for (k, v) in &req.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding" | "accept-encoding"
        ) {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    if !req.body.is_empty() {
        builder = builder.body(req.body.clone());
    }

    match builder.send().await {
        Ok(resp) => {
            let status = resp.status();
            let status_code = status.as_u16();
            let reason = status.canonical_reason().unwrap_or("OK");
            let mut resp_headers = Vec::new();
            for (name, value) in resp.headers() {
                let lower = name.as_str().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "connection" | "transfer-encoding" | "content-encoding" | "content-length"
                ) {
                    continue;
                }
                if let Ok(v_str) = value.to_str() {
                    resp_headers.push((name.as_str().to_string(), v_str.to_string()));
                }
            }
            let body = resp.bytes().await.unwrap_or_default();
            write_http_response(
                stream,
                status_code,
                reason,
                &resp_headers,
                if req.method == "HEAD" { &[] } else { &body },
                Some(body.len()),
            )
            .await
        }
        Err(err) => {
            let payload = serde_json::json!({
                "error": "upstream_unreachable",
                "upstream": state.upstream_api,
                "message": err.to_string(),
            })
            .to_string();
            write_http_response(
                stream,
                502,
                "Bad Gateway",
                &[(
                    "Content-Type".to_string(),
                    "application/json; charset=utf-8".to_string(),
                )],
                payload.as_bytes(),
                None,
            )
            .await
        }
    }
}

fn accepts_gzip(header: &str) -> bool {
    header.split(',').any(|enc| {
        enc.trim()
            .split(';')
            .next()
            .unwrap_or("")
            .eq_ignore_ascii_case("gzip")
    })
}

async fn serve_static_or_spa(
    stream: &mut TokioStream,
    root: &Path,
    raw_path: &str,
    method: &str,
    dev_mode: bool,
    accept_encoding: Option<&str>,
) -> Result<()> {
    if method != "GET" && method != "HEAD" {
        return write_http_response(
            stream,
            405,
            "Method Not Allowed",
            &[(
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            b"Method Not Allowed",
            None,
        )
        .await;
    }

    let Some(clean_rel) = sanitize_rel_path(raw_path) else {
        return write_http_response(
            stream,
            400,
            "Bad Request",
            &[(
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            b"Bad Request",
            None,
        )
        .await;
    };

    let candidate = if clean_rel.as_os_str().is_empty() {
        root.join("index.html")
    } else {
        let direct = root.join(&clean_rel);
        if direct.is_dir() {
            direct.join("index.html")
        } else {
            direct
        }
    };

    let (target_file, is_immutable_asset) = if candidate.is_file() {
        let immutable = !dev_mode && raw_path.starts_with("/assets/");
        (Some(candidate), immutable)
    } else if should_spa_fallback(raw_path) && root.join("index.html").is_file() {
        (Some(root.join("index.html")), false)
    } else {
        (None, false)
    };

    let Some(file_path) = target_file else {
        return write_http_response(
            stream,
            404,
            "Not Found",
            &[(
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            b"Not Found",
            None,
        )
        .await;
    };

    let mime = content_type_for(&file_path);
    let cache = if is_immutable_asset {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    // Serve precompressed sibling `.gz` directly in production/preview when client supports gzip.
    if !dev_mode && accept_encoding.is_some_and(accepts_gzip) {
        let mut gz_os = file_path.as_os_str().to_os_string();
        gz_os.push(".gz");
        let gz_path = PathBuf::from(gz_os);
        if gz_path.is_file() {
            if let Ok(gz_bytes) = std::fs::read(&gz_path) {
                let headers = vec![
                    ("Content-Type".to_string(), mime.to_string()),
                    ("Cache-Control".to_string(), cache.to_string()),
                    ("Content-Encoding".to_string(), "gzip".to_string()),
                    ("Vary".to_string(), "Accept-Encoding".to_string()),
                ];
                let total_len = gz_bytes.len();
                return write_http_response(
                    stream,
                    200,
                    "OK",
                    &headers,
                    if method == "HEAD" { &[] } else { &gz_bytes },
                    Some(total_len),
                )
                .await;
            }
        }
    }

    let mut bytes = std::fs::read(&file_path)
        .with_context(|| format!("read served file {}", file_path.display()))?;

    // Static dev mode serves from the source directory directly, so inject HMR on the fly.
    if dev_mode
        && mime.starts_with("text/html")
        && !std::str::from_utf8(&bytes)
            .map(|s| s.contains("data-hanzo-hmr"))
            .unwrap_or(true)
    {
        if let Ok(html_str) = std::str::from_utf8(&bytes) {
            bytes = rewrite_index_html(html_str, None, None, &[], true).into_bytes();
        }
    }

    let headers = vec![
        ("Content-Type".to_string(), mime.to_string()),
        ("Cache-Control".to_string(), cache.to_string()),
    ];
    let total_len = bytes.len();
    write_http_response(
        stream,
        200,
        "OK",
        &headers,
        if method == "HEAD" { &[] } else { &bytes },
        Some(total_len),
    )
    .await
}

fn sanitize_rel_path(raw_path: &str) -> Option<PathBuf> {
    let trimmed = raw_path.trim_start_matches('/');
    let mut out = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') || seg.contains('\\') {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}

fn should_spa_fallback(raw_path: &str) -> bool {
    if raw_path.starts_with("/assets/") {
        return false;
    }
    match Path::new(raw_path).extension().and_then(|e| e.to_str()) {
        None => true,
        Some(ext) => ext.eq_ignore_ascii_case("html"),
    }
}

fn content_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") | Some("map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn write_http_response(
    stream: &mut TokioStream,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
    explicit_len: Option<usize>,
) -> Result<()> {
    let len = explicit_len.unwrap_or(body.len());
    let mut head =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {len}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

// ── File Watcher Signatures ───────────────────────────────────────────────────

/// Dual-channel workspace snapshot separating stylesheet changes from code/HTML/config changes
/// so CSS-only edits hot-swap `<link rel="stylesheet">` without losing browser state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
    pub css_sig: u64,
    pub code_sig: u64,
}

/// Classify a workspace change into CSS-only hot-swap (`HmrEvent::Css`) or full reload (`HmrEvent::Reload`).
pub fn classify_change(prev: &WorkspaceSnapshot, next: &WorkspaceSnapshot) -> Option<HmrEvent> {
    if prev == next {
        None
    } else if prev.code_sig == next.code_sig && prev.css_sig != next.css_sig {
        Some(HmrEvent::Css)
    } else {
        Some(HmrEvent::Reload)
    }
}

pub fn workspace_snapshot(root: &Path) -> WorkspaceSnapshot {
    let mut css_hasher = Sha256::new();
    let mut code_hasher = Sha256::new();

    for top_file in [
        "index.html",
        "tsconfig.json",
        "tsconfig.app.json",
        ".env",
        ".env.local",
        ".env.development",
        ".env.development.local",
        ".env.production",
        ".env.production.local",
    ] {
        hash_file_meta(&root.join(top_file), &mut code_hasher);
    }

    // Also pick up root-level stylesheets & scripts for static projects without `src/`.
    if let Ok(entries) = std::fs::read_dir(root) {
        let mut root_files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        root_files.sort();
        for p in root_files {
            if !p.is_file() {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            match ext.as_deref() {
                Some("css") => hash_file_meta(&p, &mut css_hasher),
                Some("js" | "mjs" | "htm") => hash_file_meta(&p, &mut code_hasher),
                _ => {}
            }
        }
    }

    for sub in ["src", "public"] {
        let dir = root.join(sub);
        if dir.is_dir() {
            hash_dir_split_meta(&dir, &mut css_hasher, &mut code_hasher);
        }
    }

    let css_digest = css_hasher.finalize();
    let code_digest = code_hasher.finalize();
    WorkspaceSnapshot {
        css_sig: u64::from_le_bytes(css_digest[..8].try_into().unwrap_or([0; 8])),
        code_sig: u64::from_le_bytes(code_digest[..8].try_into().unwrap_or([0; 8])),
    }
}

fn hash_dir_split_meta(dir: &Path, css_hasher: &mut Sha256, code_hasher: &mut Sha256) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(
            name,
            ".git" | "node_modules" | "dist" | "target" | ".next" | "vendor" | ".hanzo"
        ) {
            continue;
        }
        if p.is_dir() {
            hash_dir_split_meta(&p, css_hasher, code_hasher);
        } else if p.is_file() {
            let is_css = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("css"));
            if is_css {
                hash_file_meta(&p, css_hasher);
            } else {
                hash_file_meta(&p, code_hasher);
            }
        }
    }
}

fn go_workspace_signature(root: &Path) -> u64 {
    let mut hasher = Sha256::new();
    hash_dir_meta(root, &mut hasher, Some(&["go", "mod", "sum"]));
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]))
}

fn hash_dir_meta(dir: &Path, hasher: &mut Sha256, exts: Option<&[&str]>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(
            name,
            ".git" | "node_modules" | "dist" | "target" | ".next" | "vendor"
        ) {
            continue;
        }
        if p.is_dir() {
            hash_dir_meta(&p, hasher, exts);
        } else if p.is_file() {
            if let Some(allowed) = exts {
                let ok = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| allowed.contains(&e));
                if !ok {
                    continue;
                }
            }
            hash_file_meta(&p, hasher);
        }
    }
}

fn hash_file_meta(path: &Path, hasher: &mut Sha256) {
    if let Ok(meta) = std::fs::metadata(path) {
        hasher.update(path.to_string_lossy().as_bytes());
        hasher.update(meta.len().to_le_bytes());
        if let Ok(modified) = meta.modified() {
            if let Ok(dur) = modified.duration_since(SystemTime::UNIX_EPOCH) {
                hasher.update(dur.as_nanos().to_le_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use flate2::read::GzDecoder;
    use std::io::Read;

    #[test]
    fn detects_web_spa_go_zip_and_static_projects() {
        let spa = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(spa.path().join("src")).unwrap();
        std::fs::write(
            spa.path().join("index.html"),
            r#"<!doctype html><html><body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body></html>"#,
        )
        .unwrap();
        std::fs::write(spa.path().join("src/main.tsx"), "console.log('ok')\n").unwrap();
        assert_eq!(
            detect_project(spa.path()).unwrap(),
            ProjectKind::WebSpa {
                entry: PathBuf::from("src/main.tsx")
            }
        );

        let go_zip = tempfile::tempdir().unwrap();
        std::fs::write(
            go_zip.path().join("go.mod"),
            "module example.com/demo\n\ngo 1.26.3\n\nrequire hanzo.ai/zip v0.5.1\n",
        )
        .unwrap();
        assert_eq!(detect_project(go_zip.path()).unwrap(), ProjectKind::GoZip);

        let static_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            static_dir.path().join("index.html"),
            "<!doctype html><h1>Hello</h1>",
        )
        .unwrap();
        assert_eq!(
            detect_project(static_dir.path()).unwrap(),
            ProjectKind::Static
        );
    }

    #[test]
    fn rewrites_index_html_with_assets_modulepreload_and_hmr() {
        let src = r#"<!doctype html>
<html>
  <head>
    <title>Test</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>"#;

        let dev_html = rewrite_index_html(src, Some("main.js"), Some("main.css"), &[], true);
        assert!(dev_html.contains("/assets/main.js"));
        assert!(dev_html.contains("/assets/main.css"));
        assert!(!dev_html.contains("/src/main.tsx"));
        assert!(dev_html.contains("/__hanzo_hmr"));
        assert!(dev_html.contains("HANZO BUILD ERROR"));

        let preloads = vec!["main-ABCD.js".to_string(), "chunk-EF01.js".to_string()];
        let prod_html = rewrite_index_html(
            src,
            Some("main-ABCD.js"),
            Some("main-1234.css"),
            &preloads,
            false,
        );
        assert!(prod_html.contains("/assets/main-ABCD.js"));
        assert!(prod_html.contains("/assets/main-1234.css"));
        assert!(prod_html
            .contains(r#"<link rel="modulepreload" crossorigin href="/assets/main-ABCD.js" />"#));
        assert!(prod_html
            .contains(r#"<link rel="modulepreload" crossorigin href="/assets/chunk-EF01.js" />"#));
        assert!(!prod_html.contains("/__hanzo_hmr"));
    }

    #[test]
    fn classifies_css_hot_swap_vs_full_reload_and_formats_sse_error_overlay() {
        let proj = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(proj.path().join("src")).unwrap();
        std::fs::write(
            proj.path().join("index.html"),
            "<!doctype html><script type=\"module\" src=\"/src/main.tsx\"></script>",
        )
        .unwrap();
        std::fs::write(proj.path().join("src/theme.css"), "body { color: #fff; }\n").unwrap();
        std::fs::write(proj.path().join("src/main.tsx"), "console.log('v1');\n").unwrap();

        let s0 = workspace_snapshot(proj.path());
        assert_eq!(classify_change(&s0, &s0), None);

        // CSS-only edit -> HmrEvent::Css
        std::fs::write(
            proj.path().join("src/theme.css"),
            "body { color: #fafafa; background: #000000; }\n",
        )
        .unwrap();
        let s1 = workspace_snapshot(proj.path());
        assert_eq!(classify_change(&s0, &s1), Some(HmrEvent::Css));
        assert_eq!(HmrEvent::Css.to_sse_frame(), "data: css\n\n");

        // JS/TS edit -> HmrEvent::Reload
        std::fs::write(
            proj.path().join("src/main.tsx"),
            "console.log('v2 updated');\n",
        )
        .unwrap();
        let s2 = workspace_snapshot(proj.path());
        assert_eq!(classify_change(&s1, &s2), Some(HmrEvent::Reload));
        assert_eq!(HmrEvent::Reload.to_sse_frame(), "data: reload\n\n");

        // Multiline build error -> spec-compliant SSE `error:<msg>` event
        let err_frame = HmrEvent::Error("src/App.tsx:4:1\nUnexpected token".into()).to_sse_frame();
        assert_eq!(
            err_frame,
            "data: error:src/App.tsx:4:1\ndata: Unexpected token\n\n"
        );
    }

    #[test]
    fn loads_tsconfig_path_aliases_and_dotenv_defines_safely() {
        let proj = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(proj.path().join("src/components")).unwrap();
        std::fs::write(
            proj.path().join("tsconfig.json"),
            r#"{
              // JSONC comment
              "references": [{ "path": "./tsconfig.app.json" }],
              "compilerOptions": {
                "paths": {
                  "@/*": ["./src/*"],
                },
              }
            }"#,
        )
        .unwrap();
        std::fs::write(
            proj.path().join("tsconfig.app.json"),
            r#"{
              "compilerOptions": {
                "baseUrl": ".",
                "paths": {
                  "@ui/*": ["src/components/*"]
                }
              }
            }"#,
        )
        .unwrap();
        let aliases = load_tsconfig_aliases(proj.path());
        assert_eq!(aliases.get("@").map(String::as_str), Some("./src"));
        assert_eq!(
            aliases.get("@ui").map(String::as_str),
            Some("./src/components")
        );
        assert_eq!(aliases.get("~").map(String::as_str), Some("./src"));

        std::fs::write(
            proj.path().join(".env"),
            "VITE_APP_TITLE=\"Hanzo One\"\nHANZO_PUBLIC_REGION=us-west\nHANZO_API_KEY=must-not-leak\nVITE_SECRET_TOKEN=nope\n",
        )
        .unwrap();
        std::fs::write(
            proj.path().join(".env.production"),
            "VITE_APP_TITLE=Hanzo One Prod\n",
        )
        .unwrap();
        let defs = load_env_defines(proj.path(), true);
        assert_eq!(
            defs.get("VITE_APP_TITLE").map(String::as_str),
            Some("Hanzo One Prod")
        );
        assert_eq!(
            defs.get("HANZO_PUBLIC_REGION").map(String::as_str),
            Some("us-west")
        );
        assert!(!defs.contains_key("HANZO_API_KEY"));
        assert!(!defs.contains_key("VITE_SECRET_TOKEN"));
    }

    #[test]
    fn routes_proxy_paths_without_matching_spa_routes() {
        assert!(is_proxy_path("/v1"));
        assert!(is_proxy_path("/v1/social/posts"));
        assert!(is_proxy_path("/mcp"));
        assert!(is_proxy_path("/api/health"));

        assert!(!is_proxy_path("/"));
        assert!(!is_proxy_path("/velocity"));
        assert!(!is_proxy_path("/compose"));
        assert!(!is_proxy_path("/assets/main-1234.js"));
        assert!(!is_proxy_path("/mcp-guide"));
    }

    #[test]
    fn builds_spa_project_with_modulepreload_aliases_env_and_gzip_assets() {
        let proj = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(proj.path().join("src")).unwrap();
        std::fs::create_dir_all(proj.path().join("public")).unwrap();
        std::fs::write(proj.path().join("public/robots.txt"), "User-agent: *\n").unwrap();
        std::fs::write(
            proj.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            proj.path().join(".env"),
            "VITE_BRAND_TAG=hanzo-native-serve\n",
        )
        .unwrap();
        std::fs::write(
            proj.path().join("index.html"),
            r#"<!doctype html><html><head><title>Hermetic</title></head><body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body></html>"#,
        )
        .unwrap();
        std::fs::write(
            proj.path().join("src/theme.css"),
            "body { background: #000; color: #fff; }\n",
        )
        .unwrap();
        std::fs::write(
            proj.path().join("src/shared.ts"),
            "export const sharedBanner: string = 'shared-chunk-marker-' + 'X'.repeat(32);\n",
        )
        .unwrap();
        std::fs::write(
            proj.path().join("src/lazy.ts"),
            "import { sharedBanner } from '@/shared';\nexport const loadLazy = () => sharedBanner + ':lazy';\n",
        )
        .unwrap();
        std::fs::write(
            proj.path().join("src/util.ts"),
            "export interface Msg { text: string }\nexport const label: string = 'hanzo-serve-ok';\n",
        )
        .unwrap();
        std::fs::write(
            proj.path().join("src/main.tsx"),
            "import './theme.css';\nimport { label } from '@/util';\nimport { sharedBanner } from '@/shared';\nexport const lazyLoader = () => import('./lazy');\ndocument.body.dataset.ready = label + ':' + sharedBanner + ':' + import.meta.env.VITE_BRAND_TAG;\n",
        )
        .unwrap();

        let out = proj.path().join("dist");
        let report = build_project(proj.path(), &out, true).unwrap();
        assert!(out.join("index.html").is_file());
        assert!(out.join("404.html").is_file());
        assert!(out.join("robots.txt").is_file());

        let js_name = report.js_bundle.expect("emits JS bundle");
        let css_name = report.css_bundle.expect("emits CSS bundle");
        let js_path = out.join("assets").join(&js_name);
        let css_path = out.join("assets").join(&css_name);
        assert!(js_path.is_file());
        assert!(css_path.is_file());
        assert!(js_name.contains('-'), "expected content hash in {js_name}");
        assert!(
            css_name.contains('-'),
            "expected content hash in {css_name}"
        );

        let built_html = std::fs::read_to_string(out.join("index.html")).unwrap();
        assert!(built_html.contains(&format!("/assets/{js_name}")));
        assert!(built_html.contains(&format!("/assets/{css_name}")));
        assert!(!built_html.contains("/src/main.tsx"));
        assert!(
            built_html.contains(r#"<link rel="modulepreload" crossorigin href="/assets/"#),
            "expected modulepreload link in {built_html}"
        );
        assert!(!report.preload_chunks.is_empty());
        if report.bundler == "bun" {
            assert!(
                report.preload_chunks.len() >= 2,
                "expected split shared chunk in preload_chunks: {:?}",
                report.preload_chunks
            );
            for chunk in &report.preload_chunks {
                assert!(
                    built_html.contains(&format!(
                        r#"<link rel="modulepreload" crossorigin href="/assets/{chunk}" />"#
                    )),
                    "missing modulepreload for {chunk} in {built_html}"
                );
            }
        }

        // Verify `.env` build-time define made it into the JS bundle.
        let built_js = std::fs::read_to_string(&js_path).unwrap();
        assert!(
            built_js.contains("hanzo-native-serve"),
            "expected VITE_BRAND_TAG in built JS: {built_js}"
        );

        // Verify precompressed `.gz` assets exist and decompress to exact original bytes.
        assert!(report.precompressed_files >= 3);
        for orig in [out.join("index.html"), js_path, css_path] {
            let mut gz_os = orig.as_os_str().to_os_string();
            gz_os.push(".gz");
            let gz_path = PathBuf::from(gz_os);
            assert!(gz_path.is_file(), "missing {}", gz_path.display());
            let mut decoded = Vec::new();
            GzDecoder::new(std::fs::File::open(&gz_path).unwrap())
                .read_to_end(&mut decoded)
                .unwrap();
            assert_eq!(decoded, std::fs::read(&orig).unwrap());
        }
    }

    #[tokio::test]
    async fn serves_spa_fallback_gzip_assets_and_proxies_v1_to_upstream() {
        // Spin up a tiny mock `/v1` upstream server.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    if let Ok(Some(req)) = read_http_request(&mut sock).await {
                        let auth = req
                            .headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default();
                        let body = serde_json::json!({
                            "target": req.target,
                            "auth": auth,
                        })
                        .to_string();
                        let _ = write_http_response(
                            &mut sock,
                            200,
                            "OK",
                            &[("Content-Type".to_string(), "application/json".to_string())],
                            body.as_bytes(),
                            None,
                        )
                        .await;
                    }
                });
            }
        });

        let dist = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dist.path().join("assets")).unwrap();
        std::fs::write(
            dist.path().join("index.html"),
            "<!doctype html><title>SPA</title>",
        )
        .unwrap();
        std::fs::write(dist.path().join("assets/app.js"), "console.log(1);").unwrap();
        precompress_gzip_assets(dist.path()).unwrap();

        let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_addr = app_listener.local_addr().unwrap();
        let state = ServeState {
            serve_root: Arc::new(RwLock::new(dist.path().to_path_buf())),
            upstream_api: format!("http://{upstream_addr}"),
            dev_mode: false,
            hmr_tx: None,
            last_error: Arc::new(RwLock::new(None)),
            client: build_http_client().unwrap(),
        };
        tokio::spawn(async move {
            let _ = serve_listener(app_listener, state).await;
        });

        let client = reqwest::Client::new();
        // SPA client route falls back to index.html.
        let spa_res = client
            .get(format!("http://{app_addr}/compose"))
            .send()
            .await
            .unwrap();
        assert_eq!(spa_res.status(), 200);
        assert!(spa_res.text().await.unwrap().contains("<title>SPA</title>"));

        // Missing `/assets/*` returns 404 rather than HTML.
        let miss_res = client
            .get(format!("http://{app_addr}/assets/missing.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(miss_res.status(), 404);

        // Precompressed `.gz` asset is served directly when client sends `Accept-Encoding: gzip`.
        let mut gz_sock = TokioStream::connect(app_addr).await.unwrap();
        gz_sock
            .write_all(
                b"GET /assets/app.js HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n",
            )
            .await
            .unwrap();
        let mut gz_raw = Vec::new();
        gz_sock.read_to_end(&mut gz_raw).await.unwrap();
        let split = find_subslice(&gz_raw, b"\r\n\r\n").unwrap();
        let gz_head = std::str::from_utf8(&gz_raw[..split]).unwrap();
        assert!(gz_head.contains("Content-Encoding: gzip"), "{gz_head}");
        assert!(gz_head.contains("Vary: Accept-Encoding"), "{gz_head}");
        let mut decoded_js = String::new();
        GzDecoder::new(&gz_raw[split + 4..])
            .read_to_string(&mut decoded_js)
            .unwrap();
        assert_eq!(decoded_js, "console.log(1);");

        // `/v1/*` proxies to upstream preserving Authorization and query string.
        let api_res = client
            .get(format!(
                "http://{app_addr}/v1/social/posts?status=published"
            ))
            .header("Authorization", "Bearer tok_123")
            .send()
            .await
            .unwrap();
        assert_eq!(api_res.status(), 200);
        let json: serde_json::Value = api_res.json().await.unwrap();
        assert_eq!(json["target"], "/v1/social/posts?status=published");
        assert_eq!(json["auth"], "Bearer tok_123");
    }

    #[tokio::test]
    async fn native_hmr_sse_pushes_css_and_error_overlay_events() {
        let (hmr_tx, _) = broadcast::channel::<HmrEvent>(16);
        let last_error = Arc::new(RwLock::new(Some(
            "src/App.tsx:1:1 syntax error".to_string(),
        )));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = ServeState {
            serve_root: Arc::new(RwLock::new(PathBuf::from("."))),
            upstream_api: "http://127.0.0.1:1".to_string(),
            dev_mode: true,
            hmr_tx: Some(hmr_tx.clone()),
            last_error: Arc::clone(&last_error),
            client: build_http_client().unwrap(),
        };
        tokio::spawn(async move {
            let _ = serve_listener(listener, state).await;
        });

        let mut sock = TokioStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /__hanzo_hmr HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        // Read initial headers + persisted error event (may arrive across multiple TCP chunks).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !String::from_utf8_lossy(&received)
            .contains("data: error:src/App.tsx:1:1 syntax error\n\n")
        {
            let n = tokio::time::timeout_at(deadline, sock.read(&mut buf))
                .await
                .expect("timed out waiting for error SSE frame")
                .unwrap();
            assert!(n > 0, "SSE stream closed before error frame");
            received.extend_from_slice(&buf[..n]);
        }

        // Clear error and push a CSS hot-swap event.
        *last_error.write().await = None;
        hmr_tx.send(HmrEvent::Css).unwrap();
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !String::from_utf8_lossy(&received).contains("data: css\n\n") {
            let n = tokio::time::timeout_at(deadline2, sock.read(&mut buf))
                .await
                .expect("timed out waiting for css SSE frame")
                .unwrap();
            assert!(n > 0, "SSE stream closed before css frame");
            received.extend_from_slice(&buf[..n]);
        }

        let text = String::from_utf8_lossy(&received);
        assert!(text.contains("Content-Type: text/event-stream"), "{text}");
        assert!(
            text.contains("data: error:src/App.tsx:1:1 syntax error\n\n"),
            "{text}"
        );
        assert!(text.contains("data: css\n\n"), "{text}");
    }

    #[tokio::test]
    async fn native_dev_engine_watches_css_hot_swap_code_reload_and_error_recovery() {
        let proj = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(proj.path().join("src")).unwrap();
        let index_html = r#"<!doctype html><html><head><title>Watch</title></head><body><script type="module" src="/src/main.tsx"></script></body></html>"#;
        std::fs::write(proj.path().join("index.html"), index_html).unwrap();
        std::fs::write(proj.path().join("src/app.css"), "body { color: #fff; }\n").unwrap();
        std::fs::write(
            proj.path().join("src/main.tsx"),
            "import './app.css';\nconsole.log('v1');\n",
        )
        .unwrap();

        let engine = NativeDevEngine::start(proj.path()).unwrap();
        let mut rx = engine.subscribe_hmr();

        // 1. CSS-only edit triggers `HmrEvent::Css` without full reload.
        std::fs::write(
            proj.path().join("src/app.css"),
            "body { color: #fafafa; background: #000000; }\n",
        )
        .unwrap();
        let ev1 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timed out waiting for CSS HMR event")
            .unwrap();
        assert_eq!(ev1, HmrEvent::Css);

        // 2. JS/TS edit triggers `HmrEvent::Reload`.
        std::fs::write(
            proj.path().join("src/main.tsx"),
            "import './app.css';\nconsole.log('v2-reloaded');\n",
        )
        .unwrap();
        let ev2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timed out waiting for Reload HMR event")
            .unwrap();
        assert_eq!(ev2, HmrEvent::Reload);

        // 3. Broken build triggers `HmrEvent::Error(...)`, and fixing it emits `HmrEvent::Reload`.
        if engine.bundler() == "bun" {
            std::fs::write(proj.path().join("src/main.tsx"), "const = ;;;;\n").unwrap();
        } else {
            std::fs::remove_file(proj.path().join("index.html")).unwrap();
        }
        let ev3 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timed out waiting for Error HMR event")
            .unwrap();
        assert!(
            matches!(ev3, HmrEvent::Error(_)),
            "expected Error, got {ev3:?}"
        );

        std::fs::write(proj.path().join("index.html"), index_html).unwrap();
        std::fs::write(
            proj.path().join("src/main.tsx"),
            "import './app.css';\nconsole.log('v3-recovered');\n",
        )
        .unwrap();
        let ev4 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timed out waiting for recovery Reload event")
            .unwrap();
        assert_eq!(ev4, HmrEvent::Reload);
    }

    #[test]
    fn bun_build_command_constructs_expected_flags_for_dev_and_prod() {
        let mut defines = BTreeMap::new();
        defines.insert("VITE_API".to_string(), "https://api.hanzo.ai".to_string());
        let project = Path::new("/tmp/demo");
        let entry = Path::new("src/main.tsx");
        let assets = Path::new("/tmp/demo/dist/assets");
        let meta = Path::new("/tmp/demo/dist/.hanzo-meta.json");

        let prod_cmd = build_bun_command(
            Path::new("/usr/local/bin/bun"),
            &BunBuildOptions {
                project_dir: project,
                entry,
                assets_dir: assets,
                meta_path: meta,
                production: true,
                splitting: true,
                env_defines: &defines,
            },
        );
        let prod_args: Vec<String> = prod_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(prod_cmd.get_program(), Path::new("/usr/local/bin/bun"));
        assert_eq!(prod_args[0], "build");
        assert_eq!(prod_args[1], "src/main.tsx");
        assert!(prod_args.contains(&"--target=browser".to_string()));
        assert!(prod_args.contains(&"--format=esm".to_string()));
        assert!(prod_args.contains(&"--sourcemap=linked".to_string()));
        assert!(prod_args.contains(&"--splitting".to_string()));
        assert!(prod_args.contains(&"--minify".to_string()));
        assert!(prod_args.contains(&"--entry-naming=[name]-[hash].[ext]".to_string()));
        assert!(prod_args.contains(&"--metafile=/tmp/demo/dist/.hanzo-meta.json".to_string()));
        assert!(prod_args.contains(&"import.meta.env.VITE_API=\"https://api.hanzo.ai\"".to_string()));

        let dev_cmd = build_bun_command(
            Path::new("bun"),
            &BunBuildOptions {
                project_dir: project,
                entry,
                assets_dir: assets,
                meta_path: meta,
                production: false,
                splitting: false,
                env_defines: &defines,
            },
        );
        let dev_args: Vec<String> = dev_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(dev_args.contains(&"--entry-naming=[name].[ext]".to_string()));
        assert!(!dev_args.contains(&"--splitting".to_string()));
        assert!(!dev_args.contains(&"--minify".to_string()));
        assert!(dev_args.contains(&"import.meta.env.DEV=true".to_string()));
    }

    #[test]
    fn cli_grammar_parses_serve_dev_build_and_preview() {
        let cmd = crate::commands::product::augment(crate::Cli::command());
        for argv in [
            vec!["hanzo", "serve"],
            vec!["hanzo", "serve", "--port", "3300", "./app"],
            vec![
                "hanzo",
                "serve",
                "--cloud",
                "--domain",
                "app.hanzo.ai",
                "--entrypoint",
                "bun run start",
            ],
            vec!["hanzo", "cloud", "serve", "--port", "3300"],
            vec![
                "hanzo",
                "cloud",
                "serve",
                "--port",
                "3300",
                "--api",
                "https://api.hanzo.ai",
                "./app",
            ],
            vec!["hanzo", "cloud", "serve", "build"],
            vec!["hanzo", "cloud", "serve", "build", "./app", "--out", "dist"],
            vec!["hanzo", "cloud", "serve", "preview", "--port", "3300"],
        ] {
            cmd.clone()
                .try_get_matches_from(&argv)
                .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }
    }
}
