//! `hanzo upgrade [tool…]`: every Hanzo tool to its current release, and the
//! coding agents `hanzo` runs.
//!
//! Hanzo's own tools (`hanzo`, `dev`, `mcp`, `zt`) are native binaries (`hanzo-gen`
//! is compiled directly into `hanzo`, and `dev` is the terminal interface it opens), and
//! hanzo.sh is the one implementation of fetching one: platform, asset name,
//! checksum, second name. Upgrading is running it again, into the directory this
//! `hanzo` lives in, so the build that answers `hanzo` is the build that was
//! upgraded. Windows has no `sh`, so there `hanzo` reads the same tool table out
//! of hanzo.sh and does what it does for each: the release asset
//! `<binary>-windows-amd64.tar.gz`, checked against its `.sha256`, unpacked,
//! and swapped in beside the running binary.
//!
//! An agent upgrades the way its own file says ([`Upgrade`]): one that ships on
//! npm (`gemini`, `qwen`, `opencode`, …) is installed under `~/.hanzo`, its
//! binary in `~/.hanzo/bin`, where `hanzo --<agent>` runs it first; one with an
//! updater of its own (`claude update`, `goose update`, …) runs that; one
//! installed with `uv tool install` (Aider, OpenHands) is upgraded by uv.
//!
//! With no tool named, everything Hanzo's is upgraded, and so is every agent
//! already installed: an npm agent under `~/.hanzo`, a self-updating one
//! anywhere, a uv one where uv installed it. Naming an agent installs it when
//! it ships on npm.

use anyhow::{bail, Context, Result};
use colored::Colorize;
use std::path::{Path, PathBuf};

use hanzo_gen::agents::{self, Agent, Upgrade};
use hanzo_gen::backend::BackendKind;
use hanzo_gen::Root;

/// Hanzo's native tools, as hanzo.sh names them (`hanzo-gen` is embedded in `hanzo`).
pub const NATIVE: &[&str] = &["hanzo", "dev", "mcp", "zt", "node", "cloud"];

/// The installer script served directly from hanzo.sh, avoiding reliance on
/// root-path Accept-header negotiation.
const INSTALLER_SCRIPT: &str = "https://hanzo.sh/install.sh";

/// The installer, served at the root of hanzo.sh.
const INSTALLER: &str = "https://hanzo.sh";

const INSTALLER_RETRY_DELAYS: [std::time::Duration; 2] = [
    std::time::Duration::from_millis(500),
    std::time::Duration::from_millis(1500),
];

fn is_transient_installer_error(err: &reqwest::Error) -> bool {
    if err.is_connect() || err.is_timeout() || err.is_request() || err.is_body() {
        return true;
    }
    matches!(
        err.status().map(|s| s.as_u16()),
        Some(408 | 429 | 500 | 502 | 503 | 504 | 520..=524)
    )
}

/// Fetch the POSIX installer script from the first URL that answers with a `#!`
/// script. Trying `/install.sh` before `/` avoids breaking when the edge serves
/// the HTML landing page at `/` without Accept-header negotiation. Retries
/// transient 5xx/429/network errors with backoff before giving up.
async fn fetch_installer(client: &reqwest::Client, urls: &[&str]) -> Result<String> {
    fetch_installer_with_delays(client, urls, &INSTALLER_RETRY_DELAYS).await
}

async fn fetch_installer_with_delays(
    client: &reqwest::Client,
    urls: &[&str],
    retry_delays: &[std::time::Duration],
) -> Result<String> {
    let mut last_err: Option<anyhow::Error> = None;
    let mut saw_non_installer = false;
    for url in urls {
        for attempt in 0..=retry_delays.len() {
            match client
                .get(*url)
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
            {
                Ok(resp) => {
                    let body = resp
                        .text()
                        .await
                        .with_context(|| format!("reading the installer from {url}"))?;
                    if body.starts_with("#!") {
                        return Ok(body);
                    }
                    saw_non_installer = true;
                    break;
                }
                Err(err) => {
                    let retryable = is_transient_installer_error(&err);
                    last_err = Some(
                        anyhow::Error::from(err)
                            .context(format!("fetching the installer from {url}")),
                    );
                    if retryable && attempt < retry_delays.len() {
                        if !retry_delays[attempt].is_zero() {
                            tokio::time::sleep(retry_delays[attempt]).await;
                        }
                        continue;
                    }
                    break;
                }
            }
        }
    }
    if saw_non_installer {
        bail!("hanzo.sh did not answer with an installer");
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("hanzo.sh did not answer with an installer")))
}

/// An agent `hanzo upgrade` can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool {
    pub name: &'static str,
    pub title: &'static str,
    pub programs: &'static [&'static str],
    pub upgrade: Upgrade,
}

impl From<&'static Agent> for Tool {
    fn from(a: &'static Agent) -> Tool {
        Tool {
            name: a.name,
            title: a.title,
            programs: a.programs,
            upgrade: a.upgrade,
        }
    }
}

/// Claude Code, Codex and Open Interpreter have backends of their own rather than
/// agent files; each updates itself.
const BACKENDS: &[Tool] = &[
    Tool {
        name: "claude",
        title: "Claude Code",
        programs: &["claude"],
        upgrade: Upgrade::Own(&["update"]),
    },
    Tool {
        name: "codex",
        title: "Codex",
        programs: &["codex"],
        upgrade: Upgrade::Own(&["update"]),
    },
    Tool {
        name: "interpreter",
        title: "Open Interpreter",
        programs: &["interpreter"],
        upgrade: Upgrade::Own(&["update"]),
    },
];

/// Every agent `hanzo upgrade` knows, in the order help lists them.
fn tools() -> impl Iterator<Item = Tool> {
    BACKENDS
        .iter()
        .copied()
        .chain(agents::AGENTS.iter().map(Tool::from))
}

/// The agent a spelling names, by the same resolver `hanzo --<agent>` uses.
fn named(n: &str) -> Option<Tool> {
    let backend = |name: &str| BACKENDS.iter().copied().find(|t| t.name == name);
    match BackendKind::parse(n).ok()? {
        BackendKind::Dev => None,
        BackendKind::Claude => backend("claude"),
        BackendKind::Codex => backend("codex"),
        BackendKind::Interpreter => backend("interpreter"),
        BackendKind::Tool(a) => Some(Tool::from(a)),
    }
}

/// What one invocation asks for: native tools for hanzo.sh, agents by their own way.
#[derive(Debug, PartialEq)]
pub struct Plan {
    pub native: Vec<String>,
    pub tools: Vec<Tool>,
}

/// Sort the named tools; with none named, every native tool and every agent
/// already installed.
pub fn plan(names: &[String], installed: impl Fn(&Tool) -> bool) -> Result<Plan> {
    if names.is_empty() {
        return Ok(Plan {
            native: NATIVE.iter().map(|s| s.to_string()).collect(),
            tools: tools().filter(|t| installed(t)).collect(),
        });
    }
    let mut p = Plan {
        native: Vec::new(),
        tools: Vec::new(),
    };
    for n in names {
        let n = n.trim().to_ascii_lowercase();
        let native = match n.as_str() {
            "hanzo-dev" => Some("dev"),
            "hanzo-mcp" => Some("mcp"),
            "hanzo-zt" | "hanzozt" | "hanzo-zet" => Some("zt"),
            "hanzod" | "hanzo-node" => Some("node"),
            "hanzo-cloud" => Some("cloud"),
            "hanzo-cli" | "cli" => Some("hanzo"),
            other => NATIVE.iter().copied().find(|t| *t == other),
        };
        if let Some(t) = native {
            p.native.push(t.to_string());
        } else if let Some(t) = named(&n) {
            p.tools.push(t);
        } else if matches!(n.as_str(), "gen" | "hanzo-gen") {
            bail!(
                "`{n}` is built into hanzo — run `hanzo upgrade hanzo` (or `hanzo upgrade` for all tools)"
            );
        } else if matches!(n.as_str(), "engine" | "hanzo-engine") {
            bail!(
                "`{n}` is built into hanzod — run `hanzo upgrade node` (or `hanzo upgrade` for all tools)"
            );
        } else {
            let mut known: Vec<&str> = NATIVE.to_vec();
            known.extend(tools().map(|t| t.name));
            bail!("no tool named `{n}` (upgradable: {})", known.join(", "));
        }
    }
    Ok(p)
}

/// Whether `t` is installed the way it upgrades: an npm agent under `~/.hanzo/bin`,
/// a self-updating one anywhere, a uv one in uv's tool directory.
fn installed(root: &Root, t: &Tool) -> bool {
    match t.upgrade {
        Upgrade::Npm(_) => t
            .programs
            .iter()
            .any(|b| agents::prefix(root).join("bin").join(b).is_file()),
        Upgrade::Own(_) => agents::find_program(root, t.programs).is_some(),
        Upgrade::Uv(_) => agents::find_program(root, t.programs).is_some_and(|p| by_uv(&p)),
    }
}

/// Whether a binary is one `uv tool install` placed: a link into uv's tool directory.
fn by_uv(bin: &Path) -> bool {
    bin.canonicalize().is_ok_and(|p| {
        p.components()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|w| w[0].as_os_str() == "uv" && w[1].as_os_str() == "tools")
    })
}

/// The directory this binary lives in, which is where its siblings are upgraded.
fn here() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("finding this binary")?;
    let exe = exe.canonicalize().unwrap_or(exe);
    Ok(exe
        .parent()
        .context("this binary has no directory")?
        .to_path_buf())
}

/// Where the releases are.
const RELEASES: &str = "https://github.com";

/// One of Hanzo's native tools, as hanzo.sh's table names it.
#[derive(Debug, PartialEq)]
struct Native {
    name: String,
    repo: String,
    binary: String,
    alias: String,
}

/// The tool table out of hanzo.sh itself — supports both legacy 4-column
/// (`name:repo:binary:alias`) and current 5/6-column (`name:display:repo:binary:alias[:signer]`) rows.
fn table(script: &str) -> Vec<Native> {
    let Some(start) = script.find("TOOLS='") else {
        return Vec::new();
    };
    let body = &script[start + 7..];
    let body = &body[..body.find('\'').unwrap_or(body.len())];
    body.lines()
        .filter_map(|row| {
            let cols: Vec<&str> = row.trim().split(':').collect();
            if cols.len() < 3 {
                return None;
            }
            let (name, repo, binary, alias) = if cols[1].contains('/') {
                (
                    cols[0],
                    cols[1],
                    cols[2],
                    cols.get(3).copied().unwrap_or(""),
                )
            } else if cols.len() >= 4 && cols[2].contains('/') {
                (
                    cols[0],
                    cols[2],
                    cols[3],
                    cols.get(4).copied().unwrap_or(""),
                )
            } else {
                return None;
            };
            (!name.is_empty() && repo.contains('/') && !binary.is_empty()).then(|| Native {
                name: name.into(),
                repo: repo.into(),
                binary: binary.into(),
                alias: alias.into(),
            })
        })
        .collect()
}

/// Split `native` by hanzo.sh's table: the names it ships, then the ones it
/// does not. The installer dies on a name it lacks, so one stale name must not
/// take the rest down with it. A table that cannot be read is its own error:
/// reporting every name as missing would blame the tools for a changed installer.
fn shipped(native: &[String], tools: &[Native]) -> Result<(Vec<String>, Vec<String>)> {
    if tools.is_empty() {
        bail!("could not read the tool table out of hanzo.sh");
    }
    Ok(native
        .iter()
        .cloned()
        .partition(|n| tools.iter().any(|t| &t.name == n)))
}

/// Unavailable / built-in tools listed in hanzo.sh's `unavailable_rows()` block
/// as `name|reason` lines (e.g. `engine|the engine is built into hanzod; install hanzod`).
fn unavailable(script: &str) -> Vec<(String, String)> {
    let Some(start) = script.find("unavailable_rows()") else {
        return Vec::new();
    };
    let rest = &script[start..];
    let Some(heredoc) = rest.find("<<'ROWS'").or_else(|| rest.find("<<ROWS")) else {
        return Vec::new();
    };
    let after_marker = &rest[heredoc..];
    let Some(nl) = after_marker.find('\n') else {
        return Vec::new();
    };
    let body = &after_marker[nl + 1..];
    let mut rows = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed == "ROWS" {
            break;
        }
        if let Some((name, reason)) = trimmed.split_once('|') {
            let name = name.trim();
            let reason = reason.trim();
            if !name.is_empty() && !reason.is_empty() {
                rows.push((name.to_string(), reason.to_string()));
            }
        }
    }
    rows
}

/// Partition requested native tool names into `(installable, skipped)` using the
/// tool table and unavailable list parsed from `hanzo.sh`. Built-in / unavailable
/// tools (such as `engine`, which is built into `hanzod`) are skipped with their
/// reason instead of aborting the rest of `hanzo upgrade`.
fn partition_native(
    requested: &[String],
    available: &[Native],
    unavail: &[(String, String)],
) -> (Vec<String>, Vec<(String, String)>) {
    if available.is_empty() && unavail.is_empty() {
        return (requested.to_vec(), Vec::new());
    }
    let mut installable = Vec::new();
    let mut skipped = Vec::new();
    for name in requested {
        let in_table = available.iter().any(|t| {
            t.name == *name || t.binary == *name || (!t.alias.is_empty() && t.alias == *name)
        });
        if in_table {
            installable.push(name.clone());
        } else if let Some((_, reason)) = unavail.iter().find(|(n, _)| n == name) {
            skipped.push((name.clone(), reason.clone()));
        } else if name == "engine" {
            skipped.push((
                name.clone(),
                "the engine is built into hanzod; install hanzod".into(),
            ));
        } else if !available.is_empty() {
            skipped.push((
                name.clone(),
                "not published as a standalone binary in hanzo.sh".into(),
            ));
        } else {
            installable.push(name.clone());
        }
    }
    (installable, skipped)
}

/// The version a binary says it is.
async fn version_of(bin: &Path) -> Option<String> {
    let mut tries = 0;
    let out = loop {
        match tokio::process::Command::new(bin)
            .arg("--version")
            .output()
            .await
        {
            // Just written, and a child forked meanwhile still holds it open.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            out => break out.ok()?,
        }
    };
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(|w| w.trim_start_matches('v'))
        .find(|w| triple(w).is_some())
        .map(str::to_string)
}

/// Whether `release` may replace an installed `hanzo`: `None` when there is none,
/// `Some(None)` when it will not say its version. Refuses unless both versions
/// are read and the release is no older, or `allow` overrides.
fn may_replace(
    installed: Option<Option<String>>,
    release: Option<String>,
    allow: bool,
) -> Result<()> {
    const OVERRIDE: &str = "set HANZO_ALLOW_DOWNGRADE=1 to install it anyway";
    let Some(have) = installed.filter(|_| !allow) else {
        return Ok(());
    };
    let Some(have) = have else {
        bail!("kept the installed hanzo: its version cannot be read; {OVERRIDE}");
    };
    let Some(release) = release else {
        bail!("kept {have}: the version of the release cannot be read; {OVERRIDE}");
    };
    if older(&release, &have) {
        bail!("kept {have}, the newest release (v{release}) is older; {OVERRIDE}");
    }
    Ok(())
}

fn triple(v: &str) -> Option<[u64; 3]> {
    let parts: Vec<u64> = v
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    parts.try_into().ok()
}

/// Whether release `a` is older than `b`. Unreadable versions are not.
fn older(a: &str, b: &str) -> bool {
    matches!((triple(a), triple(b)), (Some(a), Some(b)) if a < b)
}

/// `<binary>-<platform>.tar.gz` from `tool`'s latest release at `base`, checked
/// against its `.sha256` before anything is unpacked, then put into `dir` beside
/// the binary it replaces: a running binary is renamed aside (Windows will not
/// overwrite one, and lets it be renamed), and the new one moved into its name.
async fn fetch(
    client: &reqwest::Client,
    base: &str,
    tool: &Native,
    platform: &str,
    dir: &Path,
) -> Result<PathBuf> {
    use sha2::{Digest, Sha256};
    let asset = format!("{}-{platform}.tar.gz", tool.binary);
    let base_trimmed = base.trim_end_matches('/');
    let latest_url = format!(
        "{base_trimmed}/{}/releases/latest/download/{asset}",
        tool.repo
    );
    let get = |u: String| async move {
        client
            .get(&u)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .with_context(|| format!("downloading {u}"))?
            .bytes()
            .await
            .with_context(|| format!("reading {u}"))
    };
    let sum = get(format!("{latest_url}.sha256")).await?;
    let url = latest_url;
    let want = String::from_utf8_lossy(&sum)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{asset}.sha256 is not a SHA-256 digest");
    }
    let tarball = get(url).await?;
    let got: String = Sha256::digest(&tarball)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if got != want {
        bail!("{asset} does not match its checksum (want {want}, got {got})");
    }
    let exe = if platform.starts_with("windows") {
        format!("{}.exe", tool.binary)
    } else {
        tool.binary.clone()
    };
    let staged = dir.join(format!(".{exe}.new"));
    let mut found = false;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&tarball[..]));
    for entry in archive.entries().context("reading the tarball")? {
        let mut entry = entry.context("reading the tarball")?;
        if entry
            .path()
            .ok()
            .and_then(|p| p.file_name().map(|n| n == exe.as_str()))
            == Some(true)
        {
            entry
                .unpack(&staged)
                .with_context(|| format!("unpacking {exe}"))?;
            found = true;
            break;
        }
    }
    if !found {
        bail!("{asset} holds no {exe}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
    }
    if tool.name == "hanzo" {
        let target = dir.join(&exe);
        let installed = match target.exists() {
            true => Some(version_of(&target).await),
            false => None,
        };
        let allow = std::env::var("HANZO_ALLOW_DOWNGRADE").is_ok_and(|v| v == "1");
        if let Err(e) = may_replace(installed, version_of(&staged).await, allow) {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
    }
    let target = dir.join(&exe);
    let aside = dir.join(format!("{exe}.old"));
    let _ = std::fs::remove_file(&aside);
    if target.exists() {
        std::fs::rename(&target, &aside)
            .with_context(|| format!("moving {} aside", target.display()))?;
    }
    std::fs::rename(&staged, &target)
        .with_context(|| format!("installing {}", target.display()))?;
    // A running binary's old copy cannot be removed on Windows until it exits;
    // the next upgrade removes it.
    let _ = std::fs::remove_file(&aside);
    if !tool.alias.is_empty() && tool.alias != tool.binary {
        let alias_exe = if platform.starts_with("windows") {
            format!("{}.exe", tool.alias)
        } else {
            tool.alias.clone()
        };
        let alias_path = dir.join(&alias_exe);
        let alias_aside = dir.join(format!("{alias_exe}.old"));
        let _ = std::fs::remove_file(&alias_aside);
        if alias_path.exists() {
            let _ = std::fs::rename(&alias_path, &alias_aside);
        }
        let _ = std::fs::copy(&target, &alias_path);
        let _ = std::fs::remove_file(&alias_aside);
    }
    Ok(target)
}

pub async fn run(names: Vec<String>) -> Result<()> {
    let root = Root::need()?;
    let plan = plan(&names, |t| installed(&root, t))?;
    let mut failed = Vec::new();

    if !plan.native.is_empty() {
        let dir = here()?;
        let client = hanzo_client::shared_http_client();
        let script = fetch_installer(&client, &[INSTALLER_SCRIPT, INSTALLER]).await?;
        let tools = table(&script);
        // Built-in / unavailable names are warned about and skipped rather than
        // handed to the installer, so one stale name cannot abort the rest of a
        // bare `hanzo upgrade`. `shipped` below still guards an unreadable table.
        let unavail = unavailable(&script);
        let (installable, skipped) = partition_native(&plan.native, &tools, &unavail);
        for (name, reason) in &skipped {
            crate::warn(&format!("skipping {name}: {reason}"));
        }
        if installable.is_empty() && !names.is_empty() && !skipped.is_empty() {
            for (name, reason) in &skipped {
                failed.push(format!("{name} ({reason})"));
            }
        }
        let (native, missing) = shipped(&installable, &tools)?;
        failed.extend(
            missing
                .iter()
                .map(|n| format!("{n} (not in hanzo.sh's table)")),
        );
        if !native.is_empty() {
            println!(
                "{} {} → {}",
                "upgrading".bold(),
                native.join(", "),
                dir.display()
            );
        }
        if cfg!(windows) {
            let client = hanzo_client::shared_http_client();
            for tool in native
                .iter()
                .filter_map(|n| tools.iter().find(|t| &t.name == n))
            {
                match fetch(&client, RELEASES, tool, "windows-amd64", &dir).await {
                    Ok(bin) => println!("  {} {} → {}", "✓".green(), tool.name, bin.display()),
                    Err(e) => failed.push(format!("{} ({e:#})", tool.name)),
                }
            }
        } else if !native.is_empty() {
            let status = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .arg("hanzo.sh")
                .arg("--dir")
                .arg(&dir)
                .args(&native)
                .status()
                .await
                .context("running the installer with sh")?;
            if !status.success() {
                failed.push(format!("{} ({status})", native.join(", ")));
            }
        }
    }

    let prefix = agents::prefix(&root);
    let mut npm_used = false;
    for t in &plan.tools {
        let ok = match t.upgrade {
            Upgrade::Npm(package) => {
                let npm = hanzo_gen::exe::find("npm")
                    .context("installing an agent needs npm (Node.js 20 or newer)")?;
                npm_used = true;
                println!(
                    "{} {} ({package}) → {}",
                    "upgrading".bold(),
                    t.title,
                    prefix.join("bin").display()
                );
                tokio::process::Command::from(hanzo_gen::exe::command(&npm))
                    .args([
                        "install",
                        "--global",
                        "--no-audit",
                        "--no-fund",
                        "--no-update-notifier",
                        "--loglevel=error",
                        "--prefix",
                    ])
                    .arg(&prefix)
                    .arg(format!("{package}@latest"))
                    .status()
                    .await
                    .with_context(|| format!("running npm for {package}"))?
                    .success()
            }
            Upgrade::Own(args) => match agents::find_program(&root, t.programs) {
                Some(bin) => {
                    println!(
                        "{} {} ({} {})",
                        "upgrading".bold(),
                        t.title,
                        bin.display(),
                        args.join(" ")
                    );
                    tokio::process::Command::from(hanzo_gen::exe::command(&bin))
                        .args(args)
                        .status()
                        .await
                        .with_context(|| format!("running {}", bin.display()))?
                        .success()
                }
                None => {
                    println!("  {} {} is not installed: see https://docs.hanzo.ai/docs/guides/coding for its installer", "✗".red(), t.title);
                    false
                }
            },
            Upgrade::Uv(package) => match hanzo_gen::exe::find("uv") {
                Some(uv) => {
                    println!(
                        "{} {} (uv tool upgrade {package})",
                        "upgrading".bold(),
                        t.title
                    );
                    tokio::process::Command::from(hanzo_gen::exe::command(uv))
                        .args(["tool", "upgrade", package])
                        .status()
                        .await
                        .context("running uv")?
                        .success()
                }
                None => {
                    println!(
                        "  {} {} upgrades with uv, which is not installed",
                        "✗".red(),
                        t.title
                    );
                    false
                }
            },
        };
        match (ok, agents::find_program(&root, t.programs)) {
            (true, Some(bin)) => {
                let v = hanzo_gen::exe::version(
                    &bin.display().to_string(),
                    hanzo_gen::backend::VERSION_WAIT,
                )
                .unwrap_or_else(|| "?".into());
                println!("  {} {} {v}", "✓".green(), t.name);
            }
            _ => failed.push(t.name.to_string()),
        }
    }
    if npm_used
        && std::env::var_os("PATH")
            .is_some_and(|p| !std::env::split_paths(&p).any(|d| d == prefix.join("bin")))
    {
        println!(
            "  {}",
            format!(
                "hanzo runs them from {} without it on PATH; add it to run them directly",
                prefix.join("bin").display()
            )
            .dimmed()
        );
    }

    if !failed.is_empty() {
        bail!("not upgraded: {}", failed.join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn nothing_named_is_everything_hanzo_ships_and_the_agents_installed() {
        let p = plan(&[], |t| t.name == "gemini" || t.name == "claude").unwrap();
        assert_eq!(p.native, names(NATIVE));
        assert!(p.native.iter().any(|n| n == "dev"));
        assert_eq!(
            p.tools.iter().map(|t| t.name).collect::<Vec<_>>(),
            ["claude", "gemini"]
        );
    }

    #[test]
    fn a_named_tool_is_sorted_to_the_way_it_upgrades() {
        let p = plan(
            &names(&[
                "hanzo-mcp",
                "qwen-code",
                "kilocode",
                "claude-code",
                "aider",
                "goose",
                "oi",
            ]),
            |_| false,
        )
        .unwrap();
        assert_eq!(p.native, names(&["mcp"]));
        let got: Vec<(&str, Upgrade)> = p.tools.iter().map(|t| (t.name, t.upgrade)).collect();
        assert_eq!(
            got,
            [
                ("qwen", Upgrade::Npm("@qwen-code/qwen-code")),
                ("kilo", Upgrade::Npm("@kilocode/cli")),
                ("claude", Upgrade::Own(&["update"])),
                ("aider", Upgrade::Uv("aider-chat")),
                ("goose", Upgrade::Own(&["update"])),
                ("interpreter", Upgrade::Own(&["update"])),
            ]
        );
    }

    #[test]
    fn an_unknown_name_is_refused_with_the_list() {
        let e = plan(&names(&["nope"]), |_| false).unwrap_err().to_string();
        assert!(
            e.contains(
                "upgradable: hanzo, dev, mcp, zt, node, cloud, claude, codex, interpreter, cursor"
            ),
            "{e}"
        );
        // `hanzo-gen` is embedded into `hanzo`, and `hanzo-engine` into `hanzod`.
        for n in ["gen", "hanzo-gen"] {
            let err = plan(&names(&[n]), |_| false).unwrap_err().to_string();
            assert!(err.contains("hanzo upgrade hanzo"), "{n}: {err}");
        }
        for n in ["engine", "hanzo-engine"] {
            let err = plan(&names(&[n]), |_| false).unwrap_err().to_string();
            assert!(err.contains("hanzo upgrade node"), "{n}: {err}");
        }
    }

    #[test]
    fn dev_is_upgraded_beside_hanzo_by_either_name() {
        assert_eq!(
            plan(&names(&["hanzo", "hanzo-dev"]), |_| false)
                .unwrap()
                .native,
            names(&["hanzo", "dev"])
        );
    }

    #[test]
    fn prefixed_product_names_upgrade_their_native_binaries() {
        let p = plan(&names(&["hanzo-mcp", "hanzo-zet"]), |_| false).unwrap();
        assert_eq!(p.native, names(&["mcp", "zt"]));
        assert!(p.tools.is_empty());
    }

    #[test]
    fn every_agent_can_be_named() {
        for t in tools() {
            assert_eq!(plan(&names(&[t.name]), |_| false).unwrap().tools, [t]);
        }
    }

    #[test]
    fn the_tool_table_is_read_out_of_hanzo_sh() {
        let script = "#!/bin/sh\nTOOLS='hanzo:Hanzo CLI:hanzoai/cli:hanzo:hanzo-cli\nmcp:hanzoai/mcp:hanzo-mcp:mcp\ngen:hanzo-gen:hanzoai/gen:gen:hanzo-gen\nzt:hanzozt/zt:zt:'\nrest\n";
        let t = table(script);
        assert_eq!(
            t.iter()
                .map(|n| (
                    n.name.as_str(),
                    n.repo.as_str(),
                    n.binary.as_str(),
                    n.alias.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                ("hanzo", "hanzoai/cli", "hanzo", "hanzo-cli"),
                ("mcp", "hanzoai/mcp", "hanzo-mcp", "mcp"),
                ("gen", "hanzoai/gen", "gen", "hanzo-gen"),
                ("zt", "hanzozt/zt", "zt", ""),
            ]
        );
        assert!(table("#!/bin/sh\necho no table\n").is_empty());
    }

    /// The rows of hanzo.sh's `TOOLS` table, as the live installer serves them.
    const LIVE_TABLE: &str = "#!/bin/sh\nTOOLS='hanzo:hanzo:hanzoai/cli:hanzo:hanzo-cli\nnode:hanzod:hanzoai/node:hanzod:hanzo-node\nzt:hanzozt:hanzozt/zt:zt:hanzozt\ngen:hanzo-gen:hanzoai/gen:gen:hanzo-gen\nmcp:hanzo-mcp:hanzoai/mcp:hanzo-mcp:mcp\ncloud:hanzo-cloud:hanzoai/cloud:hanzo-cloud:cloud'\nrest\n";

    /// hanzo.sh has no `dev` row yet: a bare upgrade says so and brings the rest.
    #[test]
    fn a_bare_upgrade_skips_only_what_the_installers_table_lacks() {
        let asked = plan(&[], |_| false).unwrap().native;
        let (installable, skipped) = partition_native(&asked, &table(LIVE_TABLE), &[]);
        assert_eq!(installable, names(&["hanzo", "mcp", "zt", "node", "cloud"]));
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].0, "dev");
    }

    #[test]
    fn names_are_split_by_what_the_installer_ships_in_order() {
        let (shipped, missing) =
            shipped(&names(&["hanzo", "gen", "ghost"]), &table(LIVE_TABLE)).unwrap();
        assert_eq!(shipped, names(&["hanzo", "gen"]));
        assert_eq!(missing, names(&["ghost"]));
    }

    #[test]
    fn a_table_that_cannot_be_read_is_an_error_not_every_name_missing() {
        let e = shipped(&names(&["hanzo"]), &table("#!/bin/sh\n"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("could not read the tool table"), "{e}");
    }

    /// A release server of one asset: the tarball and its `.sha256`, as GitHub serves them.
    async fn serve(files: Vec<(String, Vec<u8>)>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = l.accept().await else {
                    return;
                };
                let files = files.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = c.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
                    let (status, body) = files
                        .iter()
                        .find(|(p, _)| *p == path)
                        .map(|(_, b)| ("200 OK", b.clone()))
                        .unwrap_or(("404 Not Found", Vec::new()));
                    let head = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = c.write_all(head.as_bytes()).await;
                    let _ = c.write_all(&body).await;
                });
            }
        });
        base
    }

    fn tarball(name: &str, body: &[u8]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o755);
        h.set_cksum();
        b.append_data(&mut h, name, body).unwrap();
        b.into_inner().unwrap().finish().unwrap()
    }

    #[tokio::test]
    async fn a_release_asset_is_checked_unpacked_and_swapped_in_beside_the_old_one() {
        use sha2::{Digest, Sha256};
        let tool = Native {
            name: "gen".into(),
            repo: "hanzoai/gen".into(),
            binary: "gen".into(),
            alias: String::new(),
        };
        let tgz = tarball("gen.exe", b"new build");
        let sum: String = Sha256::digest(&tgz)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let path = "/hanzoai/gen/releases/latest/download/gen-windows-amd64.tar.gz";
        let base = serve(vec![
            (path.into(), tgz.clone()),
            (
                format!("{path}.sha256"),
                format!("{sum}  gen-windows-amd64.tar.gz\n").into_bytes(),
            ),
        ])
        .await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("gen.exe"), b"old build").unwrap();
        let client = reqwest::Client::new();
        let bin = fetch(&client, &base, &tool, "windows-amd64", dir.path())
            .await
            .unwrap();
        assert_eq!(bin, dir.path().join("gen.exe"));
        assert_eq!(std::fs::read(&bin).unwrap(), b"new build");
        assert!(!dir.path().join(".gen.exe.new").exists());

        // An asset that does not match its checksum is refused, and nothing is replaced.
        let bad = serve(vec![
            (path.into(), tarball("gen.exe", b"tampered")),
            (format!("{path}.sha256"), format!("{sum}  x\n").into_bytes()),
        ])
        .await;
        let e = fetch(&client, &bad, &tool, "windows-amd64", dir.path())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("does not match its checksum"), "{e}");
        assert_eq!(std::fs::read(&bin).unwrap(), b"new build");
    }

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(older("8.6.1", "8.6.6"));
        assert!(older("8.9.0", "8.10.0"));
        assert!(!older("8.6.6", "8.6.6"));
        assert!(!older("8.6.7", "8.6.6"));
        assert!(!older("unknown", "8.6.6"));
    }

    #[test]
    fn an_installed_hanzo_is_replaced_only_when_the_release_is_no_older() {
        let v = |s: &str| Some(s.to_string());
        assert!(may_replace(None, None, false).is_ok());
        assert!(may_replace(Some(v("8.6.6")), v("8.6.7"), false).is_ok());
        assert!(may_replace(Some(v("8.6.6")), v("8.6.1"), false).is_err());
        assert!(may_replace(Some(None), v("8.6.7"), false).is_err());
        assert!(may_replace(Some(v("8.6.6")), None, false).is_err());
        assert!(may_replace(Some(None), None, true).is_ok());
    }

    /// The Windows path, whole: an installed hanzo that says no version stays.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_installed_hanzo_is_not_replaced() {
        use sha2::{Digest, Sha256};
        let tool = Native {
            name: "hanzo".into(),
            repo: "hanzoai/cli".into(),
            binary: "hanzo".into(),
            alias: String::new(),
        };
        let tgz = tarball("hanzo.exe", b"#!/bin/sh\necho hanzo 9.9.9\n");
        let sum: String = Sha256::digest(&tgz)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let path = "/hanzoai/cli/releases/latest/download/hanzo-windows-amd64.tar.gz";
        let base = serve(vec![
            (path.into(), tgz),
            (format!("{path}.sha256"), sum.into_bytes()),
        ])
        .await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hanzo.exe"), b"not a program").unwrap();
        let e = fetch(&reqwest::Client::new(), &base, &tool, "windows-amd64", dir.path())
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot be read"), "{e}");
        assert_eq!(
            std::fs::read(dir.path().join("hanzo.exe")).unwrap(),
            b"not a program"
        );
    }

    #[test]
    fn a_binary_uv_placed_is_a_link_into_its_tool_directory() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("share/uv/tools/aider-chat/bin");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("aider"), "").unwrap();
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(real.join("aider"), bin.join("aider")).unwrap();
        #[cfg(unix)]
        assert!(by_uv(&bin.join("aider")));
        std::fs::write(bin.join("plain"), "").unwrap();
        assert!(!by_uv(&bin.join("plain")));
    }

    #[test]
    fn bare_upgrade_skips_builtin_engine_and_continues_with_installable_tools() {
        let script = "\
#!/bin/sh
TOOLS='hanzo:hanzo:hanzoai/cli:hanzo:hanzo-cli
dev:dev:hanzoai/codex:dev:hanzo-dev
node:hanzod:hanzoai/node:hanzod:hanzo-node
zt:hanzozt:hanzozt/zt:zt:hanzozt
gen:hanzo-gen:hanzoai/gen:gen:hanzo-gen
mcp:hanzo-mcp:hanzoai/mcp:hanzo-mcp:mcp
cloud:hanzo-cloud:hanzoai/cloud:hanzo-cloud:cloud'

unavailable_rows() {
    cat <<'ROWS'
desktop|no standalone desktop release is published yet
engine|the engine is built into hanzod; install hanzod
bot|source is public at github.com/hanzoai/bot; its current release has no prebuilt binaries
ROWS
}
";
        let avail = table(script);
        let unavail = unavailable(script);
        assert_eq!(unavail.len(), 3);
        assert_eq!(
            unavail[1],
            (
                "engine".into(),
                "the engine is built into hanzod; install hanzod".into()
            )
        );

        // `hanzo-gen` is embedded inside `hanzo`; `dev` is the interface it opens
        // in a terminal, so a bare upgrade brings both.
        let p = plan(&[], |_| false).unwrap();
        assert!(p.native.iter().any(|n| n == "hanzo"), "{:?}", p.native);
        assert!(p.native.iter().any(|n| n == "dev"), "{:?}", p.native);
        let (installable, skipped) = partition_native(&p.native, &avail, &unavail);
        assert_eq!(installable, p.native);
        assert!(skipped.is_empty(), "{skipped:?}");
        let (native, missing) = shipped(&installable, &avail).unwrap();
        assert_eq!(native, p.native);
        assert!(missing.is_empty(), "{missing:?}");

        // An unavailable name requested alongside a real one is warned about and
        // skipped, leaving the installable tool to be upgraded.
        let (installable, skipped) =
            partition_native(&names(&["engine", "hanzo"]), &avail, &unavail);
        assert_eq!(installable, names(&["hanzo"]));
        assert_eq!(
            skipped,
            vec![(
                "engine".into(),
                "the engine is built into hanzod; install hanzod".into()
            )]
        );
    }

    #[tokio::test]
    async fn fetch_installer_skips_html_and_uses_shell_script_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /install.sh ") {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-shellscript\r\nContent-Length: 18\r\nConnection: close\r\n\r\n#!/bin/sh\necho ok\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 21\r\nConnection: close\r\n\r\n<!DOCTYPE html><html>"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = reqwest::Client::new();
        let root = format!("http://{addr}/");
        let script_url = format!("http://{addr}/install.sh");

        // HTML at root is skipped and /install.sh succeeds.
        let got = fetch_installer(&client, &[&root, &script_url])
            .await
            .unwrap();
        assert!(got.starts_with("#!/bin/sh"), "{got}");

        // HTML-only returns the canonical error.
        let err = fetch_installer(&client, &[&root]).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("hanzo.sh did not answer with an installer"),
            "{err}"
        );

        let _ = server.await;
    }

    #[tokio::test]
    async fn fetch_installer_retries_transient_503_before_succeeding() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for attempt in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = if attempt < 2 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\nunavailable"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-shellscript\r\nContent-Length: 18\r\nConnection: close\r\n\r\n#!/bin/sh\necho ok\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/install.sh");
        let got = fetch_installer_with_delays(
            &client,
            &[&url],
            &[std::time::Duration::ZERO, std::time::Duration::ZERO],
        )
        .await
        .unwrap();
        assert!(got.starts_with("#!/bin/sh"), "{got}");
        let _ = server.await;
    }
}
