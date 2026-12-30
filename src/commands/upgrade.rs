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

/// Default Factory-native release channel mirror.
pub const DEFAULT_RELEASE_BASE_URL: &str = "https://hanzo.sh/releases";

/// Canonical native binaries inspected by `hanzo upgrade --check`.
/// Mirrors live `hanzo.sh`'s `TOOLS=` table (`hanzo`, `hanzod`, `zt`, `gen`, `hanzo-mcp`, `hanzo-cloud`).
/// Note: `hanzo-gen` is also compiled into `hanzo` for `plan()`, and explicit `--check dev` is
/// accepted below to match `NATIVE`'s legacy `dev` entry (`hanzoai/codex`).
const AUDIT_TOOLS: &[(&str, &str, &str)] = &[
    // (plan name, repo, binary)
    ("hanzo", "hanzoai/cli", "hanzo"),
    ("node", "hanzoai/node", "hanzod"),
    ("zt", "hanzozt/zt", "zt"),
    ("gen", "hanzoai/gen", "gen"),
    ("mcp", "hanzoai/mcp", "hanzo-mcp"),
    ("cloud", "hanzoai/cloud", "hanzo-cloud"),
];

const METADATA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
#[cfg_attr(not(windows), allow(dead_code))]
const DOWNLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_TARBALL_BYTES: u64 = 512 * 1024 * 1024;
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
const VERSION_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_GITHUB_CANDIDATE_PROBES: usize = 15;
const MAX_GITHUB_RUST_V_PROBES: usize = 5;

/// Options controlling `hanzo upgrade`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub check: bool,
    pub release_url: Option<String>,
    pub force: bool,
    pub allow_downgrade: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReleaseSource {
    Factory,
    GitHub,
}

impl ReleaseSource {
    fn as_str(self) -> &'static str {
        match self {
            ReleaseSource::Factory => "factory",
            ReleaseSource::GitHub => "github",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditStatus {
    UpToDate,
    UpgradeAvailable,
    LocalNewer,
    NotInstalled,
    Unknown,
    Unavailable,
}

impl AuditStatus {
    fn as_str(self) -> &'static str {
        match self {
            AuditStatus::UpToDate => "up-to-date",
            AuditStatus::UpgradeAvailable => "upgrade-available",
            AuditStatus::LocalNewer => "local-newer",
            AuditStatus::NotInstalled => "not-installed",
            AuditStatus::Unknown => "unknown",
            AuditStatus::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditRow {
    tool: String,
    installed: Option<String>,
    latest: Option<String>,
    source: Option<ReleaseSource>,
    status: AuditStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Semver {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: bool,
}

impl Ord for Semver {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch, !self.prerelease).cmp(&(
            other.major,
            other.minor,
            other.patch,
            !other.prerelease,
        ))
    }
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LatestRelease {
    tag: String,
    source: ReleaseSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditTarget {
    repo: String,
    binary: String,
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum FetchOutcome {
    Installed {
        path: PathBuf,
        tag: String,
        source: ReleaseSource,
    },
    UpToDate {
        path: PathBuf,
        tag: String,
        source: ReleaseSource,
    },
    KeptNewer {
        path: PathBuf,
        installed: String,
        published: String,
        source: ReleaseSource,
    },
}

/// Validate and resolve `--release-url` / `HANZO_RELEASE_BASE_URL`.
/// Returns `Ok(None)` when set to `"none"` (skip Factory channel, use GitHub directly).
pub fn resolve_release_url(raw: Option<&str>) -> Result<Option<String>> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Some(DEFAULT_RELEASE_BASE_URL.to_string()));
    };
    if value == "none" {
        return Ok(None);
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) || !value.starts_with("https://")
    {
        bail!("HANZO_RELEASE_BASE_URL / --release-url must start with https:// or be 'none', got '{value}'");
    }
    let parsed = reqwest::Url::parse(value)
        .with_context(|| format!("invalid --release-url '{value}'"))?;
    if parsed.scheme() != "https"
        || !parsed.has_host()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        bail!("HANZO_RELEASE_BASE_URL / --release-url must be a plain https:// base URL without credentials, query, or fragment, got '{value}'");
    }
    Ok(Some(value.trim_end_matches('/').to_string()))
}

fn release_http_client() -> Result<reqwest::Client> {
    hanzo_client::tls_builder()
        .https_only(true)
        .connect_timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("too many redirects");
            }
            if attempt.url().scheme() != "https" {
                return attempt.error("refusing redirect to non-https URL");
            }
            attempt.follow()
        }))
        .build()
        .context("building HTTPS-only release HTTP client")
}

fn is_safe_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !repo.starts_with('/')
        && !repo.ends_with('/')
        && !repo.contains("..")
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_safe_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_strict_num_part(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
}

/// Strictly validate release tags of the form `vX.Y.Z` or `rust-vX.Y.Z` (no prerelease, no traversal).
fn is_strict_stable_tag(tag: &str) -> bool {
    let rest = tag
        .strip_prefix("rust-v")
        .or_else(|| tag.strip_prefix('v'))
        .unwrap_or("");
    if rest.is_empty() {
        return false;
    }
    let mut parts = rest.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(maj), Some(min), Some(pat), None) => {
            is_strict_num_part(maj) && is_strict_num_part(min) && is_strict_num_part(pat)
        }
        _ => false,
    }
}

fn parse_semver_version(raw: &str) -> Option<(String, Semver)> {
    let trimmed = raw
        .trim()
        .trim_start_matches('(')
        .trim_end_matches([',', ';', ':', ')']);
    let normalized = trimmed
        .strip_prefix("rust-v")
        .or_else(|| trimmed.strip_prefix('v'))
        .unwrap_or(trimmed);
    let no_build = normalized.split('+').next()?;
    let (core, prerelease) = match no_build.split_once('-') {
        Some((c, pre)) => {
            if pre.is_empty()
                || !pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return None;
            }
            (c, true)
        }
        None => (no_build, false),
    };
    let mut parts = core.split('.');
    let maj_s = parts.next()?;
    let min_s = parts.next()?;
    let pat_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !is_digits(maj_s) || !is_digits(min_s) || !is_digits(pat_s) {
        return None;
    }
    let semver = Semver {
        major: maj_s.parse().ok()?,
        minor: min_s.parse().ok()?,
        patch: pat_s.parse().ok()?,
        prerelease,
    };
    Some((normalized.to_string(), semver))
}

fn parse_binary_version_output(output: &str) -> Option<(String, Semver)> {
    let line = output.lines().find(|l| !l.trim().is_empty())?;
    line.split_whitespace().find_map(parse_semver_version)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_sha256sums(body: &str, asset: &str) -> Option<String> {
    for line in body.lines() {
        let mut parts = line.split_whitespace();
        let (Some(sum), Some(file)) = (parts.next(), parts.next()) else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let file = file.strip_prefix('*').unwrap_or(file);
        if file == asset && sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(sum.to_ascii_lowercase());
        }
    }
    None
}

fn parse_github_refs_tags(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut tags = Vec::new();
    for segment in text.split(['\0', '\n']) {
        let Some(refname) = segment.split_whitespace().nth(1) else {
            continue;
        };
        let Some(tag) = refname.strip_prefix("refs/tags/") else {
            continue;
        };
        if is_strict_stable_tag(tag) {
            tags.push(tag.to_string());
        }
    }
    tags.sort_by(|a, b| {
        let sa = parse_semver_version(a).map(|(_, v)| v);
        let sb = parse_semver_version(b).map(|(_, v)| v);
        sb.cmp(&sa)
            .then_with(|| b.starts_with("rust-v").cmp(&a.starts_with("rust-v")))
            .then_with(|| a.cmp(b))
    });
    tags.dedup();
    tags
}

fn github_candidate_tags(sorted_tags: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for tag in sorted_tags.iter().take(MAX_GITHUB_CANDIDATE_PROBES) {
        out.push(tag.clone());
    }
    for tag in sorted_tags
        .iter()
        .filter(|t| t.starts_with("rust-v"))
        .take(MAX_GITHUB_RUST_V_PROBES)
    {
        if !out.contains(tag) {
            out.push(tag.clone());
        }
    }
    out
}

fn github_token() -> Option<String> {
    ["HANZO_INSTALL_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
}

fn current_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux-amd64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "x86_64") => Some("darwin-amd64"),
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("windows", "x86_64") => Some("windows-amd64"),
        _ => None,
    }
}

fn exe_filename(binary: &str) -> String {
    if cfg!(windows) {
        format!("{binary}.exe")
    } else {
        binary.to_string()
    }
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

async fn probe_binary_version(path: &Path) -> Option<(String, Semver)> {
    if !is_executable_file(path) {
        return None;
    }
    let mut output = None;
    for attempt in 0..4 {
        let fut = tokio::process::Command::new(path)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output();
        match tokio::time::timeout(VERSION_PROBE_TIMEOUT, fut).await {
            Ok(Ok(o)) => {
                output = Some(o);
                break;
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 3 => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            _ => return None,
        }
    }
    let out = output?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Some(parsed) = parse_binary_version_output(&stdout) {
        return Some(parsed);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    parse_binary_version_output(&stderr)
}

async fn factory_latest_tag(
    client: &reqwest::Client,
    release_base: &str,
    repo: &str,
) -> Option<String> {
    if !is_safe_repo(repo) {
        return None;
    }
    let url = format!("{}/{repo}/latest.txt", release_base.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .timeout(METADATA_TIMEOUT)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let body = resp.text().await.ok()?;
    let tag = body.lines().find(|l| !l.trim().is_empty())?.trim();
    is_strict_stable_tag(tag).then(|| tag.to_string())
}

#[cfg_attr(not(windows), allow(dead_code))]
async fn fetch_factory_asset_sum(
    client: &reqwest::Client,
    release_base: &str,
    repo: &str,
    tag: &str,
    asset: &str,
) -> Option<String> {
    if !is_safe_repo(repo) || !is_strict_stable_tag(tag) || !is_safe_ident(asset) {
        return None;
    }
    let url = format!(
        "{}/{repo}/{tag}/SHA256SUMS",
        release_base.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .timeout(METADATA_TIMEOUT)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let body = resp.text().await.ok()?;
    parse_sha256sums(&body, asset)
}

fn github_release_json_has_asset(json: &serde_json::Value, asset: &str) -> bool {
    let Some(assets) = json.get("assets").and_then(serde_json::Value::as_array) else {
        return false;
    };
    let sum_name = format!("{asset}.sha256");
    let has_asset = assets
        .iter()
        .any(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(asset));
    let has_sum = assets
        .iter()
        .any(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(sum_name.as_str()));
    has_asset && has_sum
}

async fn github_tag_has_asset(
    client: &reqwest::Client,
    github_base: &str,
    repo: &str,
    tag: &str,
    asset: &str,
    token: Option<&str>,
) -> bool {
    let base = github_base.trim_end_matches('/');
    if let Some(tok) = token.filter(|t| !t.is_empty() && base == RELEASES) {
        let api_url = format!("https://api.github.com/repos/{repo}/releases/tags/{tag}");
        if let Ok(resp) = client
            .get(&api_url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "hanzo-cli")
            .bearer_auth(tok)
            .timeout(METADATA_TIMEOUT)
            .send()
            .await
        {
            let status = resp.status();
            if status.is_success() {
                return resp
                    .json::<serde_json::Value>()
                    .await
                    .is_ok_and(|json| github_release_json_has_asset(&json, asset));
            }
            if !matches!(status.as_u16(), 401 | 403) {
                return false;
            }
        } else {
            return false;
        }
    }
    let sum_url = format!("{base}/{repo}/releases/download/{tag}/{asset}.sha256");
    let asset_url = format!("{base}/{repo}/releases/download/{tag}/{asset}");
    let head_ok = |u: String| async move {
        client
            .head(&u)
            .timeout(METADATA_TIMEOUT)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    };
    head_ok(sum_url).await && head_ok(asset_url).await
}

async fn github_latest_tag(
    client: &reqwest::Client,
    github_base: &str,
    repo: &str,
    asset: Option<&str>,
    token: Option<&str>,
) -> Option<String> {
    if !is_safe_repo(repo) {
        return None;
    }
    let base = github_base.trim_end_matches('/');
    let url = format!("{base}/{repo}.git/info/refs?service=git-upload-pack");
    let send_refs = |tok: Option<&str>| {
        let mut req = client.get(&url).timeout(METADATA_TIMEOUT);
        if let Some(t) = tok.filter(|t| !t.is_empty() && base == RELEASES) {
            req = req.basic_auth("x-access-token", Some(t));
        }
        req.send()
    };
    let mut active_token = token;
    let resp = match send_refs(active_token).await.and_then(|r| r.error_for_status()) {
        Ok(r) => r,
        Err(_) if active_token.is_some() && base == RELEASES => {
            active_token = None;
            send_refs(None).await.ok()?.error_for_status().ok()?
        }
        Err(_) => return None,
    };
    let bytes = resp.bytes().await.ok()?;
    let sorted = parse_github_refs_tags(&bytes);
    if sorted.is_empty() {
        return None;
    }
    let Some(asset) = asset else {
        return sorted.into_iter().next();
    };
    for candidate in github_candidate_tags(&sorted) {
        if github_tag_has_asset(client, base, repo, &candidate, asset, active_token).await {
            return Some(candidate);
        }
    }
    None
}

async fn resolve_latest_release(
    client: &reqwest::Client,
    factory_base: Option<&str>,
    github_base: &str,
    repo: &str,
    asset: Option<&str>,
    token: Option<&str>,
) -> Option<LatestRelease> {
    if let Some(base) = factory_base {
        if let Some(tag) = factory_latest_tag(client, base, repo).await {
            return Some(LatestRelease {
                tag,
                source: ReleaseSource::Factory,
            });
        }
    }
    github_latest_tag(client, github_base, repo, asset, token)
        .await
        .map(|tag| LatestRelease {
            tag,
            source: ReleaseSource::GitHub,
        })
}

fn audit_targets(names: &[String]) -> Result<Vec<AuditTarget>> {
    if names.is_empty() {
        return Ok(AUDIT_TOOLS
            .iter()
            .map(|(_, repo, bin)| AuditTarget {
                repo: (*repo).to_string(),
                binary: (*bin).to_string(),
            })
            .collect());
    }
    let mut selected = Vec::new();
    for raw in names {
        let key = raw.trim().to_ascii_lowercase();
        let (repo, bin) = match key.as_str() {
            "hanzo" | "hanzo-cli" | "cli" => ("hanzoai/cli", "hanzo"),
            "node" | "hanzod" | "hanzo-node" => ("hanzoai/node", "hanzod"),
            "zt" | "hanzo-zt" | "hanzozt" | "hanzo-zet" => ("hanzozt/zt", "zt"),
            "gen" | "hanzo-gen" => ("hanzoai/gen", "gen"),
            "mcp" | "hanzo-mcp" => ("hanzoai/mcp", "hanzo-mcp"),
            "cloud" | "hanzo-cloud" => ("hanzoai/cloud", "hanzo-cloud"),
            "dev" | "hanzo-dev" => ("hanzoai/codex", "dev"),
            _ => {
                let mut list: Vec<&str> = AUDIT_TOOLS.iter().map(|(_, _, b)| *b).collect();
                list.push("dev");
                bail!("no native tool named `{key}` (checkable: {})", list.join(", "));
            }
        };
        if !selected.iter().any(|t: &AuditTarget| t.binary == bin) {
            selected.push(AuditTarget {
                repo: repo.to_string(),
                binary: bin.to_string(),
            });
        }
    }
    Ok(selected)
}

fn classify_audit(
    installed_exists: bool,
    installed: Option<&(String, Semver)>,
    latest: Option<&LatestRelease>,
) -> AuditStatus {
    if !installed_exists {
        return AuditStatus::NotInstalled;
    }
    let Some((_, cur)) = installed else {
        return AuditStatus::Unknown;
    };
    let Some(rel) = latest else {
        return AuditStatus::Unavailable;
    };
    let Some((_, pub_v)) = parse_semver_version(&rel.tag) else {
        return AuditStatus::Unavailable;
    };
    match cur.cmp(&pub_v) {
        std::cmp::Ordering::Equal => AuditStatus::UpToDate,
        std::cmp::Ordering::Less => AuditStatus::UpgradeAvailable,
        std::cmp::Ordering::Greater => AuditStatus::LocalNewer,
    }
}

async fn audit_dir(
    client: &reqwest::Client,
    dir: &Path,
    targets: &[AuditTarget],
    factory_base: Option<&str>,
    github_base: &str,
    platform: Option<&str>,
    token: Option<&str>,
) -> Vec<AuditRow> {
    let mut set = tokio::task::JoinSet::new();
    for (idx, target) in targets.iter().cloned().enumerate() {
        let client = client.clone();
        let dir = dir.to_path_buf();
        let factory_base = factory_base.map(str::to_string);
        let github_base = github_base.to_string();
        let platform = platform.map(str::to_string);
        let token = token.map(str::to_string);
        set.spawn(async move {
            let bin_path = dir.join(exe_filename(&target.binary));
            let exists = is_executable_file(&bin_path);
            let installed = if exists {
                probe_binary_version(&bin_path).await
            } else {
                None
            };
            let asset = platform
                .as_deref()
                .map(|p| format!("{}-{p}.tar.gz", target.binary));
            let latest = resolve_latest_release(
                &client,
                factory_base.as_deref(),
                &github_base,
                &target.repo,
                asset.as_deref(),
                token.as_deref(),
            )
            .await;
            let status = classify_audit(exists, installed.as_ref(), latest.as_ref());
            (
                idx,
                AuditRow {
                    tool: target.binary,
                    installed: installed.map(|(v, _)| v),
                    latest: latest.as_ref().map(|r| r.tag.clone()),
                    source: latest.as_ref().map(|r| r.source),
                    status,
                },
            )
        });
    }
    let mut slots: Vec<Option<AuditRow>> = vec![None; targets.len()];
    while let Some(res) = set.join_next().await {
        match res {
            Ok((idx, row)) => {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(row);
                }
            }
            Err(err) => {
                crate::warn(&format!("upgrade check task failed: {err}"));
            }
        }
    }
    targets
        .iter()
        .zip(slots)
        .map(|(target, slot)| {
            slot.unwrap_or_else(|| AuditRow {
                tool: target.binary.clone(),
                installed: None,
                latest: None,
                source: None,
                status: AuditStatus::Unavailable,
            })
        })
        .collect()
}

fn format_audit_table(rows: &[AuditRow]) -> String {
    let w_tool = rows
        .iter()
        .map(|r| r.tool.len())
        .max()
        .unwrap_or(0)
        .max("TOOL".len());
    let w_inst = rows
        .iter()
        .map(|r| r.installed.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(0)
        .max("INSTALLED".len());
    let w_lat = rows
        .iter()
        .map(|r| r.latest.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(0)
        .max("LATEST".len());
    let w_src = rows
        .iter()
        .map(|r| r.source.map_or("-", ReleaseSource::as_str).len())
        .max()
        .unwrap_or(0)
        .max("SOURCE".len());

    let mut out = String::new();
    out.push_str(&format!(
        "{:<w_tool$}  {:<w_inst$}  {:<w_lat$}  {:<w_src$}  STATUS\n",
        "TOOL", "INSTALLED", "LATEST", "SOURCE"
    ));
    for row in rows {
        let inst = row.installed.as_deref().unwrap_or("-");
        let lat = row.latest.as_deref().unwrap_or("-");
        let src = row.source.map_or("-", ReleaseSource::as_str);
        let status_raw = row.status.as_str();
        let status_colored = match row.status {
            AuditStatus::UpToDate => status_raw.green().to_string(),
            AuditStatus::UpgradeAvailable => status_raw.yellow().to_string(),
            AuditStatus::LocalNewer => status_raw.cyan().to_string(),
            AuditStatus::NotInstalled | AuditStatus::Unknown => status_raw.dimmed().to_string(),
            AuditStatus::Unavailable => status_raw.red().to_string(),
        };
        out.push_str(&format!(
            "{:<w_tool$}  {:<w_inst$}  {:<w_lat$}  {:<w_src$}  {}\n",
            row.tool, inst, lat, src, status_colored
        ));
    }
    out
}

fn installer_args(
    script: &str,
    dir: &Path,
    native: &[String],
    release_url: &str,
    force: bool,
    allow_downgrade: bool,
) -> Vec<std::ffi::OsString> {
    let mut args = Vec::with_capacity(native.len() + 6);
    args.push("--dir".into());
    args.push(dir.as_os_str().to_os_string());
    if script.contains("--release-url") {
        args.push("--release-url".into());
        args.push(release_url.into());
    }
    if force && script.contains("--force") {
        args.push("--force".into());
    }
    if allow_downgrade && script.contains("--allow-downgrade") {
        args.push("--allow-downgrade".into());
    }
    args.extend(native.iter().map(Into::into));
    args
}

fn installer_env(
    release_url: &str,
    force: bool,
    allow_downgrade: bool,
) -> Vec<(&'static str, String)> {
    let mut envs = vec![("HANZO_RELEASE_BASE_URL", release_url.to_string())];
    if force {
        envs.push(("HANZO_FORCE_REINSTALL", "1".to_string()));
    }
    if allow_downgrade {
        envs.push(("HANZO_ALLOW_DOWNGRADE", "1".to_string()));
    }
    envs
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_root_tar_entry(path: &Path, exe: &str) -> bool {
    path == Path::new(exe) || path == Path::new(&format!("./{exe}"))
}

/// The version a binary says it is.
#[cfg_attr(not(windows), allow(dead_code))]
async fn version_of(bin: &Path) -> Option<String> {
    let mut tries = 0;
    let out = loop {
        match tokio::process::Command::new(bin)
            .arg("--version")
            .stdin(std::process::Stdio::null())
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
#[cfg_attr(not(windows), allow(dead_code))]
fn may_replace(
    installed: Option<Option<String>>,
    release: Option<String>,
    allow: bool,
) -> Result<()> {
    const OVERRIDE: &str = "pass --allow-downgrade or set HANZO_ALLOW_DOWNGRADE=1 to install it anyway";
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

#[cfg_attr(not(windows), allow(dead_code))]
fn triple(v: &str) -> Option<[u64; 3]> {
    let parts: Vec<u64> = v
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    parts.try_into().ok()
}

/// Whether release `a` is older than `b`. Unreadable versions are not.
#[cfg_attr(not(windows), allow(dead_code))]
fn older(a: &str, b: &str) -> bool {
    matches!((triple(a), triple(b)), (Some(a), Some(b)) if a < b)
}

/// Download `<tarball_url>` with bounded timeout and size, verify its SHA-256 against `want`,
/// unpack only a root regular file named `exe` (bounded), enforce fail-closed `hanzo` version
/// guard via [`may_replace`], and atomically swap it into `dir/exe` (plus atomic staged alias copy).
#[cfg_attr(not(windows), allow(dead_code))]
async fn download_verify_and_install(
    client: &reqwest::Client,
    tool: &Native,
    platform: &str,
    dir: &Path,
    tarball_url: &str,
    want: &str,
    allow_downgrade: bool,
) -> Result<PathBuf> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let asset = format!("{}-{platform}.tar.gz", tool.binary);
    let mut resp = client
        .get(tarball_url)
        .timeout(DOWNLOAD_TIMEOUT)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .with_context(|| format!("downloading {tarball_url}"))?;
    if let Some(len) = resp.content_length() {
        if len > MAX_TARBALL_BYTES {
            bail!("{asset} exceeds maximum allowed download size ({MAX_TARBALL_BYTES} bytes)");
        }
    }
    let mut tarball = Vec::new();
    let mut hasher = Sha256::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading {tarball_url}"))?
    {
        if (tarball.len() as u64).saturating_add(chunk.len() as u64) > MAX_TARBALL_BYTES {
            bail!("{asset} exceeds maximum allowed download size ({MAX_TARBALL_BYTES} bytes)");
        }
        hasher.update(&chunk);
        tarball.extend_from_slice(&chunk);
    }
    let got: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if got != want {
        bail!("{asset} does not match its checksum (want {want}, got {got})");
    }
    let exe = if platform.starts_with("windows") {
        format!("{}.exe", tool.binary)
    } else {
        tool.binary.clone()
    };
    let pid = std::process::id();
    let staged = dir.join(format!(".{exe}.new.{pid}"));
    let _ = std::fs::remove_file(&staged);
    let mut found = false;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&tarball[..]));
    let entries = archive.entries().context("reading the tarball")?;
    for entry in entries {
        let mut entry = entry.context("reading the tarball")?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let is_root = entry
            .path()
            .ok()
            .is_some_and(|p| is_root_tar_entry(&p, &exe));
        if is_root {
            if entry.size() > MAX_EXTRACTED_BYTES {
                bail!("{exe} in {asset} exceeds maximum allowed size ({MAX_EXTRACTED_BYTES} bytes)");
            }
            let write_res = (|| -> Result<()> {
                let mut out = std::fs::File::create(&staged)
                    .with_context(|| format!("creating {}", staged.display()))?;
                let mut limited = (&mut entry).take(MAX_EXTRACTED_BYTES + 1);
                let written = std::io::copy(&mut limited, &mut out)
                    .with_context(|| format!("unpacking {exe}"))?;
                if written > MAX_EXTRACTED_BYTES {
                    bail!("{exe} in {asset} exceeds maximum allowed size ({MAX_EXTRACTED_BYTES} bytes)");
                }
                out.sync_all()
                    .with_context(|| format!("flushing {}", staged.display()))?;
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = std::fs::remove_file(&staged);
                return Err(e);
            }
            found = true;
            break;
        }
    }
    if !found {
        let _ = std::fs::remove_file(&staged);
        bail!("{asset} holds no root regular file named {exe}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)) {
            let _ = std::fs::remove_file(&staged);
            return Err(e.into());
        }
    }
    let target = dir.join(&exe);
    let had_target = target.symlink_metadata().is_ok();
    if tool.name == "hanzo" {
        let installed = if had_target {
            Some(version_of(&target).await)
        } else {
            None
        };
        if let Err(e) = may_replace(installed, version_of(&staged).await, allow_downgrade) {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
    }
    let aside = dir.join(format!("{exe}.old.{pid}"));
    let _ = std::fs::remove_file(&aside);
    if had_target {
        if let Err(e) = std::fs::rename(&target, &aside)
            .with_context(|| format!("moving {} aside", target.display()))
        {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
    }
    if let Err(e) =
        std::fs::rename(&staged, &target).with_context(|| format!("installing {}", target.display()))
    {
        if had_target {
            let _ = std::fs::rename(&aside, &target);
        }
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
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
        let alias_staged = dir.join(format!(".{alias_exe}.new.{pid}"));
        let alias_aside = dir.join(format!("{alias_exe}.old.{pid}"));
        let _ = std::fs::remove_file(&alias_staged);
        let _ = std::fs::remove_file(&alias_aside);
        if let Err(e) = std::fs::copy(&target, &alias_staged)
            .with_context(|| format!("staging alias {}", alias_path.display()))
        {
            let _ = std::fs::remove_file(&alias_staged);
            return Err(e);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                std::fs::set_permissions(&alias_staged, std::fs::Permissions::from_mode(0o755))
            {
                let _ = std::fs::remove_file(&alias_staged);
                return Err(e.into());
            }
        }
        let had_alias = alias_path.symlink_metadata().is_ok();
        if had_alias {
            if let Err(e) = std::fs::rename(&alias_path, &alias_aside)
                .with_context(|| format!("moving alias {} aside", alias_path.display()))
            {
                let _ = std::fs::remove_file(&alias_staged);
                return Err(e);
            }
        }
        if let Err(e) = std::fs::rename(&alias_staged, &alias_path)
            .with_context(|| format!("installing alias {}", alias_path.display()))
        {
            if had_alias {
                let _ = std::fs::rename(&alias_aside, &alias_path);
            }
            let _ = std::fs::remove_file(&alias_staged);
            return Err(e);
        }
        let _ = std::fs::remove_file(&alias_aside);
    }
    Ok(target)
}

#[cfg_attr(not(windows), allow(dead_code))]
struct FetchOptions<'a> {
    force: bool,
    allow_downgrade: bool,
    token: Option<&'a str>,
}

/// Resolve `tool`'s latest release (Factory-native channel first, GitHub fallback),
/// enforce fail-closed anti-downgrade & up-to-date guards, verify SHA-256, unpack, and install.
#[cfg_attr(not(windows), allow(dead_code))]
async fn fetch_release(
    client: &reqwest::Client,
    factory_base: Option<&str>,
    github_base: &str,
    tool: &Native,
    platform: &str,
    dir: &Path,
    opts: FetchOptions<'_>,
) -> Result<FetchOutcome> {
    let FetchOptions {
        force,
        allow_downgrade,
        token,
    } = opts;
    if !is_safe_repo(&tool.repo) {
        bail!("invalid repository '{}'", tool.repo);
    }
    if !is_safe_ident(&tool.binary) {
        bail!("invalid binary name '{}'", tool.binary);
    }
    if !tool.alias.is_empty() && !is_safe_ident(&tool.alias) {
        bail!("invalid alias name '{}'", tool.alias);
    }
    let asset = format!("{}-{platform}.tar.gz", tool.binary);
    let mut resolved = None;
    if let Some(base) = factory_base {
        if let Some(tag) = factory_latest_tag(client, base, &tool.repo).await {
            if let Some(sum) = fetch_factory_asset_sum(client, base, &tool.repo, &tag, &asset).await
            {
                let url = format!("{}/{}/{tag}/{asset}", base.trim_end_matches('/'), tool.repo);
                resolved = Some((tag, ReleaseSource::Factory, url, sum));
            }
        }
    }
    let (tag, source, tarball_url, want) = match resolved {
        Some(item) => item,
        None => {
            let tag = github_latest_tag(client, github_base, &tool.repo, Some(&asset), token)
                .await
                .with_context(|| {
                    format!("no stable release of {} has a build for {platform}", tool.repo)
                })?;
            let url = format!(
                "{}/{}/releases/download/{tag}/{asset}",
                github_base.trim_end_matches('/'),
                tool.repo
            );
            let sum_bytes = client
                .get(format!("{url}.sha256"))
                .timeout(METADATA_TIMEOUT)
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .with_context(|| format!("downloading {url}.sha256"))?
                .bytes()
                .await
                .with_context(|| format!("reading {url}.sha256"))?;
            let want = String::from_utf8_lossy(&sum_bytes)
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("{asset}.sha256 is not a SHA-256 digest");
            }
            (tag, ReleaseSource::GitHub, url, want)
        }
    };

    let exe = if platform.starts_with("windows") {
        format!("{}.exe", tool.binary)
    } else {
        tool.binary.clone()
    };
    let target = dir.join(&exe);
    if target.symlink_metadata().is_ok() {
        let installed = probe_binary_version(&target).await;
        let published = parse_semver_version(&tag);
        if tool.name == "hanzo" && !allow_downgrade {
            if let (Some((cur_display, cur_ver)), Some((_, pub_ver))) = (&installed, &published) {
                match cur_ver.cmp(pub_ver) {
                    std::cmp::Ordering::Greater => {
                        return Ok(FetchOutcome::KeptNewer {
                            path: target,
                            installed: cur_display.clone(),
                            published: tag,
                            source,
                        });
                    }
                    std::cmp::Ordering::Equal if !force => {
                        return Ok(FetchOutcome::UpToDate {
                            path: target,
                            tag,
                            source,
                        });
                    }
                    _ => {}
                }
            } else {
                // Fail closed when installed `hanzo` or release tag version cannot be read.
                may_replace(
                    Some(installed.map(|(v, _)| v)),
                    published.map(|(v, _)| v),
                    false,
                )?;
            }
        } else if let (Some((cur_display, cur_ver)), Some((_, pub_ver))) = (installed, published) {
            match cur_ver.cmp(&pub_ver) {
                std::cmp::Ordering::Greater if !allow_downgrade => {
                    return Ok(FetchOutcome::KeptNewer {
                        path: target,
                        installed: cur_display,
                        published: tag,
                        source,
                    });
                }
                std::cmp::Ordering::Equal if !force => {
                    return Ok(FetchOutcome::UpToDate {
                        path: target,
                        tag,
                        source,
                    });
                }
                _ => {}
            }
        }
    }

    let path = download_verify_and_install(
        client,
        tool,
        platform,
        dir,
        &tarball_url,
        &want,
        allow_downgrade,
    )
    .await?;
    Ok(FetchOutcome::Installed { path, tag, source })
}

/// `<binary>-<platform>.tar.gz` from `tool`'s latest release at `base`, checked
/// against its `.sha256` before anything is unpacked, then put into `dir` beside
/// the binary it replaces: a running binary is renamed aside (Windows will not
/// overwrite one, and lets it be renamed), and the new one moved into its name.
#[cfg(test)]
async fn fetch(
    client: &reqwest::Client,
    base: &str,
    tool: &Native,
    platform: &str,
    dir: &Path,
) -> Result<PathBuf> {
    let asset = format!("{}-{platform}.tar.gz", tool.binary);
    let base_trimmed = base.trim_end_matches('/');
    let latest_url = format!(
        "{base_trimmed}/{}/releases/latest/download/{asset}",
        tool.repo
    );
    let sum = client
        .get(format!("{latest_url}.sha256"))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .with_context(|| format!("downloading {latest_url}.sha256"))?
        .bytes()
        .await
        .with_context(|| format!("reading {latest_url}.sha256"))?;
    let want = String::from_utf8_lossy(&sum)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{asset}.sha256 is not a SHA-256 digest");
    }
    let allow = std::env::var("HANZO_ALLOW_DOWNGRADE").is_ok_and(|v| v == "1");
    download_verify_and_install(client, tool, platform, dir, &latest_url, &want, allow).await
}

pub async fn run(names: Vec<String>, options: Options) -> Result<()> {
    let factory_base = resolve_release_url(options.release_url.as_deref())?;
    let release_flag = factory_base.as_deref().unwrap_or("none");
    let force =
        options.force || std::env::var("HANZO_FORCE_REINSTALL").is_ok_and(|v| v == "1");
    let allow_downgrade =
        options.allow_downgrade || std::env::var("HANZO_ALLOW_DOWNGRADE").is_ok_and(|v| v == "1");

    if options.check {
        let targets = audit_targets(&names)?;
        let dir = here()?;
        let client = release_http_client()?;
        let token = github_token();
        let rows = audit_dir(
            &client,
            &dir,
            &targets,
            factory_base.as_deref(),
            RELEASES,
            current_platform(),
            token.as_deref(),
        )
        .await;
        print!("{}", format_audit_table(&rows));
        let unavailable_count = rows
            .iter()
            .filter(|r| r.status == AuditStatus::Unavailable)
            .count();
        if unavailable_count > 0 {
            crate::warn(&format!(
                "could not resolve latest release for {unavailable_count} tool(s)"
            ));
        }
        return Ok(());
    }

    let root = Root::need()?;
    let plan = plan(&names, |t| installed(&root, t))?;
    let mut failed = Vec::new();

    if !plan.native.is_empty() {
        let dir = here()?;
        let client = release_http_client()?;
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
            let token = github_token();
            for tool in native
                .iter()
                .filter_map(|n| tools.iter().find(|t| &t.name == n))
            {
                match fetch_release(
                    &client,
                    factory_base.as_deref(),
                    RELEASES,
                    tool,
                    "windows-amd64",
                    &dir,
                    FetchOptions {
                        force,
                        allow_downgrade,
                        token: token.as_deref(),
                    },
                )
                .await
                {
                    Ok(FetchOutcome::Installed { path, tag, source }) => println!(
                        "  {} {} {tag} ({}) → {}",
                        "✓".green(),
                        tool.name,
                        source.as_str(),
                        path.display()
                    ),
                    Ok(FetchOutcome::UpToDate { tag, source, .. }) => println!(
                        "  {} {} already up to date ({tag} via {})",
                        "✓".green(),
                        tool.name,
                        source.as_str()
                    ),
                    Ok(FetchOutcome::KeptNewer {
                        installed,
                        published,
                        source,
                        ..
                    }) => crate::warn(&format!(
                        "{}: already newer (installed {installed} > published {published} on {}) — keeping installed build (pass --allow-downgrade to downgrade)",
                        tool.name,
                        source.as_str()
                    )),
                    Err(e) => failed.push(format!("{} ({e:#})", tool.name)),
                }
            }
        } else if !native.is_empty() {
            let args = installer_args(
                &script,
                &dir,
                &native,
                release_flag,
                force,
                allow_downgrade,
            );
            let envs = installer_env(release_flag, force, allow_downgrade);
            let mut cmd = tokio::process::Command::new("sh");
            cmd.arg("-c").arg(&script).arg("hanzo.sh").args(&args);
            for (k, v) in envs {
                cmd.env(k, v);
            }
            let status = cmd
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
                    if !req.starts_with("HEAD ") {
                        let _ = c.write_all(&body).await;
                    }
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

    #[test]
    fn release_url_validation_accepts_https_or_none_and_rejects_insecure_or_injected() {
        assert_eq!(
            resolve_release_url(None).unwrap(),
            Some(DEFAULT_RELEASE_BASE_URL.to_string())
        );
        assert_eq!(
            resolve_release_url(Some("   ")).unwrap(),
            Some(DEFAULT_RELEASE_BASE_URL.to_string())
        );
        assert_eq!(resolve_release_url(Some("none")).unwrap(), None);
        assert_eq!(
            resolve_release_url(Some("https://mirror.hanzo.zt/releases/")).unwrap(),
            Some("https://mirror.hanzo.zt/releases".to_string())
        );
        for bad in [
            "http://insecure.example/releases",
            "https://",
            "https://user:pass@hanzo.sh/releases",
            "https://hanzo.sh/releases?x=1",
            "https://hanzo.sh/releases#frag",
            "https://hanzo.sh/releases\nfoo",
            "file:///etc/passwd",
            "NONE",
        ] {
            assert!(resolve_release_url(Some(bad)).is_err(), "expected err for {bad:?}");
        }
    }

    #[test]
    fn semver_and_sha256sums_and_refs_parsing_are_strict() {
        assert_eq!(
            parse_binary_version_output("hanzo 8.6.6\n").map(|(s, v)| (s, v.major, v.minor, v.patch, v.prerelease)),
            Some(("8.6.6".into(), 8, 6, 6, false))
        );
        assert_eq!(
            parse_binary_version_output("hanzo-mcp rust-v1.1.24-rc.1 (abc)\n").map(|(s, v)| (s, v.major, v.minor, v.patch, v.prerelease)),
            Some(("1.1.24-rc.1".into(), 1, 1, 24, true))
        );
        let rc = parse_semver_version("1.2.3-rc.1").unwrap().1;
        let stable = parse_semver_version("1.2.3").unwrap().1;
        assert!(rc < stable);
        assert!(parse_binary_version_output("usage: foo --version\n").is_none());

        assert!(is_strict_stable_tag("v1.2.3"));
        assert!(is_strict_stable_tag("rust-v1.1.24"));
        assert!(!is_strict_stable_tag("v01.2.3"));
        assert!(!is_strict_stable_tag("v1.2.3-rc.1"));
        assert!(!is_strict_stable_tag("../../evil"));

        let sha = "a".repeat(64);
        let sums = format!("{sha} *hanzo-windows-amd64.tar.gz\n");
        assert_eq!(
            parse_sha256sums(&sums, "hanzo-windows-amd64.tar.gz"),
            Some(sha.clone())
        );
        assert_eq!(
            parse_sha256sums(&sums, "hanzoXwindows-amd64.tar.gz"),
            None
        );

        let refs = b"001e# service=git-upload-pack\n0000003faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/tags/v1.0.0\0multi_ack\n003fbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb refs/tags/v1.2.0\n003fcccccccccccccccccccccccccccccccccccccccc refs/tags/v1.2.0^{}\n003fdddddddddddddddddddddddddddddddddddddddd refs/tags/rust-v0.9.0\n003feeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee refs/tags/v1.2.0-rc.1\n";
        assert_eq!(
            parse_github_refs_tags(refs),
            vec!["v1.2.0", "v1.0.0", "rust-v0.9.0"]
        );
    }

    #[test]
    fn installer_args_and_env_forward_flags_cleanly() {
        let dir = Path::new("/tmp/bin");
        let native = names(&["hanzo", "zt"]);
        let modern_script = "#!/bin/sh\n# supports --release-url --force --allow-downgrade\n";
        let legacy_script = "#!/bin/sh\n# supports --dir only\n";

        let args = installer_args(
            modern_script,
            dir,
            &native,
            "https://mirror.example/releases",
            true,
            true,
        );
        let args_s: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args_s,
            vec![
                "--dir",
                "/tmp/bin",
                "--release-url",
                "https://mirror.example/releases",
                "--force",
                "--allow-downgrade",
                "hanzo",
                "zt",
            ]
        );
        assert_eq!(
            installer_env("https://mirror.example/releases", true, true),
            vec![
                ("HANZO_RELEASE_BASE_URL", "https://mirror.example/releases".into()),
                ("HANZO_FORCE_REINSTALL", "1".into()),
                ("HANZO_ALLOW_DOWNGRADE", "1".into()),
            ]
        );
        assert_eq!(
            installer_args(
                modern_script,
                dir,
                &names(&["hanzo"]),
                "none",
                false,
                false
            )
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
            vec!["--dir", "/tmp/bin", "--release-url", "none", "hanzo"]
        );
        // Legacy/cached scripts only receive --dir + tool names; flags still pass via env.
        assert_eq!(
            installer_args(
                legacy_script,
                dir,
                &names(&["hanzo"]),
                "https://mirror.example/releases",
                true,
                true
            )
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
            vec!["--dir", "/tmp/bin", "hanzo"]
        );
        assert_eq!(
            installer_env("none", false, false),
            vec![("HANZO_RELEASE_BASE_URL", "none".into())]
        );
    }

    #[test]
    fn tar_root_entry_and_github_json_asset_checks_are_strict() {
        assert!(is_root_tar_entry(Path::new("hanzo.exe"), "hanzo.exe"));
        assert!(is_root_tar_entry(Path::new("./hanzo.exe"), "hanzo.exe"));
        assert!(!is_root_tar_entry(
            Path::new("examples/hanzo.exe"),
            "hanzo.exe"
        ));
        assert!(!is_root_tar_entry(Path::new("../hanzo.exe"), "hanzo.exe"));

        let ok_json = serde_json::json!({
            "assets": [
                {"name": "hanzo-linux-amd64.tar.gz"},
                {"name": "hanzo-linux-amd64.tar.gz.sha256"}
            ]
        });
        assert!(github_release_json_has_asset(
            &ok_json,
            "hanzo-linux-amd64.tar.gz"
        ));
        let spoof_json = serde_json::json!({
            "body": "mentions \"hanzo-linux-amd64.tar.gz\" and \"hanzo-linux-amd64.tar.gz.sha256\"",
            "assets": [{"name": "hanzo-linux-amd64.tar.gz"}]
        });
        assert!(!github_release_json_has_asset(
            &spoof_json,
            "hanzo-linux-amd64.tar.gz"
        ));
        assert!(audit_targets(&names(&["dev"])).is_ok());
    }

    #[tokio::test]
    async fn audit_check_reports_factory_github_fallback_and_zero_mutations() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let write_stub = |name: &str, ver: &str| {
            let p = dir.path().join(exe_filename(name));
            std::fs::write(&p, format!("#!/bin/sh\necho '{name} {ver}'\n")).unwrap();
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
        };
        write_stub("hanzo", "1.2.3");
        write_stub("hanzod", "0.5.0");
        write_stub("zt", "2.0.0");
        // gen intentionally absent -> not-installed

        let factory = serve(vec![
            ("/hanzoai/cli/latest.txt".into(), b"v1.2.3\n".to_vec()),
            ("/hanzoai/node/latest.txt".into(), b"v0.6.0\n".to_vec()),
            ("/hanzozt/zt/latest.txt".into(), b"v1.5.0\n".to_vec()),
            ("/hanzoai/gen/latest.txt".into(), b"v0.4.0\n".to_vec()),
        ])
        .await;
        let gh_refs = b"003fbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb refs/tags/rust-v1.1.24\n";
        let github = serve(vec![
            (
                "/hanzoai/mcp.git/info/refs?service=git-upload-pack".into(),
                gh_refs.to_vec(),
            ),
            (
                "/hanzoai/mcp/releases/download/rust-v1.1.24/hanzo-mcp-linux-amd64.tar.gz.sha256"
                    .into(),
                Vec::new(),
            ),
            (
                "/hanzoai/mcp/releases/download/rust-v1.1.24/hanzo-mcp-linux-amd64.tar.gz".into(),
                Vec::new(),
            ),
        ])
        .await;
        write_stub("hanzo-mcp", "1.1.23");

        let before: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let targets = audit_targets(&names(&["hanzo", "hanzod", "zt", "gen", "hanzo-mcp"]))
            .unwrap();
        let client = reqwest::Client::new();
        let rows = audit_dir(
            &client,
            dir.path(),
            &targets,
            Some(&factory),
            &github,
            Some("linux-amd64"),
            None,
        )
        .await;
        let after: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(before, after, "audit must perform zero mutations");

        assert_eq!(rows.len(), 5);
        assert_eq!(
            rows[0],
            AuditRow {
                tool: "hanzo".into(),
                installed: Some("1.2.3".into()),
                latest: Some("v1.2.3".into()),
                source: Some(ReleaseSource::Factory),
                status: AuditStatus::UpToDate,
            }
        );
        assert_eq!(
            rows[1],
            AuditRow {
                tool: "hanzod".into(),
                installed: Some("0.5.0".into()),
                latest: Some("v0.6.0".into()),
                source: Some(ReleaseSource::Factory),
                status: AuditStatus::UpgradeAvailable,
            }
        );
        assert_eq!(
            rows[2],
            AuditRow {
                tool: "zt".into(),
                installed: Some("2.0.0".into()),
                latest: Some("v1.5.0".into()),
                source: Some(ReleaseSource::Factory),
                status: AuditStatus::LocalNewer,
            }
        );
        assert_eq!(
            rows[3],
            AuditRow {
                tool: "gen".into(),
                installed: None,
                latest: Some("v0.4.0".into()),
                source: Some(ReleaseSource::Factory),
                status: AuditStatus::NotInstalled,
            }
        );
        assert_eq!(
            rows[4],
            AuditRow {
                tool: "hanzo-mcp".into(),
                installed: Some("1.1.23".into()),
                latest: Some("rust-v1.1.24".into()),
                source: Some(ReleaseSource::GitHub),
                status: AuditStatus::UpgradeAvailable,
            }
        );

        let rendered = format_audit_table(&rows);
        assert!(rendered.contains("TOOL"), "{rendered}");
        assert!(rendered.contains("up-to-date"), "{rendered}");
        assert!(rendered.contains("upgrade-available"), "{rendered}");
        assert!(rendered.contains("local-newer"), "{rendered}");
        assert!(rendered.contains("not-installed"), "{rendered}");
        assert!(rendered.contains("factory"), "{rendered}");
        assert!(rendered.contains("github"), "{rendered}");
    }

    #[tokio::test]
    async fn fetch_release_prefers_factory_respects_antidowngrade_and_falls_back_to_github() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let tool = Native {
            name: "hanzo".into(),
            repo: "hanzoai/cli".into(),
            binary: "hanzo".into(),
            alias: String::new(),
        };
        let body = b"#!/bin/sh\necho 'hanzo 1.2.3'\n";
        let tgz = tarball("hanzo.exe", body);
        let sum: String = Sha256::digest(&tgz)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let asset = "hanzo-windows-amd64.tar.gz";
        let factory = serve(vec![
            ("/hanzoai/cli/latest.txt".into(), b"v1.2.3\n".to_vec()),
            (
                "/hanzoai/cli/v1.2.3/SHA256SUMS".into(),
                format!("{sum} *{asset}\n").into_bytes(),
            ),
            (format!("/hanzoai/cli/v1.2.3/{asset}"), tgz.clone()),
        ])
        .await;
        let github_refs = b"003faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/tags/v1.2.4\n";
        let body_gh = b"#!/bin/sh\necho 'hanzo 1.2.4'\n";
        let tgz_gh = tarball("hanzo.exe", body_gh);
        let sum_gh: String = Sha256::digest(&tgz_gh)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let github = serve(vec![
            (
                "/hanzoai/cli.git/info/refs?service=git-upload-pack".into(),
                github_refs.to_vec(),
            ),
            (
                format!("/hanzoai/cli/releases/download/v1.2.4/{asset}.sha256"),
                format!("{sum_gh}  {asset}\n").into_bytes(),
            ),
            (
                format!("/hanzoai/cli/releases/download/v1.2.4/{asset}"),
                tgz_gh,
            ),
        ])
        .await;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("hanzo.exe");
        std::fs::write(&target, b"#!/bin/sh\necho 'hanzo 9.9.9'\n").unwrap();
        let mut perms = std::fs::metadata(&target).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&target, perms).unwrap();

        let client = reqwest::Client::new();
        // 1. Newer local build is kept unless allow_downgrade = true.
        let kept = fetch_release(
            &client,
            Some(&factory),
            &github,
            &tool,
            "windows-amd64",
            dir.path(),
            FetchOptions {
                force: false,
                allow_downgrade: false,
                token: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            kept,
            FetchOutcome::KeptNewer {
                path: target.clone(),
                installed: "9.9.9".into(),
                published: "v1.2.3".into(),
                source: ReleaseSource::Factory,
            }
        );
        assert!(String::from_utf8_lossy(&std::fs::read(&target).unwrap()).contains("9.9.9"));

        // 2. allow_downgrade = true installs from Factory channel.
        let installed = fetch_release(
            &client,
            Some(&factory),
            &github,
            &tool,
            "windows-amd64",
            dir.path(),
            FetchOptions {
                force: false,
                allow_downgrade: true,
                token: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            installed,
            FetchOutcome::Installed {
                path: target.clone(),
                tag: "v1.2.3".into(),
                source: ReleaseSource::Factory,
            }
        );

        // 3. Same version skips unless force = true.
        let up_to_date = fetch_release(
            &client,
            Some(&factory),
            &github,
            &tool,
            "windows-amd64",
            dir.path(),
            FetchOptions {
                force: false,
                allow_downgrade: false,
                token: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            up_to_date,
            FetchOutcome::UpToDate {
                path: target.clone(),
                tag: "v1.2.3".into(),
                source: ReleaseSource::Factory,
            }
        );

        // 4. force = true re-downloads even at the same version.
        let forced = fetch_release(
            &client,
            Some(&factory),
            &github,
            &tool,
            "windows-amd64",
            dir.path(),
            FetchOptions {
                force: true,
                allow_downgrade: false,
                token: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            forced,
            FetchOutcome::Installed {
                path: target.clone(),
                tag: "v1.2.3".into(),
                source: ReleaseSource::Factory,
            }
        );

        // 5. factory_base = None falls back directly to GitHub tags/releases.
        let gh_installed = fetch_release(
            &client,
            None,
            &github,
            &tool,
            "windows-amd64",
            dir.path(),
            FetchOptions {
                force: false,
                allow_downgrade: false,
                token: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            gh_installed,
            FetchOutcome::Installed {
                path: target,
                tag: "v1.2.4".into(),
                source: ReleaseSource::GitHub,
            }
        );
    }
}
