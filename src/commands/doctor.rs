//! Structured installation, runtime, IAM, fleet, GPU, project, and local state
//! diagnostics (`hanzo doctor`, `hanzo doctor --fix`, `hanzo doctor --json`).

use anyhow::{bail, Context, Result};
use hanzo_client::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::process::Command;

use crate::{
    commands::product::Seam,
    config::Config,
    iam::{paths::DEFAULT_BRAND, store},
    runtime,
};

mod host;

/// Legacy tool tuple retained for `--verify` release integrity checks.
const TOOLS: &[(&str, &str, &str, &str)] = &[
    ("hanzo", "hanzo", "hanzoai/cli", ""),
    ("hanzo-mcp", "hanzo-mcp", "hanzoai/mcp", ""),
    ("hanzo-zt", "zt", "hanzozt/zt", ""),
];

/// Required runtime binaries inspected by the `runtimes` diagnostic domain.
const RUNTIME_TOOLS: &[(&str, &str, &str)] = &[
    ("hanzo", "hanzo", "hanzoai/cli"),
    ("hanzod", "hanzod", "hanzoai/node"),
    ("hanzo-engine", "hanzo-engine", "hanzoai/engine"),
    ("zt", "hanzo-zet", "hanzozt/zt"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticStatus {
    Pass,
    Warn,
    Fail,
}

impl DiagnosticStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticCheck {
    pub id: String,
    pub category: String,
    pub status: DiagnosticStatus,
    pub summary: String,
    pub fixable: bool,
    pub fixed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub offline: bool,
    pub fix_applied: bool,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub fixed_count: usize,
    pub checks: Vec<DiagnosticCheck>,
}

impl DoctorReport {
    fn from_checks(checks: Vec<DiagnosticCheck>, offline: bool, fix_applied: bool) -> Self {
        let pass_count = checks
            .iter()
            .filter(|c| c.status == DiagnosticStatus::Pass)
            .count();
        let warn_count = checks
            .iter()
            .filter(|c| c.status == DiagnosticStatus::Warn)
            .count();
        let fail_count = checks
            .iter()
            .filter(|c| c.status == DiagnosticStatus::Fail)
            .count();
        let fixed_count = checks.iter().filter(|c| c.fixed).count();
        Self {
            ok: fail_count == 0,
            offline,
            fix_applied,
            pass_count,
            warn_count,
            fail_count,
            fixed_count,
            checks,
        }
    }
}

async fn output(command: &mut Command, seconds: u64) -> Result<std::process::Output> {
    command.kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(seconds), command.output())
        .await
        .context("command timed out")?
        .context("could not execute command")
}

fn digest(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut bytes = [0; 65536];
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    Ok(hash.finalize().to_vec())
}

async fn verify(path: &Path, binary: &str, repo: &str, signer: &str) -> Result<bool> {
    let dir = tempfile::tempdir()?;
    let script = dir.path().join("install.sh");
    std::fs::write(&script, include_str!("../../install.sh"))?;
    let bin = dir.path().join("bin");
    let result = output(
        Command::new("sh")
            .arg(&script)
            .env("HANZO_INSTALL_REPO", repo)
            .env("HANZO_INSTALL_BIN", binary)
            .env("HANZO_INSTALL_ALIAS", "")
            .env("HANZO_INSTALL_PREFIX", &bin)
            .env("HANZO_INSTALL_SIGNER", signer)
            .env("HANZO_INSTALL_STRICT", "1")
            .env_remove("HANZO_VERSION"),
        180,
    )
    .await?;
    if !result.status.success() {
        bail!("release provenance could not be verified; check GitHub CLI, login and release attestations with the strict installer");
    }
    let filename = format!("{binary}{}", std::env::consts::EXE_SUFFIX);
    Ok(digest(path)? == digest(&bin.join(filename))?)
}

fn home_dir_resolved() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .unwrap_or_else(std::env::temp_dir)
}

fn candidate_credential_paths() -> Vec<PathBuf> {
    let hanzo_home = crate::paths::hanzo_home();
    let mut paths = vec![
        hanzo_home.join("credentials"),
        hanzo_home.join("credentials.json"),
        hanzo_home.join("tokens.json"),
        hanzo_home.join("auth.json"),
        hanzo_home.join("auth").join("source-key.ed25519"),
    ];
    for dir in crate::paths::legacy_data_dirs() {
        paths.push(dir.join("credentials"));
    }
    for dir in crate::paths::legacy_config_dirs() {
        paths.push(dir.join("credentials"));
    }
    let mut dedup = Vec::new();
    for p in paths {
        if !dedup.contains(&p) {
            dedup.push(p);
        }
    }
    dedup
}

/// Inspect (and optionally tighten to `0600`) credential/token files on Unix.
pub(crate) fn check_credential_permissions(paths: &[PathBuf], fix: bool) -> DiagnosticCheck {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mut permissive = Vec::new();
        let mut repaired = Vec::new();
        let mut repair_errors = Vec::new();

        for path in paths {
            if !path.is_file() {
                continue;
            }
            let Ok(meta) = std::fs::metadata(path) else {
                continue;
            };
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                if fix {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o600);
                    match std::fs::set_permissions(path, perms) {
                        Ok(()) => repaired.push(format!("{} ({mode:04o} -> 0600)", path.display())),
                        Err(e) => repair_errors.push(format!("{}: {e}", path.display())),
                    }
                } else {
                    permissive.push(format!(
                        "{} (mode {:04o}, expected 0600)",
                        path.display(),
                        mode
                    ));
                }
            }
        }

        if !repair_errors.is_empty() {
            return DiagnosticCheck {
                id: "auth.credentials_permissions".into(),
                category: "auth".into(),
                status: DiagnosticStatus::Fail,
                summary: "Failed to tighten credential file permissions".into(),
                fixable: true,
                fixed: false,
                detail: repair_errors.join("; "),
            };
        }
        if !repaired.is_empty() {
            return DiagnosticCheck {
                id: "auth.credentials_permissions".into(),
                category: "auth".into(),
                status: DiagnosticStatus::Pass,
                summary: format!("Tightened {} credential file(s) to 0600", repaired.len()),
                fixable: true,
                fixed: true,
                detail: repaired.join("; "),
            };
        }
        if !permissive.is_empty() {
            return DiagnosticCheck {
                id: "auth.credentials_permissions".into(),
                category: "auth".into(),
                status: DiagnosticStatus::Warn,
                summary: format!(
                    "{} credential file(s) have overly permissive permissions",
                    permissive.len()
                ),
                fixable: true,
                fixed: false,
                detail: format!(
                    "{}; run 'hanzo doctor --fix' to tighten to 0600",
                    permissive.join("; ")
                ),
            };
        }
        DiagnosticCheck {
            id: "auth.credentials_permissions".into(),
            category: "auth".into(),
            status: DiagnosticStatus::Pass,
            summary: "Credential file permissions are owner-only (0600)".into(),
            fixable: false,
            fixed: false,
            detail: "No group/world-accessible Hanzo credential files found".into(),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (paths, fix);
        DiagnosticCheck {
            id: "auth.credentials_permissions".into(),
            category: "auth".into(),
            status: DiagnosticStatus::Pass,
            summary: "Credential file permission check skipped on non-Unix platform".into(),
            fixable: false,
            fixed: false,
            detail: "POSIX file mode checks apply on Unix platforms".into(),
        }
    }
}

fn is_valid_sse_cursor_bytes(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim_end_matches(['\r', '\n']);
    !trimmed.is_empty()
        && !trimmed.contains('\n')
        && !trimmed.contains('\r')
        && trimmed.len() <= 512
        && trimmed.bytes().all(|b| b.is_ascii_graphic())
}

/// Inspect (and optionally repair) `~/.hanzo` and `~/.hanzo/state` directory
/// presence, permissions, SSE cursor integrity, and stale empty lock/tmp files.
pub(crate) fn check_permissions_and_state(
    hanzo_home: &Path,
    state_dir: &Path,
    fix: bool,
) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();

    // 1. State directory existence & Unix mode
    let missing_dirs: Vec<PathBuf> = [hanzo_home, state_dir]
        .into_iter()
        .filter(|p| !p.is_dir())
        .map(Path::to_path_buf)
        .collect();

    if !missing_dirs.is_empty() {
        if fix {
            let mut errs = Vec::new();
            for d in &missing_dirs {
                if let Err(e) = std::fs::create_dir_all(d) {
                    errs.push(format!("{}: {e}", d.display()));
                } else {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
                    }
                }
            }
            if errs.is_empty() {
                checks.push(DiagnosticCheck {
                    id: "permissions.state_dir".into(),
                    category: "permissions".into(),
                    status: DiagnosticStatus::Pass,
                    summary: format!("Created missing state directory {}", state_dir.display()),
                    fixable: true,
                    fixed: true,
                    detail: format!("Initialized {} (mode 0700)", state_dir.display()),
                });
            } else {
                checks.push(DiagnosticCheck {
                    id: "permissions.state_dir".into(),
                    category: "permissions".into(),
                    status: DiagnosticStatus::Fail,
                    summary: "Failed to create state directory".into(),
                    fixable: true,
                    fixed: false,
                    detail: errs.join("; "),
                });
            }
        } else {
            let names: Vec<String> = missing_dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect();
            checks.push(DiagnosticCheck {
                id: "permissions.state_dir".into(),
                category: "permissions".into(),
                status: DiagnosticStatus::Warn,
                summary: format!("Missing state directory ({})", state_dir.display()),
                fixable: true,
                fixed: false,
                detail: format!(
                    "Missing {}; run 'hanzo doctor --fix' to create it",
                    names.join(", ")
                ),
            });
        }
    } else {
        #[cfg(unix)]
        let dir_check = {
            use std::os::unix::fs::PermissionsExt;
            let mut bad = Vec::new();
            for d in [hanzo_home, state_dir] {
                if let Ok(meta) = std::fs::metadata(d) {
                    let mode = meta.permissions().mode() & 0o777;
                    if (mode & 0o022) != 0 {
                        if fix {
                            let _ =
                                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
                        }
                        bad.push(format!("{} ({mode:04o})", d.display()));
                    }
                }
            }
            if bad.is_empty() {
                DiagnosticCheck {
                    id: "permissions.state_dir".into(),
                    category: "permissions".into(),
                    status: DiagnosticStatus::Pass,
                    summary: format!("State directory ready ({})", state_dir.display()),
                    fixable: false,
                    fixed: false,
                    detail: format!("{} exists with safe permissions", state_dir.display()),
                }
            } else if fix {
                DiagnosticCheck {
                    id: "permissions.state_dir".into(),
                    category: "permissions".into(),
                    status: DiagnosticStatus::Pass,
                    summary: "Tightened state directory permissions to 0700".into(),
                    fixable: true,
                    fixed: true,
                    detail: bad.join("; "),
                }
            } else {
                DiagnosticCheck {
                    id: "permissions.state_dir".into(),
                    category: "permissions".into(),
                    status: DiagnosticStatus::Warn,
                    summary: "State directory has group/world write permissions".into(),
                    fixable: true,
                    fixed: false,
                    detail: format!(
                        "{}; run 'hanzo doctor --fix' to tighten to 0700",
                        bad.join("; ")
                    ),
                }
            }
        };
        #[cfg(not(unix))]
        let dir_check = DiagnosticCheck {
            id: "permissions.state_dir".into(),
            category: "permissions".into(),
            status: DiagnosticStatus::Pass,
            summary: format!("State directory ready ({})", state_dir.display()),
            fixable: false,
            fixed: false,
            detail: format!("{} exists", state_dir.display()),
        };
        checks.push(dir_check);
    }

    // 2. Corrupt ZAP/SSE cursor, corrupt last-run.json, or stale empty lock/tmp files
    let zap_cursor_path = state_dir.join("zap-cursor");
    let cursor_path = state_dir.join("sse-cursor");
    let last_run_path = state_dir.join("last-run.json");
    let mut bad_files: Vec<(PathBuf, String)> = Vec::new();

    if zap_cursor_path.is_file() {
        match std::fs::read(&zap_cursor_path) {
            Ok(bytes) if is_valid_sse_cursor_bytes(&bytes) => {}
            _ => bad_files.push((zap_cursor_path.clone(), "malformed/corrupt ZAP cursor".into())),
        }
    }
    if cursor_path.is_file() {
        match std::fs::read(&cursor_path) {
            Ok(bytes) if is_valid_sse_cursor_bytes(&bytes) => {}
            _ => bad_files.push((cursor_path.clone(), "malformed/corrupt SSE cursor".into())),
        }
    }
    if last_run_path.is_file() {
        match std::fs::read_to_string(&last_run_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<runtime::jobs::LastRunRecord>(&raw).ok())
        {
            Some(_) => {}
            None => bad_files.push((last_run_path.clone(), "corrupt last-run.json".into())),
        }
    }
    if let Ok(entries) = std::fs::read_dir(state_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let is_empty = std::fs::metadata(&p).map(|m| m.len() == 0).unwrap_or(false);
            if is_empty && (name.ends_with(".lock") || name.contains(".tmp.")) {
                bad_files.push((p, "stale empty lock/temp file".into()));
            }
        }
    }

    if bad_files.is_empty() {
        checks.push(DiagnosticCheck {
            id: "permissions.state_files".into(),
            category: "permissions".into(),
            status: DiagnosticStatus::Pass,
            summary: "Local state files and SSE cursor are clean".into(),
            fixable: false,
            fixed: false,
            detail: "No corrupt cursor, corrupt state, or stale empty lock files found".into(),
        });
    } else if fix {
        let mut removed = Vec::new();
        let mut errs = Vec::new();
        for (p, reason) in &bad_files {
            match std::fs::remove_file(p) {
                Ok(()) => removed.push(format!("removed {} ({reason})", p.display())),
                Err(e) => errs.push(format!("{}: {e}", p.display())),
            }
        }
        if errs.is_empty() {
            checks.push(DiagnosticCheck {
                id: "permissions.state_files".into(),
                category: "permissions".into(),
                status: DiagnosticStatus::Pass,
                summary: format!("Cleaned {} corrupt/stale state file(s)", removed.len()),
                fixable: true,
                fixed: true,
                detail: removed.join("; "),
            });
        } else {
            checks.push(DiagnosticCheck {
                id: "permissions.state_files".into(),
                category: "permissions".into(),
                status: DiagnosticStatus::Fail,
                summary: "Failed to clean corrupt/stale state files".into(),
                fixable: true,
                fixed: false,
                detail: errs.join("; "),
            });
        }
    } else {
        let desc: Vec<String> = bad_files
            .iter()
            .map(|(p, r)| format!("{} ({r})", p.display()))
            .collect();
        checks.push(DiagnosticCheck {
            id: "permissions.state_files".into(),
            category: "permissions".into(),
            status: DiagnosticStatus::Warn,
            summary: format!("Detected {} corrupt/stale state file(s)", bad_files.len()),
            fixable: true,
            fixed: false,
            detail: format!("{}; run 'hanzo doctor --fix' to clean", desc.join("; ")),
        });
    }

    checks
}

/// Inspect (and optionally configure with `--fix`) `git-ssh` as git's
/// `core.sshCommand`, the PQ transport to the Factory.
pub(crate) fn check_git_ssh_config(home: &Path, fix: bool) -> DiagnosticCheck {
    if crate::commands::git_ssh::is_git_ssh_configured(home) {
        return DiagnosticCheck {
            id: "permissions.git_ssh_config".into(),
            category: "permissions".into(),
            status: DiagnosticStatus::Pass,
            summary: "PQ Git SSH transport ready (core.sshCommand)".into(),
            fixable: false,
            fixed: false,
            detail: "git runs `hanzo git-ssh` for SSH remotes".into(),
        };
    }
    if fix {
        let hanzo_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hanzo"));
        match crate::commands::git_ssh::ensure_git_ssh_config(home, &hanzo_bin) {
            Ok(_) => DiagnosticCheck {
                id: "permissions.git_ssh_config".into(),
                category: "permissions".into(),
                status: DiagnosticStatus::Pass,
                summary: "Configured PQ Git SSH transport (core.sshCommand)".into(),
                fixable: true,
                fixed: true,
                detail: "Set core.sshCommand to `hanzo git-ssh` in ~/.gitconfig".into(),
            },
            Err(e) => DiagnosticCheck {
                id: "permissions.git_ssh_config".into(),
                category: "permissions".into(),
                status: DiagnosticStatus::Fail,
                summary: "Failed to configure PQ Git SSH transport".into(),
                fixable: true,
                fixed: false,
                detail: format!("{e:#}"),
            },
        }
    } else {
        DiagnosticCheck {
            id: "permissions.git_ssh_config".into(),
            category: "permissions".into(),
            status: DiagnosticStatus::Warn,
            summary: "git does not run `hanzo git-ssh`".into(),
            fixable: true,
            fixed: false,
            detail: "Run 'hanzo doctor --fix' (or `hanzo link git`) to set core.sshCommand".into(),
        }
    }
}

async fn check_auth(cfg: &mut Config, offline: bool, fix: bool) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();
    let cred_paths = candidate_credential_paths();
    checks.push(check_credential_permissions(&cred_paths, fix));

    let _ = store::pin(cfg, DEFAULT_BRAND);
    let active_id = store::acting(cfg, DEFAULT_BRAND);
    let active_org = cfg
        .org
        .as_deref()
        .map(str::to_string)
        .or_else(|| active_id.as_ref().map(|id| id.owner.clone()));
    let env_api_key = std::env::var("HANZO_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let local_token = active_id
        .as_ref()
        .and_then(|id| store::token_for(cfg, DEFAULT_BRAND, id).ok().flatten());
    let token_expired = local_token
        .as_ref()
        .is_some_and(|tok| store::spent(&tok.access_token));
    let has_refresh = local_token
        .as_ref()
        .and_then(|tok| tok.refresh_token.as_deref())
        .is_some_and(|rt| !rt.trim().is_empty());

    if active_id.is_none() && env_api_key.is_none() {
        checks.push(DiagnosticCheck {
            id: "auth.iam".into(),
            category: "auth".into(),
            status: DiagnosticStatus::Warn,
            summary: "Not signed in to Hanzo IAM".into(),
            fixable: false,
            fixed: false,
            detail: "No active Hanzo IAM identity or HANZO_API_KEY found. Run 'hanzo login' to authenticate.".into(),
        });
    } else if token_expired && !has_refresh && env_api_key.is_none() {
        let who = active_id
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "active identity".into());
        checks.push(DiagnosticCheck {
            id: "auth.iam".into(),
            category: "auth".into(),
            status: DiagnosticStatus::Warn,
            summary: format!("IAM access token expired ({who})"),
            fixable: false,
            fixed: false,
            detail: "Access token is expired. Run 'hanzo login' to refresh your Hanzo IAM session."
                .into(),
        });
    } else if offline {
        let who = active_id
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "HANZO_API_KEY".into());
        let org = active_org.as_deref().unwrap_or("default");
        checks.push(DiagnosticCheck {
            id: "auth.iam".into(),
            category: "auth".into(),
            status: DiagnosticStatus::Pass,
            summary: format!("Local IAM credential present ({who}, org={org})"),
            fixable: false,
            fixed: false,
            detail: "Online IAM validation skipped in offline mode".into(),
        });
    } else {
        let who_label = active_id
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "api_key".into());
        let auth_cache = crate::dx_cache::DxCache::default_dir();
        let auth_key = crate::dx_cache::DxCache::scope_key(
            "doctor_auth",
            active_org.as_deref().unwrap_or("default"),
            &who_label,
        );
        let checked = tokio::time::timeout(Duration::from_secs(8), async {
            let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
            seam.send(Method::GET, "/v1/billing/balance", &[], None)
                .await
        })
        .await;
        match checked {
            Ok(Ok(reply)) if reply.status == 200 => {
                let acct = reply
                    .body
                    .pointer("/account")
                    .and_then(serde_json::Value::as_str)
                    .or(active_org.as_deref())
                    .unwrap_or("active");
                let _ = auth_cache.put(
                    &auth_key,
                    &acct.to_string(),
                    crate::dx_cache::DEFAULT_FRESH_TTL,
                    crate::dx_cache::DEFAULT_STALE_TTL,
                );
                checks.push(DiagnosticCheck {
                    id: "auth.iam".into(),
                    category: "auth".into(),
                    status: DiagnosticStatus::Pass,
                    summary: format!("Authenticated with Hanzo IAM (org={acct})"),
                    fixable: false,
                    fixed: false,
                    detail: "API accepted the active Hanzo IAM credential".into(),
                });
            }
            Ok(Ok(reply)) if matches!(reply.status, 401 | 403) => {
                checks.push(DiagnosticCheck {
                    id: "auth.iam".into(),
                    category: "auth".into(),
                    status: DiagnosticStatus::Warn,
                    summary: format!("IAM credential rejected (HTTP {})", reply.status),
                    fixable: false,
                    fixed: false,
                    detail: "Run 'hanzo login' or check 'hanzo auth whoami'".into(),
                });
            }
            Ok(Ok(reply)) if matches!(reply.status, 500 | 502 | 503 | 504 | 429) => {
                if let Some((cached_acct, age)) = auth_cache.get::<String>(&auth_key).into_any() {
                    checks.push(DiagnosticCheck {
                        id: "auth.iam".into(),
                        category: "auth".into(),
                        status: DiagnosticStatus::Warn,
                        summary: format!(
                            "API temporarily unreachable (HTTP {}) — session preserved (org={cached_acct}, cached {} ago)",
                            reply.status,
                            crate::dx_cache::format_age(age)
                        ),
                        fixable: false,
                        fixed: false,
                        detail: "Transient API error; local session is preserved — retry shortly"
                            .into(),
                    });
                } else {
                    checks.push(DiagnosticCheck {
                        id: "auth.iam".into(),
                        category: "auth".into(),
                        status: DiagnosticStatus::Warn,
                        summary: format!(
                            "API temporarily unreachable (HTTP {}) — session preserved",
                            reply.status
                        ),
                        fixable: false,
                        fixed: false,
                        detail: "Transient API error; retry shortly or check 'hanzo auth whoami'"
                            .into(),
                    });
                }
            }
            Ok(Ok(reply)) => {
                checks.push(DiagnosticCheck {
                    id: "auth.iam".into(),
                    category: "auth".into(),
                    status: DiagnosticStatus::Warn,
                    summary: format!("IAM check returned HTTP {}", reply.status),
                    fixable: false,
                    fixed: false,
                    detail: "Check 'hanzo auth whoami' or network connectivity".into(),
                });
            }
            Ok(Err(_)) | Err(_) => {
                if let Some((cached_acct, age)) = auth_cache.get::<String>(&auth_key).into_any() {
                    checks.push(DiagnosticCheck {
                        id: "auth.iam".into(),
                        category: "auth".into(),
                        status: DiagnosticStatus::Warn,
                        summary: format!(
                            "API temporarily unreachable — session preserved (org={cached_acct}, cached {} ago)",
                            crate::dx_cache::format_age(age)
                        ),
                        fixable: false,
                        fixed: false,
                        detail: "API unreachable or timed out; local session is preserved — retry shortly".into(),
                    });
                } else {
                    checks.push(DiagnosticCheck {
                        id: "auth.iam".into(),
                        category: "auth".into(),
                        status: DiagnosticStatus::Warn,
                        summary: "API temporarily unreachable — session preserved".into(),
                        fixable: false,
                        fixed: false,
                        detail: "API unreachable or timed out; retry shortly or check network"
                            .into(),
                    });
                }
            }
        }
    }

    for msg in check_machine_link_alignment(cfg) {
        checks.push(DiagnosticCheck {
            id: "auth.machine_link".into(),
            category: "auth".into(),
            status: DiagnosticStatus::Warn,
            summary: "Machine link authentication drift detected".into(),
            fixable: false,
            fixed: false,
            detail: msg,
        });
    }

    checks
}

async fn check_devices(cfg: &mut Config, offline: bool) -> DiagnosticCheck {
    if offline {
        return DiagnosticCheck {
            id: "devices.fleet".into(),
            category: "devices".into(),
            status: DiagnosticStatus::Pass,
            summary: "Skipped fleet devices check in offline mode".into(),
            fixable: false,
            fixed: false,
            detail: "Pass without --offline to probe /v1/devices".into(),
        };
    }
    #[derive(Serialize, Deserialize)]
    struct CachedFleet {
        total: usize,
        online: Vec<String>,
    }
    let org_scope = cfg
        .org
        .clone()
        .or_else(|| store::acting(cfg, DEFAULT_BRAND).map(|id| id.owner))
        .unwrap_or_else(|| "default".into());
    let fleet_cache = crate::dx_cache::DxCache::default_dir();
    let fleet_key = crate::dx_cache::DxCache::scope_key(
        "doctor_devices",
        &org_scope,
        &crate::commands::network::active(cfg).name,
    );

    let probed = tokio::time::timeout(Duration::from_secs(8), async {
        let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
        let has_tok = seam
            .current_token()
            .ok()
            .is_some_and(|t| !t.trim().is_empty());
        if !has_tok {
            bail!("unauthenticated");
        }
        runtime::fetch_fleet_workers(&seam).await
    })
    .await;

    match probed {
        Ok(Ok(workers)) => {
            let online: Vec<String> = workers
                .iter()
                .filter(|w| w.online)
                .map(|w| w.name.clone())
                .collect();
            let _ = fleet_cache.put(
                &fleet_key,
                &CachedFleet {
                    total: workers.len(),
                    online: online.clone(),
                },
                crate::dx_cache::DEFAULT_FRESH_TTL,
                crate::dx_cache::DEFAULT_STALE_TTL,
            );
            DiagnosticCheck {
                id: "devices.fleet".into(),
                category: "devices".into(),
                status: DiagnosticStatus::Pass,
                summary: format!(
                    "{}/{} linked fleet worker(s) online",
                    online.len(),
                    workers.len()
                ),
                fixable: false,
                fixed: false,
                detail: if online.is_empty() {
                    "No online machines reported by /v1/devices".into()
                } else {
                    format!("Online workers: {}", online.join(", "))
                },
            }
        }
        Ok(Err(e)) if e.to_string().contains("unauthenticated") => DiagnosticCheck {
            id: "devices.fleet".into(),
            category: "devices".into(),
            status: DiagnosticStatus::Warn,
            summary: "Linked fleet check requires authentication".into(),
            fixable: false,
            fixed: false,
            detail: "Run 'hanzo login' to query /v1/devices".into(),
        },
        Ok(Err(e)) => {
            if let Some((cached, age)) = fleet_cache.get::<CachedFleet>(&fleet_key).into_any() {
                DiagnosticCheck {
                    id: "devices.fleet".into(),
                    category: "devices".into(),
                    status: DiagnosticStatus::Warn,
                    summary: format!(
                        "{}/{} linked fleet worker(s) online (cached {} ago)",
                        cached.online.len(),
                        cached.total,
                        crate::dx_cache::format_age(age)
                    ),
                    fixable: false,
                    fixed: false,
                    detail: format!("Could not reach /v1/devices ({e:#}); showing cached fleet"),
                }
            } else {
                DiagnosticCheck {
                    id: "devices.fleet".into(),
                    category: "devices".into(),
                    status: DiagnosticStatus::Warn,
                    summary: "Could not reach /v1/devices".into(),
                    fixable: false,
                    fixed: false,
                    detail: format!("{e:#}"),
                }
            }
        }
        Err(_) => {
            if let Some((cached, age)) = fleet_cache.get::<CachedFleet>(&fleet_key).into_any() {
                DiagnosticCheck {
                    id: "devices.fleet".into(),
                    category: "devices".into(),
                    status: DiagnosticStatus::Warn,
                    summary: format!(
                        "{}/{} linked fleet worker(s) online (cached {} ago)",
                        cached.online.len(),
                        cached.total,
                        crate::dx_cache::format_age(age)
                    ),
                    fixable: false,
                    fixed: false,
                    detail: "GET /v1/devices timed out after 8s; showing cached fleet".into(),
                }
            } else {
                DiagnosticCheck {
                    id: "devices.fleet".into(),
                    category: "devices".into(),
                    status: DiagnosticStatus::Warn,
                    summary: "Fleet worker probe timed out".into(),
                    fixable: false,
                    fixed: false,
                    detail: "GET /v1/devices timed out after 8s".into(),
                }
            }
        }
    }
}

fn check_gpu() -> DiagnosticCheck {
    let caps = runtime::probe_local_capabilities();
    if caps.gpu_count > 0 {
        DiagnosticCheck {
            id: "gpu.local".into(),
            category: "gpu".into(),
            status: DiagnosticStatus::Pass,
            summary: format!(
                "{}: {} GPU(s), {} GiB unified VRAM",
                caps.backend, caps.gpu_count, caps.vram_gib
            ),
            fixable: false,
            fixed: false,
            detail: format!(
                "Local acceleration ready (backend={}, gpus={}, vram_gib={})",
                caps.backend, caps.gpu_count, caps.vram_gib
            ),
        }
    } else {
        DiagnosticCheck {
            id: "gpu.local".into(),
            category: "gpu".into(),
            status: DiagnosticStatus::Pass,
            summary: "No local GPU detected (CPU fallback; cloud & fleet available)".into(),
            fixable: false,
            fixed: false,
            detail: format!(
                "Local capability probe: backend={}, gpus=0, vram_gib=0",
                caps.backend
            ),
        }
    }
}

async fn check_models(offline: bool) -> DiagnosticCheck {
    let engine_url = std::env::var("HANZO_ENGINE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| crate::commands::learn::DEFAULT_ENGINE_URL.to_string());
    let hub = crate::commands::engine::hf_hub_dir();
    let cache_note = if hub.is_dir() {
        format!("model cache at {}", hub.display())
    } else {
        "no local model cache yet".into()
    };

    if offline {
        return DiagnosticCheck {
            id: "models.engine".into(),
            category: "models".into(),
            status: DiagnosticStatus::Pass,
            summary: format!("Model cache checked ({cache_note}); engine probe skipped offline"),
            fixable: false,
            fixed: false,
            detail: format!(
                "Engine identity endpoint: {}/v1/learning/identity",
                engine_url.trim_end_matches('/')
            ),
        };
    }

    let url = format!(
        "{}/v1/learning/identity",
        engine_url.trim().trim_end_matches('/')
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(1500))
        .build();
    match client {
        Ok(c) => match c.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = resp.json::<serde_json::Value>().await.ok();
                let model = body
                    .as_ref()
                    .and_then(|v| {
                        v.get("model")
                            .or_else(|| v.get("model_id"))
                            .or_else(|| v.get("base_model"))
                            .and_then(serde_json::Value::as_str)
                    })
                    .unwrap_or("active");
                DiagnosticCheck {
                    id: "models.engine".into(),
                    category: "models".into(),
                    status: DiagnosticStatus::Pass,
                    summary: format!("Local engine responding on /v1/learning/identity ({model})"),
                    fixable: false,
                    fixed: false,
                    detail: format!("Reachable at {url}; {cache_note}"),
                }
            }
            Ok(resp) => DiagnosticCheck {
                id: "models.engine".into(),
                category: "models".into(),
                status: DiagnosticStatus::Warn,
                summary: format!("Local engine returned HTTP {} on /v1/learning/identity", resp.status()),
                fixable: false,
                fixed: false,
                detail: format!("Checked {url}; {cache_note}"),
            },
            Err(_) => DiagnosticCheck {
                id: "models.engine".into(),
                category: "models".into(),
                status: DiagnosticStatus::Warn,
                summary: "Local inference engine is not running".into(),
                fixable: false,
                fixed: false,
                detail: format!(
                    "No listener at {url} ({cache_note}); start one with 'hanzo model serve <model>'"
                ),
            },
        },
        Err(e) => DiagnosticCheck {
            id: "models.engine".into(),
            category: "models".into(),
            status: DiagnosticStatus::Warn,
            summary: "Unable to build HTTP client for engine probe".into(),
            fixable: false,
            fixed: false,
            detail: e.to_string(),
        },
    }
}

async fn check_runtimes(verify_releases: bool) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();
    for &(name, alt, repo) in RUNTIME_TOOLS {
        let id = format!("runtimes.{}", name.replace('-', "_"));
        let found = which::which(name).or_else(|_| which::which(alt));
        let Ok(path) = found else {
            checks.push(DiagnosticCheck {
                id,
                category: "runtimes".into(),
                status: DiagnosticStatus::Warn,
                summary: format!("{name}: not installed in PATH"),
                fixable: false,
                fixed: false,
                detail: format!("Binary `{name}` ({repo}) not found on PATH"),
            });
            continue;
        };
        match output(Command::new(&path).arg("--version"), 3).await {
            Ok(res) if res.status.success() && !res.stdout.is_empty() => {
                let text = String::from_utf8_lossy(&res.stdout);
                let version = text.lines().next().unwrap_or("unknown").trim().to_string();
                let mut check = DiagnosticCheck {
                    id,
                    category: "runtimes".into(),
                    status: DiagnosticStatus::Pass,
                    summary: format!("{name}: {version}"),
                    fixable: false,
                    fixed: false,
                    detail: path.display().to_string(),
                };
                if verify_releases {
                    if let Some(&(_, bin, vrepo, signer)) =
                        TOOLS.iter().find(|&&(t, l, _, _)| t == name || l == name)
                    {
                        match verify(&path, bin, vrepo, signer).await {
                            Ok(true) => {
                                check.detail =
                                    format!("{} (provenance-verified release)", path.display());
                            }
                            Ok(false) => {
                                check.status = DiagnosticStatus::Warn;
                                check.detail = format!(
                                    "{} (differs from latest release checksum)",
                                    path.display()
                                );
                            }
                            Err(e) => {
                                check.status = DiagnosticStatus::Fail;
                                check.detail = format!("{}: {e}", path.display());
                            }
                        }
                    }
                }
                checks.push(check);
            }
            _ => {
                checks.push(DiagnosticCheck {
                    id,
                    category: "runtimes".into(),
                    status: DiagnosticStatus::Warn,
                    summary: format!(
                        "{name}: installed at {}, version probe failed",
                        path.display()
                    ),
                    fixable: false,
                    fixed: false,
                    detail: format!("Could not read `{}` --version", path.display()),
                });
            }
        }
    }
    checks
}

async fn check_endpoints(cfg: &Config, offline: bool) -> Vec<DiagnosticCheck> {
    let base = std::env::var("HANZO_API_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| crate::commands::network::active(cfg).api);
    let base = base.trim().trim_end_matches('/');

    let probes = [
        ("endpoints.flow", "Flow", "/v1/flow/status"),
        ("endpoints.machines", "Machines", "/v1/devices"),
        ("endpoints.research", "Research", "/v1/research/runs"),
    ];

    if offline {
        return probes
            .iter()
            .map(|&(id, label, path)| DiagnosticCheck {
                id: id.into(),
                category: "endpoints".into(),
                status: DiagnosticStatus::Pass,
                summary: format!("{label} ({path}): skipped in offline mode"),
                fixable: false,
                fixed: false,
                detail: format!("Target origin: {base}{path}"),
            })
            .collect();
    }

    let client = match hanzo_client::tls_builder()
        .timeout(Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return vec![DiagnosticCheck {
                id: "endpoints.client".into(),
                category: "endpoints".into(),
                status: DiagnosticStatus::Warn,
                summary: "Unable to initialize HTTP client for endpoint probes".into(),
                fixable: false,
                fixed: false,
                detail: e.to_string(),
            }];
        }
    };

    let mut checks = Vec::with_capacity(probes.len());
    for &(id, label, path) in &probes {
        let url = format!("{base}{path}");
        match client.get(&url).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if (200..300).contains(&code) || matches!(code, 401 | 403) {
                    checks.push(DiagnosticCheck {
                        id: id.into(),
                        category: "endpoints".into(),
                        status: DiagnosticStatus::Pass,
                        summary: format!("{label} endpoint reachable ({path} -> HTTP {code})"),
                        fixable: false,
                        fixed: false,
                        detail: url,
                    });
                } else {
                    checks.push(DiagnosticCheck {
                        id: id.into(),
                        category: "endpoints".into(),
                        status: DiagnosticStatus::Warn,
                        summary: format!("{label} endpoint returned HTTP {code} ({path})"),
                        fixable: false,
                        fixed: false,
                        detail: url,
                    });
                }
            }
            Err(e) => {
                checks.push(DiagnosticCheck {
                    id: id.into(),
                    category: "endpoints".into(),
                    status: DiagnosticStatus::Warn,
                    summary: format!("{label} endpoint unreachable ({path})"),
                    fixable: false,
                    fixed: false,
                    detail: format!("{url}: {e}"),
                });
            }
        }
    }
    checks
}

fn check_project() -> DiagnosticCheck {
    match runtime::discover_cwd_project() {
        Ok(Some(loaded)) => {
            let name = loaded.config.project.name.as_deref().unwrap_or("unnamed");
            DiagnosticCheck {
                id: "project.config".into(),
                category: "project".into(),
                status: DiagnosticStatus::Pass,
                summary: format!(
                    "Valid hanzo.toml ({name}, sha256:{})",
                    &loaded.config_sha256[..12]
                ),
                fixable: false,
                fixed: false,
                detail: format!(
                    "Loaded {} (ledger={}, vram={})",
                    loaded.path.display(),
                    loaded.config.science.ledger,
                    loaded.config.compute.vram.as_deref().unwrap_or("unset")
                ),
            }
        }
        Ok(None) => DiagnosticCheck {
            id: "project.config".into(),
            category: "project".into(),
            status: DiagnosticStatus::Pass,
            summary: "No hanzo.toml in current directory tree".into(),
            fixable: false,
            fixed: false,
            detail: "Optional; run 'hanzo init' to scaffold a project hanzo.toml".into(),
        },
        Err(e) => DiagnosticCheck {
            id: "project.config".into(),
            category: "project".into(),
            status: DiagnosticStatus::Fail,
            summary: "Invalid hanzo.toml configuration".into(),
            fixable: false,
            fixed: false,
            detail: format!("{e:#}"),
        },
    }
}

pub async fn run(
    cfg: &mut Config,
    verify_releases: bool,
    offline: bool,
    share: bool,
    fix: bool,
    as_json: bool,
) -> Result<()> {
    let mut checks = Vec::new();

    // 1. auth
    checks.extend(check_auth(cfg, offline, fix).await);
    // 2. devices
    checks.push(check_devices(cfg, offline).await);
    // 3. gpu
    checks.push(check_gpu());
    // 4. models
    checks.push(check_models(offline).await);
    // 5. runtimes
    checks.extend(check_runtimes(verify_releases).await);
    // 6. endpoints
    checks.extend(check_endpoints(cfg, offline).await);
    // 7. project
    checks.push(check_project());
    // 8. permissions & state
    let home = home_dir_resolved();
    let hanzo_home = home.join(".hanzo");
    let state_dir = runtime::jobs::state_dir();
    checks.extend(check_permissions_and_state(&hanzo_home, &state_dir, fix));
    checks.push(check_git_ssh_config(&home, fix));

    // Local 3-layer lifecycle diagnostics
    if let Ok(local_diag) = crate::commands::lifecycle::doctor_checks(cfg).await {
        for check in &local_diag.checks {
            let status = match check.status.to_ascii_lowercase().as_str() {
                "fail" | "failed" | "error" => DiagnosticStatus::Fail,
                "warn" | "warning" => DiagnosticStatus::Warn,
                _ => DiagnosticStatus::Pass,
            };
            checks.push(DiagnosticCheck {
                id: format!(
                    "lifecycle.{}.{}",
                    check.layer.to_ascii_lowercase(),
                    check
                        .name
                        .to_ascii_lowercase()
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                        .collect::<String>()
                ),
                category: "runtimes".into(),
                status,
                summary: format!("[{}] {}", check.layer, check.name),
                fixable: false,
                fixed: false,
                detail: check.detail.clone(),
            });
        }
    }

    // Local runtime resource, image, and configuration diagnostics
    for check in crate::commands::up::diagnose::checks().await {
        let status = match check.status {
            "fail" => DiagnosticStatus::Fail,
            "warn" => DiagnosticStatus::Warn,
            _ => DiagnosticStatus::Pass,
        };
        checks.push(DiagnosticCheck {
            id: format!(
                "runtime.{}",
                check
                    .name
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect::<String>()
            ),
            category: "runtimes".into(),
            status,
            summary: check.name.to_string(),
            fixable: false,
            fixed: false,
            detail: check.detail,
        });
    }

    // Local host kubeconfig / ports / sockets diagnostics
    for line in host::run_local_host_diagnostics().await {
        let status = match line.status.trim() {
            "FAIL" => DiagnosticStatus::Fail,
            "WARN" => DiagnosticStatus::Warn,
            _ => DiagnosticStatus::Pass,
        };
        checks.push(DiagnosticCheck {
            id: format!(
                "host.{}",
                line.label
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect::<String>()
            ),
            category: "permissions".into(),
            status,
            summary: line.label,
            fixable: false,
            fixed: false,
            detail: line.detail,
        });
    }

    let report = DoctorReport::from_checks(checks, offline, fix);

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Hanzo installation & environment diagnostics");
        for c in &report.checks {
            let fixed_note = if c.fixed { " [FIXED]" } else { "" };
            println!(
                "{} [{:<11}] {}{fixed_note} — {}",
                c.status.tag(),
                c.category,
                c.summary,
                c.detail
            );
        }
        println!(
            "\nSummary: {} pass, {} warn, {} fail, {} fixed",
            report.pass_count, report.warn_count, report.fail_count, report.fixed_count
        );
        if report.checks.iter().any(|c| c.fixable && !c.fixed) {
            println!("Tip: run 'hanzo doctor --fix' to repair safe local issues.");
        }
    }

    if share {
        share_report(&[]).await?;
    }
    if report.fail_count != 0 {
        bail!("{} diagnostic check(s) failed", report.fail_count);
    }
    Ok(())
}

pub async fn share_report(args: &[String]) -> Result<()> {
    let dev_bin = which::which("dev").context(
        "the Hanzo agent engine is not installed; run: curl -fsSL https://hanzo.sh | sh",
    )?;
    let status = Command::new(dev_bin)
        .arg("report")
        .args(args)
        .status()
        .await
        .context("failed to run `dev report`")?;
    if !status.success() {
        bail!("`dev report` exited with status {status}");
    }
    Ok(())
}

/// Format a concise summary of `hanzo-mcp doctor --json` covering native computer
/// control, MCP client wiring, and ZAP/browser extension connectivity.
#[allow(dead_code)]
pub(crate) fn summarize_mcp_doctor(report: &serde_json::Value) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(comp) = report.get("computer") {
        let native = comp
            .get("native_available")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let ax = comp
            .get("accessibility_granted")
            .and_then(serde_json::Value::as_bool);
        let screen = comp
            .get("screen_recording_granted")
            .and_then(serde_json::Value::as_bool);
        let detail = comp
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let tag = if native && ax != Some(false) && screen != Some(false) {
            "OK  "
        } else {
            "WARN"
        };
        lines.push(format!("{tag} Computer Control: {detail}"));
    }
    if let Some(clients) = report.get("clients").and_then(serde_json::Value::as_array) {
        let total = clients.len();
        let registered = clients
            .iter()
            .filter(|c| c.get("registered").and_then(serde_json::Value::as_bool) == Some(true))
            .count();
        let computer_ready = clients
            .iter()
            .filter(|c| {
                c.get("computer_enabled")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
            })
            .count();
        let missing_computer: Vec<&str> = clients
            .iter()
            .filter(|c| {
                c.get("registered").and_then(serde_json::Value::as_bool) == Some(true)
                    && c.get("computer_enabled")
                        .and_then(serde_json::Value::as_bool)
                        == Some(false)
            })
            .filter_map(|c| c.get("client").and_then(serde_json::Value::as_str))
            .collect();
        if !missing_computer.is_empty() {
            lines.push(format!(
                "WARN MCP Clients: {registered}/{total} registered, but {} lack native computer control — run `hanzo agent mcp install all`",
                missing_computer.join(", ")
            ));
        } else if registered == 0 {
            lines.push(
                "WARN MCP Clients: none registered — run `hanzo agent mcp install all`".into(),
            );
        } else {
            lines.push(format!(
                "OK   MCP Clients: {registered}/{total} registered ({computer_ready} with native computer control)"
            ));
        }
    }
    if let Some(ext) = report.get("extension") {
        let connected = ext
            .get("connected")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if connected {
            let tabs = ext
                .get("tab_count")
                .and_then(serde_json::Value::as_u64)
                .map(|n| format!("{n} tabs"))
                .unwrap_or_else(|| "connected".into());
            lines.push(format!("OK   Browser Extension (ZAP): {tabs}"));
        } else {
            let hint = ext
                .pointer("/diagnostic/hint")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(
                    "open Chrome with the Hanzo Browser Extension or run `hanzo agent mcp doctor --fix`",
                );
            lines.push(format!(
                "INFO Browser Extension (ZAP): not connected — {hint}"
            ));
        }
    }
    lines
}

/// Detect token expiry or org/auth drift between active CLI identity and local
/// background machine-link services (`beat` / `hanzod`).
fn check_machine_link_alignment(cfg: &Config) -> Vec<String> {
    let active_id = store::acting(cfg, DEFAULT_BRAND);
    let active_org = cfg
        .org
        .as_deref()
        .map(str::to_string)
        .or_else(|| active_id.as_ref().map(|id| id.owner.clone()));

    let mut lines = Vec::new();
    let Some(home) = dirs::home_dir() else {
        return lines;
    };
    let log_candidates = [
        home.join("Library/Logs/Hanzo/beat.err.log"),
        home.join("Library/Logs/Hanzo/beat.log"),
        home.join("Library/Logs/Hanzo/hanzod.err.log"),
        home.join(".hanzo/logs/beat.err.log"),
        home.join(".hanzo/logs/hanzod.err.log"),
    ];
    let mut combined_tail = String::new();
    for path in &log_candidates {
        let fresh = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(3600));
        if !fresh {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(path) {
            let start = raw.len().saturating_sub(4096);
            combined_tail.push_str(&raw[start..]);
            combined_tail.push('\n');
        }
    }
    lines.extend(diagnose_beat_log(
        active_id.as_ref().map(|id| id.to_string()).as_deref(),
        active_org.as_deref(),
        &combined_tail,
    ));
    lines
}

pub(crate) fn diagnose_beat_log(
    active_identity: Option<&str>,
    active_org: Option<&str>,
    log_tail: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    if log_tail.trim().is_empty() {
        return out;
    }
    let mut beat_identity: Option<String> = None;
    let mut saw_auth_failure = false;
    for line in log_tail.lines().rev() {
        let lower = line.to_lowercase();
        if lower.contains("401")
            || lower.contains("unauthorized")
            || lower.contains("could not refresh the ")
            || lower.contains("session has ended")
            || lower.contains("signed out")
        {
            saw_auth_failure = true;
        }
        if beat_identity.is_none() {
            if let Some(idx) = line.find("could not refresh the ") {
                let rest = &line[idx + "could not refresh the ".len()..];
                if let Some(tok) = rest.split_whitespace().next() {
                    if tok.contains('/') {
                        beat_identity = Some(tok.to_string());
                    }
                }
            }
        }
    }
    if let (Some(beat_id), Some(active_org)) = (beat_identity.as_deref(), active_org) {
        if let Some((beat_org, _)) = beat_id.split_once('/') {
            if beat_org != active_org {
                out.push(format!(
                    "WARN Machine Link: background beat is running under `{beat_id}` (org `{beat_org}`), which differs from active org `{active_org}` ({}) — machines only appear in the org they beat into; sign in to `{active_org}` and restart beat/hanzod",
                    active_identity.unwrap_or(active_org),
                ));
                return out;
            }
        }
    }
    if saw_auth_failure {
        #[cfg(target_os = "macos")]
        let restart = "launchctl kickstart -k gui/$(id -u)/ai.hanzo.hanzod";
        #[cfg(not(target_os = "macos"))]
        let restart = "restart your hanzod service";
        out.push(format!(
            "WARN Machine Link: recent hanzod logs show auth failure (401 / refresh error) — run `hanzo login` then `{restart}`"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn integrity_comparison_reads_bytes_not_filenames() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, b"release").unwrap();
        std::fs::write(&b, b"release").unwrap();
        assert_eq!(digest(&a).unwrap(), digest(&b).unwrap());
        std::fs::write(&b, b"changed").unwrap();
        assert_ne!(digest(&a).unwrap(), digest(&b).unwrap());
    }

    #[test]
    fn summarizes_mcp_doctor_report_and_flags_missing_computer() {
        let report = json!({
            "computer": {
                "native_available": true,
                "accessibility_granted": true,
                "screen_recording_granted": true,
                "detail": "native Quartz ready"
            },
            "clients": [
                {"client": "hanzo", "registered": true, "computer_enabled": true},
                {"client": "cursor", "registered": true, "computer_enabled": false}
            ],
            "extension": { "connected": true, "tab_count": 4 }
        });
        let lines = summarize_mcp_doctor(&report);
        assert!(lines
            .iter()
            .any(|l| l.starts_with("OK   Computer Control:")));
        assert!(lines
            .iter()
            .any(|l| l.contains("cursor lack native computer control")));
        assert!(lines.iter().any(|l| l.contains("4 tabs")));
    }

    #[test]
    fn detects_cross_org_beat_drift_and_401_auth_failure() {
        let log = "warn: could not refresh the admin/z credential (503) — sending expired token\n401 Unauthorized";
        let drift = diagnose_beat_log(Some("hanzo/z"), Some("hanzo"), log);
        assert_eq!(drift.len(), 1);
        assert!(drift[0].contains("org `admin`"));
        assert!(drift[0].contains("active org `hanzo`"));

        let same_org = diagnose_beat_log(Some("hanzo/z"), Some("hanzo"), "HTTP 401 Unauthorized");
        assert_eq!(same_org.len(), 1);
        assert!(same_org[0].contains("auth failure"));
    }

    #[test]
    fn tools_list_checks_hanzo_without_standalone_gen_or_legacy_dev_binaries() {
        assert!(TOOLS
            .iter()
            .any(|(name, _, repo, _)| *name == "hanzo" && *repo == "hanzoai/cli"));
        assert!(
            !TOOLS.iter().any(|(name, bin, repo, _)| *name == "hanzo-gen"
                || *bin == "gen"
                || *repo == "hanzoai/gen")
        );
        assert!(!TOOLS
            .iter()
            .any(|(name, bin, repo, _)| *name == "dev" || *bin == "dev" || *repo == "hanzoai/dev"));
    }

    #[test]
    fn doctor_fix_tightens_permissive_credentials_and_repairs_state_dir_and_corrupt_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let hanzo_home = dir.path().join(".hanzo");
        let state_dir = hanzo_home.join("state");
        std::fs::create_dir_all(&hanzo_home).unwrap();

        let cred_file = hanzo_home.join("credentials");
        std::fs::write(&cred_file, "{}\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Before --fix: detects permissive credentials and missing state dir.
        #[cfg(unix)]
        {
            let c_before = check_credential_permissions(std::slice::from_ref(&cred_file), false);
            assert_eq!(c_before.status, DiagnosticStatus::Warn);
            assert!(c_before.fixable && !c_before.fixed);

            let c_after = check_credential_permissions(std::slice::from_ref(&cred_file), true);
            assert_eq!(c_after.status, DiagnosticStatus::Pass);
            assert!(c_after.fixable && c_after.fixed);

            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cred_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let s_before = check_permissions_and_state(&hanzo_home, &state_dir, false);
        assert_eq!(s_before[0].status, DiagnosticStatus::Warn);
        assert!(s_before[0].fixable && !s_before[0].fixed);

        let s_after = check_permissions_and_state(&hanzo_home, &state_dir, true);
        assert_eq!(s_after[0].status, DiagnosticStatus::Pass);
        assert!(s_after[0].fixed);
        assert!(state_dir.is_dir());

        // Write corrupt SSE cursor (control bytes + multiline) and verify --fix removes it.
        let cursor = state_dir.join("sse-cursor");
        std::fs::write(&cursor, b"bad\x00cursor\nline2").unwrap();
        let cur_before = check_permissions_and_state(&hanzo_home, &state_dir, false);
        assert_eq!(cur_before[1].status, DiagnosticStatus::Warn);
        assert!(cur_before[1].fixable && !cur_before[1].fixed);

        let cur_after = check_permissions_and_state(&hanzo_home, &state_dir, true);
        assert_eq!(cur_after[1].status, DiagnosticStatus::Pass);
        assert!(cur_after[1].fixed);
        assert!(!cursor.exists());

        // git-ssh config check before & after --fix.
        let git_before = check_git_ssh_config(dir.path(), false);
        assert_eq!(git_before.status, DiagnosticStatus::Warn);
        assert!(git_before.fixable && !git_before.fixed);

        let git_after = check_git_ssh_config(dir.path(), true);
        assert_eq!(git_after.status, DiagnosticStatus::Pass);
        assert!(git_after.fixed);

        let git_again = check_git_ssh_config(dir.path(), false);
        assert_eq!(git_again.status, DiagnosticStatus::Pass);
        assert!(!git_again.fixable);
        let global_cfg = std::fs::read_to_string(dir.path().join(".gitconfig")).unwrap();
        assert!(global_cfg.contains("git-ssh"));
    }

    #[tokio::test]
    async fn check_auth_offline_uses_acting_identity_for_org_override_and_exact_pin() {
        let mut cfg = Config::default();
        cfg.auth.identities.push(crate::config::StoredIdentity {
            brand: DEFAULT_BRAND.into(),
            owner: "admin".into(),
            name: "z".into(),
        });
        cfg.auth.identities.push(crate::config::StoredIdentity {
            brand: DEFAULT_BRAND.into(),
            owner: "hanzo".into(),
            name: "z".into(),
        });
        cfg.auth
            .active
            .insert(DEFAULT_BRAND.into(), "admin/z".into());
        cfg.auth
            .active_in
            .entry(DEFAULT_BRAND.into())
            .or_default()
            .insert("hanzo".into(), "z".into());

        // 1. `--as hanzo` resolves to acting identity `hanzo/z` (org=hanzo), not `admin/z`.
        cfg.org = Some("hanzo".into());
        let checks = check_auth(&mut cfg, true, false).await;
        let iam = checks.iter().find(|c| c.id == "auth.iam").unwrap();
        assert_eq!(iam.status, DiagnosticStatus::Pass);
        assert!(
            iam.summary.contains("hanzo/z") && iam.summary.contains("org=hanzo"),
            "unexpected summary: {}",
            iam.summary
        );

        // 2. `--as hanzo/z` pin normalizes org to `hanzo` and resolves to `hanzo/z`.
        cfg.org = Some("hanzo/z".into());
        let checks = check_auth(&mut cfg, true, false).await;
        let iam = checks.iter().find(|c| c.id == "auth.iam").unwrap();
        assert_eq!(iam.status, DiagnosticStatus::Pass);
        assert!(
            iam.summary.contains("hanzo/z") && iam.summary.contains("org=hanzo"),
            "unexpected summary: {}",
            iam.summary
        );
        assert_eq!(cfg.org.as_deref(), Some("hanzo"));
    }
}
