//! Unified Hanzo CLI home paths (`~/.hanzo/`, overridable via `HANZO_HOME`).
//!
//! One home for every CLI and `hanzod` artifact:
//! - `~/.hanzo/config.toml` — CLI configuration
//! - `~/.hanzo/auth/source-key.ed25519` — shared machine Ed25519 identity key
//! - `~/.hanzo/node/` — `hanzod` socket, pid, log, participation, receipts
//! - `~/.hanzo/cache/` — memory bank & local caches
//! - `~/.hanzo/term/` — terminal page bundle
//!
//! Legacy XDG locations (`~/.config/hanzo/`, `~/.local/share/hanzo/`) remain
//! readable as safe fallbacks when `HANZO_HOME` is not explicitly overridden so
//! existing auth sessions, configs, and linked machine keys keep working without
//! re-linking.

use anyhow::{Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static MIGRATE_SEQ: AtomicU64 = AtomicU64::new(0);

fn resolve_home(override_home: Option<&str>, user_home: Option<PathBuf>) -> PathBuf {
    if let Some(trimmed) = override_home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }
    user_home
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".hanzo")
}

/// True when `HANZO_HOME` is explicitly set to a non-empty path.
pub(crate) fn is_custom_home() -> bool {
    std::env::var("HANZO_HOME")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

/// True when `HANZO_DATA_DIR` is explicitly set to a non-empty path.
pub(crate) fn is_custom_data_dir() -> bool {
    std::env::var("HANZO_DATA_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
}

/// Canonical Hanzo home directory: `$HANZO_HOME` when set, else `~/.hanzo`.
pub(crate) fn hanzo_home() -> PathBuf {
    resolve_home(std::env::var("HANZO_HOME").ok().as_deref(), user_home_dir())
}

/// Canonical CLI config file (`~/.hanzo/config.toml`).
pub(crate) fn config_path() -> PathBuf {
    hanzo_home().join("config.toml")
}

/// Legacy config directories (`$XDG_CONFIG_HOME/hanzo`, `~/.config/hanzo`).
pub(crate) fn legacy_config_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(xdg).join("hanzo"));
    } else if let Some(d) = dirs::config_dir() {
        out.push(d.join("hanzo"));
    }
    if let Some(h) = user_home_dir() {
        let p = h.join(".config").join("hanzo");
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Legacy data directories (`$XDG_DATA_HOME/hanzo`, `~/.local/share/hanzo`).
pub(crate) fn legacy_data_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(xdg).join("hanzo"));
    } else if let Some(d) = dirs::data_local_dir() {
        out.push(d.join("hanzo"));
    }
    if let Some(h) = user_home_dir() {
        let p = h.join(".local").join("share").join("hanzo");
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Existing legacy `config.toml` fallback path when `~/.hanzo/config.toml` does not yet exist.
pub(crate) fn legacy_config_fallback() -> Option<PathBuf> {
    if is_custom_home() {
        return None;
    }
    legacy_config_dirs()
        .into_iter()
        .map(|d| d.join("config.toml"))
        .find(|p| p.is_file())
}

/// Shared auth and machine key directory (`~/.hanzo/auth`).
pub(crate) fn auth_dir() -> PathBuf {
    hanzo_home().join("auth")
}

/// Canonical `hanzod` node state directory: `$HANZO_DATA_DIR` if set, else `~/.hanzo/node`.
pub(crate) fn node_dir_path() -> PathBuf {
    if let Ok(override_dir) = std::env::var("HANZO_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    hanzo_home().join("node")
}

/// Resolve a file under `~/.hanzo/node/<name>`, falling back read-only to
/// `~/.hanzo/<name>` (where some `hanzod` builds bind `hanzod.zap.sock`) and
/// legacy `~/.local/share/hanzo/<name>` when absent and `HANZO_DATA_DIR` is not
/// explicitly overridden.
pub(crate) fn resolve_existing_node_file(name: &str) -> PathBuf {
    let primary = node_dir_path().join(name);
    if primary.exists() || is_custom_data_dir() {
        return primary;
    }
    let home_root = hanzo_home().join(name);
    if home_root.exists() {
        return home_root;
    }
    if is_custom_home() {
        return primary;
    }
    for dir in legacy_data_dirs() {
        let cand = dir.join(name);
        if cand.exists() {
            return cand;
        }
    }
    primary
}

/// Read-only lookup for an existing machine Ed25519 key (`~/.hanzo/auth/source-key.ed25519`
/// with fallback to legacy `~/.config/hanzo/source-key.ed25519`).
pub(crate) fn existing_machine_key_path() -> Option<PathBuf> {
    let primary = auth_dir().join("source-key.ed25519");
    if primary.is_file() {
        return Some(primary);
    }
    if is_custom_home() {
        return None;
    }
    for dir in legacy_config_dirs().into_iter().chain(legacy_data_dirs()) {
        let cand = dir.join("source-key.ed25519");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Atomic one-time copy from legacy locations into `dest` without clobbering.
pub(crate) fn migrate_file_once(
    dest: &Path,
    legacy_sources: &[PathBuf],
    private: bool,
) -> Result<bool> {
    if dest.exists() {
        return Ok(false);
    }
    let Some(src) = legacy_sources.iter().find(|p| *p != dest && p.is_file()) else {
        return Ok(false);
    };
    let bytes = std::fs::read(src).with_context(|| format!("reading legacy {}", src.display()))?;
    #[cfg(not(unix))]
    let _ = private;
    if let Some(parent) = dest.parent() {
        #[cfg(unix)]
        let created = !parent.exists();
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        #[cfg(unix)]
        if created && private {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let seq = MIGRATE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_file_name(format!(
        ".{}.migrate.{}.{}.tmp",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id(),
        seq
    ));
    #[cfg(unix)]
    let mode = if private { 0o600 } else { 0o644 };
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    match std::fs::hard_link(&tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            Ok(false)
        }
        Err(_) => {
            if dest.exists() {
                let _ = std::fs::remove_file(&tmp);
                Ok(false)
            } else if let Err(e) = std::fs::rename(&tmp, dest) {
                let _ = std::fs::remove_file(&tmp);
                Err(e.into())
            } else {
                Ok(true)
            }
        }
    }
}

/// Canonical machine Ed25519 key path (`~/.hanzo/auth/source-key.ed25519`),
/// atomically migrating once (mode `0600`) from legacy `~/.config/hanzo/source-key.ed25519`
/// if present so existing linked machines keep their exact identity.
pub(crate) fn machine_key_path() -> Result<PathBuf> {
    let dir = auth_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let dest = dir.join("source-key.ed25519");
    if !dest.exists() && !is_custom_home() {
        let sources: Vec<PathBuf> = legacy_config_dirs()
            .into_iter()
            .chain(legacy_data_dirs())
            .map(|d| d.join("source-key.ed25519"))
            .collect();
        let _ = migrate_file_once(&dest, &sources, true);
    }
    Ok(dest)
}

/// Canonical machine FIPS 204 ML-DSA-65 seed path (`~/.hanzo/auth/source-key.mldsa65`, mode `0600`).
pub(crate) fn machine_mldsa65_key_path() -> Result<PathBuf> {
    let dir = auth_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir.join("source-key.mldsa65"))
}

/// Canonical cache directory (`~/.hanzo/cache`).
pub(crate) fn cache_dir() -> PathBuf {
    hanzo_home().join("cache")
}

/// Canonical terminal bundle directory (`~/.hanzo/term`).
pub(crate) fn term_dir() -> PathBuf {
    hanzo_home().join("term")
}

/// Canonical telemetry state directory (`~/.hanzo/`).
pub(crate) fn telemetry_dir() -> PathBuf {
    let primary = hanzo_home();
    if primary.join("telemetry-id").is_file() || is_custom_home() {
        return primary;
    }
    for dir in legacy_data_dirs() {
        if dir.join("telemetry-id").is_file() {
            return dir;
        }
    }
    primary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hanzo_home_defaults_to_dot_hanzo_and_respects_override() {
        let user_home = PathBuf::from("/home/alice");
        assert_eq!(
            resolve_home(None, Some(user_home.clone())),
            PathBuf::from("/home/alice/.hanzo")
        );
        assert_eq!(
            resolve_home(Some("   "), Some(user_home.clone())),
            PathBuf::from("/home/alice/.hanzo")
        );
        assert_eq!(
            resolve_home(Some(" /data/hanzo "), Some(user_home)),
            PathBuf::from("/data/hanzo")
        );
    }

    #[test]
    fn migrate_file_once_copies_with_0600_and_never_clobbers() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy/source-key.ed25519");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, b"ed25519-key-bytes").unwrap();

        let dest = dir.path().join("dot_hanzo/auth/source-key.ed25519");
        assert!(migrate_file_once(&dest, std::slice::from_ref(&legacy), true).unwrap());
        assert_eq!(std::fs::read(&dest).unwrap(), b"ed25519-key-bytes");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        std::fs::write(&dest, b"updated").unwrap();
        assert!(!migrate_file_once(&dest, std::slice::from_ref(&legacy), true).unwrap());
        assert_eq!(std::fs::read(&dest).unwrap(), b"updated");
    }
}
