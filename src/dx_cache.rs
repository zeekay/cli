//! Event-driven stale-while-revalidate JSON disk cache (`~/.hanzo/cache/dx/`).
//!
//! Zero background polling daemons: entries are written on live CLI reads and
//! consulted on subsequent reads (`--cached`, fresh hits, or transient 5xx/timeout
//! fallbacks). Filenames are SHA-256 hashes of `(namespace, scope, key)` so org
//! or user identifiers never leak into paths; callers store only non-secret
//! metadata (never tokens). Writes are OS-flocked and atomic (`0700`/`0600`).

use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CACHE_VERSION: u32 = 1;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default fresh window before a cached read is considered stale.
pub(crate) const DEFAULT_FRESH_TTL: Duration = Duration::from_secs(30);
/// Default stale fallback window for transient API outages or `--cached` reads.
pub(crate) const DEFAULT_STALE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry<T> {
    version: u32,
    fetched_at: u64,
    fresh_ttl_secs: u64,
    stale_ttl_secs: u64,
    value: T,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CacheLookup<T> {
    Fresh { value: T, age_secs: u64 },
    Stale { value: T, age_secs: u64 },
    Miss,
}

impl<T> CacheLookup<T> {
    pub(crate) fn into_any(self) -> Option<(T, u64)> {
        match self {
            Self::Fresh { value, age_secs } | Self::Stale { value, age_secs } => {
                Some((value, age_secs))
            }
            Self::Miss => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DxCache {
    dir: PathBuf,
}

impl DxCache {
    pub(crate) fn default_dir() -> Self {
        Self::at(crate::paths::cache_dir().join("dx"))
    }

    pub(crate) fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub(crate) fn scope_key(namespace: &str, scope: &str, key: &str) -> String {
        let mut h = Sha256::new();
        for part in [
            namespace.as_bytes(),
            b"\0",
            scope.as_bytes(),
            b"\0",
            key.as_bytes(),
        ] {
            h.update(part);
        }
        let mut hex = String::with_capacity(64);
        for b in h.finalize() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        let safe = if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
            key.to_string()
        } else {
            Self::scope_key("raw", "default", key)
        };
        self.dir.join(format!("{safe}.json"))
    }

    pub(crate) fn get<T: DeserializeOwned>(&self, key: &str) -> CacheLookup<T> {
        self.get_at(key, now_unix())
    }

    pub(crate) fn get_at<T: DeserializeOwned>(&self, key: &str, now: u64) -> CacheLookup<T> {
        let Ok(bytes) = std::fs::read(self.entry_path(key)) else {
            return CacheLookup::Miss;
        };
        let Ok(entry) = serde_json::from_slice::<CacheEntry<T>>(&bytes) else {
            return CacheLookup::Miss;
        };
        if entry.version != CACHE_VERSION {
            return CacheLookup::Miss;
        }
        let age_secs = now.saturating_sub(entry.fetched_at);
        if age_secs <= entry.fresh_ttl_secs {
            CacheLookup::Fresh {
                value: entry.value,
                age_secs,
            }
        } else if age_secs <= entry.stale_ttl_secs {
            CacheLookup::Stale {
                value: entry.value,
                age_secs,
            }
        } else {
            CacheLookup::Miss
        }
    }

    pub(crate) fn put<T: Serialize>(
        &self,
        key: &str,
        value: &T,
        fresh_ttl: Duration,
        stale_ttl: Duration,
    ) -> Result<()> {
        self.put_at(key, value, fresh_ttl, stale_ttl, now_unix())
    }

    pub(crate) fn put_at<T: Serialize>(
        &self,
        key: &str,
        value: &T,
        fresh_ttl: Duration,
        stale_ttl: Duration,
        now: u64,
    ) -> Result<()> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        let path = self.entry_path(key);
        let _guard = crate::config::Lock::acquire(&path)
            .with_context(|| format!("locking cache entry {}", path.display()))?;
        let fresh_secs = fresh_ttl.as_secs();
        let entry = CacheEntry {
            version: CACHE_VERSION,
            fetched_at: now,
            fresh_ttl_secs: fresh_secs,
            stale_ttl_secs: stale_ttl.as_secs().max(fresh_secs),
            value,
        };
        write_atomic_private(&path, &serde_json::to_vec(&entry)?)
    }

    pub(crate) fn invalidate(&self, key: &str) {
        let path = self.entry_path(key);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(hanzo_identity::lock::lock_path(&path));
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_atomic_private(dest: &Path, bytes: &[u8]) -> Result<()> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_file_name(format!(
        ".{}.{}.{}.tmp",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("dx"),
        std::process::id(),
        seq
    ));
    let res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.into()
    })
}

pub(crate) fn format_age(age_secs: u64) -> String {
    if age_secs < 60 {
        format!("{age_secs}s")
    } else if age_secs < 3600 {
        format!("{}m", age_secs / 60)
    } else if age_secs < 86_400 {
        format!("{}h", age_secs / 3600)
    } else {
        format!("{}d", age_secs / 86_400)
    }
}

/// True on transient outages (`502`/`503`/`504`/`500`/`429`, timeout, connect/reset);
/// `401`/`403`/`Ended`/`Spent` always return `false`.
pub(crate) fn is_transient_error(err: &anyhow::Error) -> bool {
    if err.is::<crate::iam::store::Ended>() || err.is::<crate::iam::oauth::Spent>() {
        return false;
    }
    if err.is::<crate::iam::oauth::Transient>() || err.is::<crate::iam::oauth::Unsent>() {
        return true;
    }
    if let Some(http) = err.downcast_ref::<crate::commands::product::HttpStatusError>() {
        return matches!(http.status, 408 | 429 | 500 | 502 | 503 | 504);
    }
    for cause in err.chain() {
        if let Some(req) = cause.downcast_ref::<reqwest::Error>() {
            if req.is_timeout() || req.is_connect() || req.is_request() || req.is_body() {
                return true;
            }
            if let Some(st) = req.status() {
                return matches!(st.as_u16(), 408 | 429 | 500 | 502 | 503 | 504);
            }
        }
        if let Some(ioe) = cause.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::*;
            if matches!(
                ioe.kind(),
                ConnectionRefused
                    | ConnectionReset
                    | ConnectionAborted
                    | TimedOut
                    | UnexpectedEof
                    | BrokenPipe
            ) {
                return true;
            }
        }
    }
    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("401") || msg.contains("403") || msg.contains("signed out") {
        return false;
    }
    const NEEDLES: &[&str] = &[
        "502",
        "503",
        "504",
        "429",
        "timed out",
        "timeout",
        "connection reset",
        "connection refused",
        "error sending request",
        "temporarily unreachable",
        "bad gateway",
        "service unavailable",
        "gateway timeout",
    ];
    NEEDLES.iter().any(|n| msg.contains(n))
}

pub(crate) fn transient_status_label(err: &anyhow::Error) -> String {
    if let Some(http) = err.downcast_ref::<crate::commands::product::HttpStatusError>() {
        return http.status.to_string();
    }
    let msg = format!("{err:#}");
    for code in ["502", "503", "504", "500", "429", "408"] {
        if msg.contains(code) {
            return code.to_string();
        }
    }
    let lc = msg.to_ascii_lowercase();
    if lc.contains("timed out") || lc.contains("timeout") {
        "timeout".to_string()
    } else if lc.contains("connection reset") {
        "connection reset".to_string()
    } else {
        "network error".to_string()
    }
}

#[cfg(test)]
#[path = "dx_cache_tests.rs"]
mod tests;
