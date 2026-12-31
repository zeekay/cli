//! The one cross-process exclusive lock the identity store and the config share.
//!
//! The lock lives on a SEPARATE `<name>.lock` file beside what it guards, never
//! on the guarded file itself: an atomic write replaces that file's inode, so a
//! lock held on the old inode would guard nothing once the rename lands.

use anyhow::{bail, Context, Result};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// The lock file beside `path`: `…/credentials.lock`, `…/config.toml.lock`.
pub fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    path.with_file_name(name)
}

fn open_lock_file(path: &Path) -> Result<(PathBuf, std::fs::File)> {
    let lock = lock_path(path);
    // On a brand-new machine the directory does not exist yet; the first
    // sign-in is what creates it.
    if let Some(dir) = lock.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating directory {}", dir.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts
        .open(&lock)
        .with_context(|| format!("opening lock {}", lock.display()))?;
    Ok((lock, f))
}

/// An advisory OS lock (`flock` on unix, `LockFileEx` on Windows) held until
/// dropped. BLOCKING: on an async executor, acquire this via `spawn_blocking`
/// whenever the critical section may contend across an `.await`.
pub struct Lock(std::fs::File);

impl Lock {
    pub fn acquire(path: &Path) -> Result<Self> {
        let (lock, f) = open_lock_file(path)?;
        f.lock()
            .with_context(|| format!("locking {}", lock.display()))?;
        Ok(Self(f))
    }

    /// Acquire the exclusive advisory lock within `timeout`, failing with an
    /// actionable error instead of blocking indefinitely when another process
    /// holds the lock.
    pub fn acquire_timeout(path: &Path, timeout: Duration) -> Result<Self> {
        let (lock, f) = open_lock_file(path)?;
        let deadline = Instant::now() + timeout;
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(Self(f)),
                Err(std::fs::TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline {
                        bail!(
                            "timed out after {:.1}s waiting for lock {} — another hanzo process may be stuck renewing credentials; check running processes or retry",
                            timeout.as_secs_f64(),
                            lock.display()
                        );
                    }
                    std::thread::sleep(LOCK_POLL_INTERVAL.min(deadline - now));
                }
                Err(std::fs::TryLockError::Error(err)) => {
                    return Err(err).with_context(|| format!("locking {}", lock.display()));
                }
            }
        }
    }

    /// Read non-secret coordination metadata stored in the lock file while the
    /// exclusive lock is held.
    pub fn read_payload(&mut self) -> Result<String> {
        self.0.seek(SeekFrom::Start(0))?;
        let mut buf = String::new();
        self.0.read_to_string(&mut buf)?;
        Ok(buf)
    }

    /// Replace the non-secret coordination metadata stored in the lock file
    /// while the exclusive lock is held.
    pub fn write_payload(&mut self, bytes: &[u8]) -> Result<()> {
        self.0.seek(SeekFrom::Start(0))?;
        self.0.set_len(0)?;
        if !bytes.is_empty() {
            self.0.write_all(bytes)?;
        }
        self.0.flush()?;
        Ok(())
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_timeout_fails_when_contended_and_succeeds_after_release() {
        let dir = tempfile::tempdir().unwrap();
        let subject = dir.path().join("hanzo_ed25519-cert.pub");

        let holder = Lock::acquire_timeout(&subject, Duration::from_millis(200)).unwrap();

        let started = Instant::now();
        let err = Lock::acquire_timeout(&subject, Duration::from_millis(120))
            .err()
            .expect("contended lock must time out");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(2),
            "unexpected wait duration: {elapsed:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("timed out"), "{msg}");
        assert!(msg.contains("hanzo_ed25519-cert.pub.lock"), "{msg}");

        drop(holder);

        let reacquired = Lock::acquire_timeout(&subject, Duration::from_millis(200));
        assert!(reacquired.is_ok(), "lock must be acquirable immediately after holder drops");
    }
}
