//! What `git-ssh` runs and `hanzo link git` share on disk: who is using the
//! tunnel, and when it was last restarted.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};

/// How long the `link git` supervisor gives zt to come up before judging it.
pub(crate) const SUPERVISOR_GRACE: Duration = Duration::from_secs(45);
/// The longest it waits before starting zt again.
pub(crate) const SUPERVISOR_MAX_BACKOFF: Duration = Duration::from_secs(60);
/// The supervisor's whole allowance for a start: how long a restart is waited
/// for, and how long after one no other is begun.
pub(crate) const RESTART_WAIT: Duration = SUPERVISOR_GRACE.saturating_add(SUPERVISOR_MAX_BACKOFF);

const RESTARTED: &str = "git-tunnel.restarted";

fn run_file(home: &Path, name: &str) -> PathBuf {
    home.join(".hanzo").join("run").join(name)
}

/// The one lock file of the tunnel. A `git-ssh` run holds it shared for as long
/// as it lives; ending the tunnel takes it alone, so a transfer is never cut.
fn lock_file(home: &Path) -> Result<File> {
    let path = run_file(home, "git-tunnel.lock");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))
}

/// A share in the tunnel, waiting out a restart in progress.
pub(super) async fn share(home: &Path) -> Result<File> {
    let file = lock_file(home)?;
    tokio::task::spawn_blocking(move || file.lock_shared().map(|()| file))
        .await
        .context("waiting for the tunnel lock")?
        .context("locking the tunnel")
}

/// The tunnel alone, only if no session holds it right now.
pub(super) fn alone(home: &Path) -> Option<File> {
    let file = lock_file(home).ok()?;
    file.try_lock().ok().map(|()| file)
}

/// Whether someone holds the tunnel alone, which is a restart in progress.
pub(super) fn restarting(home: &Path) -> bool {
    lock_file(home).is_ok_and(|file| file.try_lock_shared().is_err())
}

/// The supervisor's leave to end zt: nobody is using the tunnel and nobody
/// restarted it within [`RESTART_WAIT`]. Records the restart.
pub(crate) fn claim(home: &Path) -> Option<File> {
    let held = alone(home)?;
    if age(home, RESTARTED).is_some_and(|a| a < RESTART_WAIT) {
        return None;
    }
    stamp(home, RESTARTED).ok()?;
    Some(held)
}

/// How long ago the tunnel was restarted.
pub(super) fn restarted(home: &Path) -> Option<Duration> {
    age(home, RESTARTED)
}

pub(super) fn record_restart(home: &Path) -> Result<()> {
    stamp(home, RESTARTED)
}

/// Note that `name` happened now.
pub(super) fn stamp(home: &Path, name: &str) -> Result<()> {
    let path = run_file(home, name);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    std::fs::write(&path, now.to_string()).with_context(|| format!("writing {}", path.display()))
}

/// How long ago `name` was stamped.
pub(super) fn age(home: &Path, name: &str) -> Option<Duration> {
    let then: u64 = std::fs::read_to_string(run_file(home, name))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let then = SystemTime::UNIX_EPOCH + Duration::from_secs(then);
    SystemTime::now().duration_since(then).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_supervisor_may_not_end_a_tunnel_a_session_is_using() {
        let home = tempfile::tempdir().unwrap();
        let session = share(home.path()).await.unwrap();
        let other = share(home.path()).await.unwrap();
        assert!(claim(home.path()).is_none());
        drop(session);
        assert!(claim(home.path()).is_none());
        drop(other);
        assert!(claim(home.path()).is_some());
        // And only once in a window, whoever asks.
        assert!(claim(home.path()).is_none());
    }
}
