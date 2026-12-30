//! What `git-ssh` runs and `hanzo link git` share on disk: who is using the
//! tunnel, and when it was last restarted.

use std::fs::{File, OpenOptions};
use std::io::Write;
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

/// How long a run waits for its share before it says why.
const SAY_AFTER: Duration = Duration::from_secs(1);

/// Options for a file that is its owner's alone.
fn private() -> OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.mode(0o600);
        opts
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
    }
}

fn stamp_of(port: u16) -> String {
    format!("git-tunnel-{port}.restarted")
}

fn run_file(home: &Path, name: &str) -> PathBuf {
    home.join(".hanzo").join("run").join(name)
}

/// The lock file of the tunnel on `port`. A `git-ssh` run holds it shared for as
/// long as it lives; ending that tunnel takes it alone, so a transfer is never cut.
fn lock_file(home: &Path, port: u16) -> Result<File> {
    let path = run_file(home, &format!("git-tunnel-{port}.lock"));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    private()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))
}

/// A share in the tunnel on `port`, waiting out a decision to end it; `waiting`
/// is called if that takes longer than a moment.
pub(super) async fn share(home: &Path, port: u16, waiting: impl FnOnce()) -> Result<File> {
    let file = lock_file(home, port)?;
    let mut locked = tokio::task::spawn_blocking(move || file.lock_shared().map(|()| file));
    let done = match tokio::time::timeout(SAY_AFTER, &mut locked).await {
        Ok(done) => done,
        Err(_) => {
            waiting();
            locked.await
        }
    };
    done.context("waiting for the tunnel lock")?
        .context("locking the tunnel")
}

/// The tunnel alone, only if no session holds it right now.
pub(super) fn alone(home: &Path, port: u16) -> Option<File> {
    let file = lock_file(home, port).ok()?;
    file.try_lock().ok().map(|()| file)
}

/// Whether someone holds the tunnel alone, which is a decision to end it.
pub(super) fn restarting(home: &Path, port: u16) -> bool {
    lock_file(home, port).is_ok_and(|file| file.try_lock_shared().is_err())
}

/// The supervisor's leave to end zt: nobody is using the tunnel and nobody
/// restarted it within [`RESTART_WAIT`]. Records the restart.
pub(crate) fn claim(home: &Path, port: u16) -> Option<File> {
    let held = alone(home, port)?;
    if restarted(home, port).is_some_and(|a| a < RESTART_WAIT) {
        return None;
    }
    record_restart(home, port).ok()?;
    Some(held)
}

/// How long ago the tunnel on `port` was restarted.
pub(super) fn restarted(home: &Path, port: u16) -> Option<Duration> {
    age(home, &stamp_of(port))
}

pub(super) fn record_restart(home: &Path, port: u16) -> Result<()> {
    stamp(home, &stamp_of(port))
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
    private()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&path)
        .and_then(|mut file| file.write_all(now.to_string().as_bytes()))
        .with_context(|| format!("writing {}", path.display()))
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

    async fn held(home: &Path, port: u16) -> File {
        share(home, port, || {}).await.unwrap()
    }

    #[tokio::test]
    async fn the_supervisor_may_not_end_a_tunnel_a_session_is_using() {
        let home = tempfile::tempdir().unwrap();
        let session = held(home.path(), 2224).await;
        let other = held(home.path(), 2224).await;
        assert!(claim(home.path(), 2224).is_none());
        drop(session);
        assert!(claim(home.path(), 2224).is_none());
        drop(other);
        assert!(claim(home.path(), 2224).is_some());
        // And only once in a window, whoever asks.
        assert!(claim(home.path(), 2224).is_none());
    }

    #[tokio::test]
    async fn two_tunnels_do_not_block_each_other() {
        let home = tempfile::tempdir().unwrap();
        let _ending = alone(home.path(), 2224).unwrap();
        let waited = std::cell::Cell::new(false);
        share(home.path(), 2999, || waited.set(true)).await.unwrap();
        assert!(!waited.get());
        assert!(claim(home.path(), 2999).is_some());
    }

    #[tokio::test]
    async fn a_wait_for_the_share_is_said() {
        let home = tempfile::tempdir().unwrap();
        let ending = alone(home.path(), 2224).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(SAY_AFTER + Duration::from_millis(400));
            drop(ending);
        });
        let waited = std::cell::Cell::new(false);
        share(home.path(), 2224, || waited.set(true)).await.unwrap();
        assert!(waited.get());
    }

    #[cfg(unix)]
    #[test]
    fn lock_and_state_files_are_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        claim(home.path(), 2224).unwrap();
        for name in ["git-tunnel-2224.lock", "git-tunnel-2224.restarted"] {
            let meta = std::fs::metadata(run_file(home.path(), name)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{name}");
        }
    }
}
