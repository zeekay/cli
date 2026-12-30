//! One `git-ssh` attempt against the Factory, and the two things that mend it.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};

use super::recover::{self, Failed, Fault};
use super::session;
use super::*;

pub(super) struct GitRun<'a> {
    pub(super) rc: &'a RunConfig,
    pub(super) opts: &'a CliOpts,
    pub(super) user: String,
    pub(super) connect_host: String,
    pub(super) port: String,
    pub(super) kh_path: PathBuf,
    pub(super) kh_db: KnownHostsDb,
    pub(super) env_vars: Vec<(String, String)>,
    pub(super) stdin: Option<Box<dyn Read + Send>>,
    pub(super) stdout: &'a mut dyn Write,
    pub(super) stderr: &'a mut dyn Write,
    pub(super) entry: &'a mut AuditEntry,
    /// The certificate the last attempt offered.
    pub(super) offered: Vec<u8>,
    /// This run's share in the tunnel, for as long as it lives.
    pub(super) held: Option<std::fs::File>,
}

impl GitRun<'_> {
    /// The port of the tunnel this run goes through: its lock is that port's.
    pub(super) fn guarded(&self) -> u16 {
        guarded_port(&self.rc.zt_addr, &self.connect_host, &self.port)
    }
}

/// The port of the address a run dials.
fn guarded_port(zt_addr: &str, connect_host: &str, port: &str) -> u16 {
    zt_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or_else(|| tunnel_port(connect_host, port))
}

impl recover::Run for GitRun<'_> {
    async fn attempt(&mut self) -> Result<i32, Failed> {
        let signer = fresh_signer(&self.rc.home_dir, SystemTime::now(), mint_iam_cert())
            .await
            .map_err(|err| {
                Failed::plain(format!(
                    "no IAM SSH certificate: {err:#} (sign in with `hanzo auth login`)"
                ))
            })?;

        self.offered = signer.pubkey_blob.clone();

        let (stream, transport_name) = dial_transport(
            self.rc,
            &self.opts.raw_host,
            tunnel_port(&self.connect_host, &self.port),
        )
        .await
        .map_err(|(transport_name, err)| {
            self.entry.transport = transport_name.to_string();
            Failed {
                fault: Some(Fault::Silent),
                message: format!("dial failed ({transport_name}): {err}"),
            }
        })?;
        self.entry.transport = transport_name.to_string();

        let canonical_addr = join_host_port(&self.connect_host, &self.port);
        let host_key_algos =
            preferred_host_key_algos(&self.kh_path, &self.connect_host, &self.port);
        let (mut conn, kex_info) = SshConnection::handshake(
            stream,
            &self.connect_host,
            &self.port,
            &host_key_algos,
            &self.kh_db,
            self.opts.verbose,
        )
        .await
        .map_err(|(partial_fp, err)| {
            if let Some(fp) = partial_fp {
                self.entry.host_key_sha256 = fp;
            }
            self.entry.identity = self.user.clone();
            Failed {
                fault: err.downcast_ref::<NoBanner>().map(|_| Fault::Silent),
                message: format!("SSH handshake failed ({canonical_addr}): {err:#}"),
            }
        })?;
        self.entry.kex_negotiated = kex_info.kex_negotiated;
        self.entry.host_key_sha256 = kex_info.host_key_sha256;

        if self.entry.kex_negotiated != STRICT_PQ_KEX {
            return Err(Failed::plain(format!(
                "strict PQ KEX violation: negotiated {:?}, allowed [{STRICT_PQ_KEX:?}]",
                self.entry.kex_negotiated
            )));
        }

        let user = self.user.clone();
        let used_label = conn
            .authenticate(&user, std::slice::from_ref(&signer))
            .await
            .map_err(|(last_label, err)| {
                self.entry.identity = match last_label {
                    Some(l) if !l.is_empty() => format!("{user}@{l}"),
                    _ => user.clone(),
                };
                Failed::plain(format!("SSH handshake failed: {err}"))
            })?;
        self.entry.identity = if used_label.is_empty() {
            user.clone()
        } else {
            format!("{user}@{used_label}")
        };

        let outcome = conn
            .run_exec_session(
                &self.opts.remote_cmd,
                &self.env_vars,
                &mut self.stdin,
                self.stdout,
                self.stderr,
            )
            .await
            .map_err(|err| Failed::plain(format!("session error: {err}")))?;
        self.entry.bytes_in = outcome.bytes_in;
        self.entry.bytes_out = outcome.bytes_out;
        if let Some(refusal) = outcome.unvouched {
            return Err(Failed {
                fault: Some(Fault::Unvouched),
                message: refusal,
            });
        }
        Ok(outcome.exit_code)
    }

    async fn restart_tunnel(&mut self) -> Result<()> {
        let _ = writeln!(
            self.stderr,
            "hanzo-git-ssh: the local tunnel gives no SSH banner"
        );
        let port = tunnel_port(&self.connect_host, &self.port);
        let done = recover::mend(
            &Local { port },
            &self.rc.home_dir,
            &mut self.held,
            port,
            session::RESTART_WAIT,
            recover::PEER_WAIT,
        )
        .await?;
        let _ = writeln!(self.stderr, "hanzo-git-ssh: {done}; trying again");
        Ok(())
    }

    async fn mint(&mut self) -> Result<bool> {
        let home = &self.rc.home_dir;
        let on_disk = || {
            iam_signer(home, 0, SystemTime::now())
                .ok()
                .map(|s| s.pubkey_blob)
        };
        let again = remint(home, &self.offered, on_disk, mint_iam_cert()).await?;
        if again {
            let _ = writeln!(
                self.stderr,
                "hanzo-git-ssh: Hanzo Factory refused the certificate; trying a newer one"
            );
        }
        Ok(again)
    }
}

/// How long after a mint for a refusal no other is made for one.
const REFUSAL_COOLDOWN: Duration = Duration::from_secs(300);

/// A certificate to try after `offered` was refused: the one another run has
/// since written, else a new one, at most one per [`REFUSAL_COOLDOWN`]. Factory
/// refuses with the same words when IAM is down or the account may not push, so
/// every run minting would only load IAM.
async fn remint(
    home: &Path,
    offered: &[u8],
    on_disk: impl FnOnce() -> Option<Vec<u8>>,
    mint: impl std::future::Future<Output = Result<()>>,
) -> Result<bool> {
    let _guard = lock_in_auth_dir(home, "ssh-cert.pub").await?;
    if on_disk().is_some_and(|cert| cert != offered) {
        return Ok(true);
    }
    const REFUSED: &str = "git-cert.refused";
    if session::age(home, REFUSED).is_some_and(|a| a < REFUSAL_COOLDOWN) {
        return Ok(false);
    }
    session::stamp(home, REFUSED)?;
    mint.await?;
    Ok(true)
}

/// An OS file lock on `~/.hanzo/auth/<name>`: concurrent `git-ssh` runs act one at a time.
pub(super) async fn lock_in_auth_dir(home: &Path, name: &str) -> Result<crate::config::Lock> {
    lock_in_auth_dir_timeout(home, name, super::SSH_CERT_LOCK_TIMEOUT).await
}

/// Bounded variant of [`lock_in_auth_dir`] that fails cleanly if another holder hangs.
pub(super) async fn lock_in_auth_dir_timeout(
    home: &Path,
    name: &str,
    timeout: Duration,
) -> Result<crate::config::Lock> {
    let subject = home.join(".hanzo").join("auth").join(name);
    if let Some(parent) = subject.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    tokio::task::spawn_blocking(move || crate::config::Lock::acquire_timeout(&subject, timeout))
        .await
        .context("waiting for a lock in ~/.hanzo/auth")?
}

/// This machine's processes and its git tunnel port.
struct Local {
    port: u16,
}

impl recover::Host for Local {
    fn processes(&self) -> String {
        std::process::Command::new("ps")
            .args(["-eo", "pid=,ppid=,args="])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    }

    fn kill(&self, pid: u32) -> Result<()> {
        let status = std::process::Command::new("kill")
            .arg(pid.to_string())
            .status()
            .context("running kill")?;
        if !status.success() {
            bail!("could not end the tunnel process {pid}");
        }
        Ok(())
    }

    async fn answers(&self) -> bool {
        answers_ssh(self.port).await
    }

    fn supported(&self) -> bool {
        !cfg!(windows)
    }
}

/// Whether the loopback `port` answers with an SSH banner.
pub(crate) async fn answers_ssh(port: u16) -> bool {
    try_dial_zt(&format!("127.0.0.1:{port}")).await.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    async fn after_refusal(home: &Path, on_disk: &[u8], mints: &Cell<u32>) -> bool {
        remint(home, b"offered", || Some(on_disk.to_vec()), async {
            mints.set(mints.get() + 1);
            Ok(())
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn refusals_mint_once_a_window_and_reuse_what_another_run_minted() {
        let home = tempfile::tempdir().unwrap();
        let mints = Cell::new(0);
        assert!(after_refusal(home.path(), b"newer", &mints).await);
        assert_eq!(mints.get(), 0, "another run's certificate is used");
        assert!(after_refusal(home.path(), b"offered", &mints).await);
        assert_eq!(mints.get(), 1);
        assert!(!after_refusal(home.path(), b"offered", &mints).await);
        assert_eq!(mints.get(), 1, "no second mint inside the window");
    }
}
