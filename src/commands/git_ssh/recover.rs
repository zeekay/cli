//! What `git-ssh` mends by itself before it gives up: a local tunnel that no
//! longer speaks (one restart) and a certificate the forge refuses (one new one).

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Result};

use super::session;

const POLL: Duration = Duration::from_millis(500);

/// A failure this client can do something about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    /// No SSH banner from the tunnel: nothing listens, or it accepts and says nothing.
    Silent,
    /// The forge answered that IAM does not vouch for the certificate.
    Unvouched,
}

#[derive(Debug)]
pub(super) struct Failed {
    pub fault: Option<Fault>,
    pub message: String,
}

impl Failed {
    pub(super) fn plain(message: impl Into<String>) -> Self {
        Self {
            fault: None,
            message: message.into(),
        }
    }
}

/// One `git-ssh` run and the two things that can be done for it.
pub(super) trait Run {
    async fn attempt(&mut self) -> Result<i32, Failed>;
    async fn restart_tunnel(&mut self) -> Result<()>;
    /// Whether there is now a certificate worth another attempt.
    async fn mint(&mut self) -> Result<bool>;
}

/// Attempt, and after a fault mend it once and attempt again. `user_addr` is a
/// tunnel the person named: it is theirs to restart.
pub(super) async fn drive<R: Run>(run: &mut R, user_addr: Option<&str>) -> Result<i32, String> {
    let (mut restarted, mut minted) = (false, false);
    loop {
        let failed = match run.attempt().await {
            Ok(code) => return Ok(code),
            Err(failed) => failed,
        };
        let mended = match (failed.fault, user_addr) {
            (Some(Fault::Silent), Some(addr)) => {
                return Err(format!(
                    "{}\nHANZO_GIT_ZT_ADDR names {addr}, a tunnel hanzo does not manage: restart the proxy that serves it, or run `unset HANZO_GIT_ZT_ADDR` and `hanzo link git`",
                    failed.message
                ))
            }
            (Some(Fault::Silent), None) if !restarted => {
                restarted = true;
                run.restart_tunnel().await.map(|()| true)
            }
            (Some(Fault::Unvouched), _) if !minted => {
                minted = true;
                run.mint().await
            }
            _ => return Err(failed.message),
        };
        match mended {
            Ok(true) => {}
            Ok(false) => return Err(failed.message),
            Err(err) => return Err(format!("{}\n{err:#}", failed.message)),
        }
    }
}

/// Who runs the tunnel on a port, read off `ps -eo pid=,ppid=,args=`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Tunnel {
    /// `hanzo link git` supervises it; the zt process, unless it is between two.
    Supervised(Option<u32>),
    /// A zt proxy nothing of ours will start again.
    Orphan(u32),
    Absent,
}

pub(super) fn tunnel_on(ps: &str, port: u16) -> Tunnel {
    let rows: Vec<(u32, u32, Vec<&str>)> = ps
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let pid = words.next()?.parse().ok()?;
            let ppid = words.next()?.parse().ok()?;
            Some((pid, ppid, words.collect()))
        })
        .collect();
    let program = |args: &[&str]| -> String {
        args.first()
            .and_then(|a| a.rsplit(['/', '\\']).next())
            .unwrap_or_default()
            .to_string()
    };
    let suffix = format!(":{port}");
    let supervisors: Vec<u32> = rows
        .iter()
        .filter(|(_, _, args)| {
            program(args).starts_with("hanzo")
                && args.windows(2).any(|w| w == ["link", "git"])
                && !args.contains(&"--host")
        })
        .map(|(pid, _, _)| *pid)
        .collect();
    let proxy = rows.iter().find(|(_, _, args)| {
        matches!(program(args).as_str(), "zt" | "hanzo-zt" | "hanzozt")
            && args.get(1..3) == Some(&["tunnel", "proxy"][..])
            && args
                .get(3)
                .is_some_and(|s| s.starts_with("git.") && s.ends_with(&suffix))
    });
    match proxy {
        Some((pid, ppid, _)) if supervisors.contains(ppid) => Tunnel::Supervised(Some(*pid)),
        Some((pid, _, _)) => Tunnel::Orphan(*pid),
        None if !supervisors.is_empty() => Tunnel::Supervised(None),
        None => Tunnel::Absent,
    }
}

/// The processes and the port a restart acts on.
pub(super) trait Host {
    fn processes(&self) -> String;
    fn kill(&self, pid: u32) -> Result<()>;
    /// Whether the port answers with an SSH banner.
    async fn answers(&self) -> bool;
    /// Whether this system lets the tunnel's process be found and ended.
    fn supported(&self) -> bool;
}

/// Have the tunnel answer again, never at the expense of a session using it.
/// `held` is this run's share in the tunnel: given up to restart, taken back
/// before returning. Says what was done.
pub(super) async fn mend<H: Host>(
    host: &H,
    home: &Path,
    held: &mut Option<File>,
    port: u16,
    wait: Duration,
) -> Result<&'static str> {
    if !host.supported() {
        bail!("restarting the tunnel is not supported on Windows yet: run `hanzo link git` again");
    }
    drop(held.take());
    let done = match session::alone(home) {
        Some(_alone) => restart(host, home, port, wait).await?,
        // The share taken below waits until that restart is over.
        None if session::restarting(home) => "another git session restarted the tunnel",
        None => bail!(
            "not restarting the tunnel: another git session is using it; try again when it ends"
        ),
    };
    *held = Some(session::share(home).await?);
    Ok(done)
}

/// With the tunnel held alone: end the zt process `hanzo link git` supervises,
/// unless one was ended within `wait` or the port answers after all.
async fn restart<H: Host>(
    host: &H,
    home: &Path,
    port: u16,
    wait: Duration,
) -> Result<&'static str> {
    if host.answers().await {
        return Ok("the tunnel answers again");
    }
    let (left, done) = match session::restarted(home).filter(|age| *age < wait) {
        Some(age) => (wait - age, "waited for a tunnel restarted moments ago"),
        None => {
            match tunnel_on(&host.processes(), port) {
                Tunnel::Supervised(pid) => {
                    session::record_restart(home)?;
                    if let Some(pid) = pid {
                        host.kill(pid)?;
                    }
                }
                Tunnel::Orphan(pid) => bail!(
                    "the tunnel on 127.0.0.1:{port} (pid {pid}) is not one `hanzo link git` is running: run `kill {pid}`, then `hanzo link git`"
                ),
                Tunnel::Absent => {
                    bail!("no tunnel is running here: run `hanzo link git` and leave it running")
                }
            }
            (wait, "restarted the tunnel")
        }
    };
    let deadline = tokio::time::Instant::now() + left;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(POLL).await;
        if host.answers().await {
            return Ok(done);
        }
    }
    bail!(
        "127.0.0.1:{port} still gives no SSH banner {}s after the tunnel was restarted: see `hanzo link status`",
        wait.as_secs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Fake {
        attempts: VecDeque<Result<i32, Failed>>,
        restarts: u32,
        mints: u32,
        fail_mend: bool,
        cooling: bool,
    }

    impl Run for Fake {
        async fn attempt(&mut self) -> Result<i32, Failed> {
            self.attempts.pop_front().expect("one attempt too many")
        }
        async fn restart_tunnel(&mut self) -> Result<()> {
            self.restarts += 1;
            if self.fail_mend {
                bail!("could not restart");
            }
            Ok(())
        }
        async fn mint(&mut self) -> Result<bool> {
            self.mints += 1;
            if self.fail_mend {
                bail!("could not mint");
            }
            Ok(!self.cooling)
        }
    }

    fn faulted(fault: Fault) -> Result<i32, Failed> {
        Err(Failed {
            fault: Some(fault),
            message: "boom".into(),
        })
    }

    fn fake(attempts: Vec<Result<i32, Failed>>) -> Fake {
        Fake {
            attempts: attempts.into(),
            ..Fake::default()
        }
    }

    #[tokio::test]
    async fn a_silent_tunnel_is_restarted_once_then_retried() {
        let mut f = fake(vec![faulted(Fault::Silent), Ok(0)]);
        assert_eq!(drive(&mut f, None).await, Ok(0));
        assert_eq!((f.restarts, f.mints), (1, 0));

        let mut f = fake(vec![faulted(Fault::Silent), faulted(Fault::Silent)]);
        assert_eq!(drive(&mut f, None).await, Err("boom".into()));
        assert_eq!(f.restarts, 1);
    }

    #[tokio::test]
    async fn an_unvouched_certificate_is_minted_once_then_retried() {
        let mut f = fake(vec![faulted(Fault::Unvouched), Ok(0)]);
        assert_eq!(drive(&mut f, None).await, Ok(0));
        assert_eq!((f.restarts, f.mints), (0, 1));

        let mut f = fake(vec![faulted(Fault::Unvouched), faulted(Fault::Unvouched)]);
        assert_eq!(drive(&mut f, None).await, Err("boom".into()));
        assert_eq!(f.mints, 1);
    }

    #[tokio::test]
    async fn with_no_new_certificate_the_forges_message_stands_alone() {
        let mut f = fake(vec![faulted(Fault::Unvouched)]);
        f.cooling = true;
        assert_eq!(drive(&mut f, None).await, Err("boom".into()));
    }

    #[tokio::test]
    async fn a_named_tunnel_is_never_restarted_and_the_message_says_what_to_run() {
        let mut f = fake(vec![faulted(Fault::Silent)]);
        let e = drive(&mut f, Some("127.0.0.1:9")).await.unwrap_err();
        assert_eq!(f.restarts, 0);
        assert!(e.contains("127.0.0.1:9"), "{e}");
        assert!(e.contains("unset HANZO_GIT_ZT_ADDR"), "{e}");
    }

    #[tokio::test]
    async fn a_failed_mend_ends_the_run_with_both_reasons() {
        let mut f = fake(vec![faulted(Fault::Unvouched)]);
        f.fail_mend = true;
        assert_eq!(
            drive(&mut f, None).await,
            Err("boom\ncould not mint".into())
        );
    }

    #[tokio::test]
    async fn other_failures_are_not_retried() {
        let mut f = fake(vec![Err(Failed::plain("no"))]);
        assert_eq!(drive(&mut f, None).await, Err("no".into()));
        assert_eq!((f.restarts, f.mints), (0, 0));
    }

    const PROXY: &str = "/h/.hanzo/bin/hanzo-zt tunnel proxy git.hanzo:2224 --bind 127.0.0.1 --controller u --token-command x --dial-only";

    #[test]
    fn the_tunnel_is_ours_only_under_link_git() {
        let ours = format!("  10 1 /usr/bin/hanzo link git\n  11 10 {PROXY}\n");
        assert_eq!(tunnel_on(&ours, 2224), Tunnel::Supervised(Some(11)));
        assert_eq!(
            tunnel_on(&format!("11 1 {PROXY}\n"), 2224),
            Tunnel::Orphan(11)
        );
        assert_eq!(tunnel_on(&ours, 22260), Tunnel::Supervised(None));
        assert_eq!(
            tunnel_on("10 1 hanzo link git --host\n", 2224),
            Tunnel::Absent
        );
        assert_eq!(tunnel_on(&format!("11 1 {PROXY}\n"), 22260), Tunnel::Absent);
    }

    struct Machine {
        ps: String,
        /// Answers in order; silent once they run out.
        answers: RefCell<VecDeque<bool>>,
        killed: Cell<Option<u32>>,
        windows: bool,
    }

    impl Host for Machine {
        fn processes(&self) -> String {
            self.ps.clone()
        }
        fn kill(&self, pid: u32) -> Result<()> {
            self.killed.set(Some(pid));
            Ok(())
        }
        async fn answers(&self) -> bool {
            self.answers.borrow_mut().pop_front().unwrap_or(false)
        }
        fn supported(&self) -> bool {
            !self.windows
        }
    }

    fn machine(ps: String, answers: &[bool]) -> Machine {
        Machine {
            ps,
            answers: RefCell::new(answers.iter().copied().collect()),
            killed: Cell::new(None),
            windows: false,
        }
    }

    const WAIT: Duration = Duration::from_secs(10);

    fn ours() -> String {
        format!("10 1 hanzo link git\n11 10 {PROXY}\n")
    }

    async fn mended(m: &Machine, home: &Path) -> Result<&'static str> {
        let mut held = Some(session::share(home).await.unwrap());
        let done = mend(m, home, &mut held, 2224, WAIT).await;
        assert!(done.is_err() || held.is_some(), "the share is taken back");
        done
    }

    #[tokio::test]
    async fn a_tunnel_another_session_is_using_is_never_ended() {
        let home = tempfile::tempdir().unwrap();
        let _transfer = session::share(home.path()).await.unwrap();
        let m = machine(ours(), &[false, false, false]);
        let e = mended(&m, home.path()).await.unwrap_err().to_string();
        assert!(e.contains("another git session is using it"), "{e}");
        assert_eq!(m.killed.get(), None);
    }

    #[tokio::test]
    async fn a_restart_ends_the_supervised_proxy_once_a_window() {
        let home = tempfile::tempdir().unwrap();
        let m = machine(ours(), &[false, false, true]);
        assert_eq!(
            mended(&m, home.path()).await.unwrap(),
            "restarted the tunnel"
        );
        assert_eq!(m.killed.get(), Some(11));

        // A second run inside the window waits, and ends nothing.
        let m = machine(ours(), &[false, true]);
        let done = mended(&m, home.path()).await.unwrap();
        assert_eq!(done, "waited for a tunnel restarted moments ago");
        assert_eq!(m.killed.get(), None);
    }

    #[tokio::test]
    async fn a_tunnel_that_answers_after_all_is_left_alone() {
        let home = tempfile::tempdir().unwrap();
        let m = machine(ours(), &[true]);
        assert_eq!(
            mended(&m, home.path()).await.unwrap(),
            "the tunnel answers again"
        );
        assert_eq!(m.killed.get(), None);
    }

    #[test]
    fn a_restart_is_waited_for_as_long_as_the_supervisor_allows_a_start() {
        assert_eq!(session::RESTART_WAIT, Duration::from_secs(45 + 60));
    }

    #[tokio::test]
    async fn a_proxy_nothing_supervises_is_left_alone() {
        let home = tempfile::tempdir().unwrap();
        let m = machine(format!("11 1 {PROXY}\n"), &[false]);
        let e = mended(&m, home.path()).await.unwrap_err().to_string();
        assert!(e.contains("kill 11") && e.contains("hanzo link git"), "{e}");
        assert_eq!(m.killed.get(), None);
    }

    #[tokio::test]
    async fn windows_is_told_recovery_is_not_there_yet() {
        let home = tempfile::tempdir().unwrap();
        let mut m = machine(ours(), &[]);
        m.windows = true;
        let e = mended(&m, home.path()).await.unwrap_err().to_string();
        assert!(e.contains("not supported on Windows yet"), "{e}");
    }
}
