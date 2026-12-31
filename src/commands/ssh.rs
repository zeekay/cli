//! `hanzo ssh MACHINE` — a shell on a Hanzo machine, signed in as you.
//!
//! A machine's sshd is never a public route. Reaching one takes a hanzo.ai
//! sign-in, and the network decides who may dial which machine:
//!
//! - `--via zt` (the default) dials the fabric service `ssh.MACHINE.hanzo`. The
//!   dial policy on that service, set from IAM roles, is the whole access list.
//!   The tunnel listens on 127.0.0.1 only (`zt tunnel proxy --bind`), on a port
//!   picked for this one session, and stops when ssh exits.
//! - `--via access` reaches `ssh-MACHINE.hanzo.ai`, an Access application whose
//!   identity provider is Hanzo IAM, through `cloudflared access ssh`. The same
//!   name in a browser is a terminal, so the command prints it as a link.
//!
//! ssh's own authentication still applies on top: the network decides who may
//! reach the port, the machine decides who may log in.

use crate::commands::launch;
use crate::commands::link::{fabric, zt, Caller, Signer};
use crate::config::Config;
use anyhow::{anyhow, bail, Context, Result};
use colored::*;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// How a session reaches the machine.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Via {
    /// Hanzo ZT: the fabric service ssh.MACHINE.hanzo, dial policy from IAM roles
    #[default]
    Zt,
    /// Cloudflare Access with Hanzo IAM as its identity provider
    Access,
}

/// The zone Access applications live in.
const ACCESS_ZONE: &str = "hanzo.ai";

/// How long the tunnel may take to sign in and open its listener.
const READY: Duration = Duration::from_secs(45);

/// `hanzo ssh MACHINE [-l USER] [--via zt|access] [-- ARGS…]`.
pub async fn run(
    cfg: &mut Config,
    machine: String,
    user: Option<String>,
    via: Via,
    signer: Signer,
    args: Vec<String>,
) -> Result<()> {
    let machine = machine_name(&machine)?;
    let ssh = launch::resolve("HANZO_SSH_BIN", &["ssh"]).ok_or_else(|| {
        anyhow!("no ssh client on PATH (OpenSSH ships with macOS, Linux and Windows 10+)")
    })?;
    match via {
        Via::Zt => over_zt(cfg, &ssh, &machine, user.as_deref(), &signer, &args).await,
        Via::Access => over_access(&ssh, &machine, user.as_deref(), &args),
    }
}

async fn over_zt(
    cfg: &mut Config,
    ssh: &Path,
    machine: &str,
    user: Option<&str>,
    signer: &Signer,
    args: &[String],
) -> Result<()> {
    let service = service_name(machine);
    if signer.token_command.is_none() && fabric::unified_socks_ready(zt::DEFAULT_SOCKS_PORT) {
        let exe = std::env::current_exe().context("resolving our own binary")?;
        eprintln!(
            "{} {service} via unified Hanzo ZT tunnel (127.0.0.1:{})",
            "→".green(),
            zt::DEFAULT_SOCKS_PORT
        );
        return launch::exec(ssh, &unified_zt_ssh_args(&exe, machine, user, args));
    }
    let caller = Caller::sign_in(cfg, signer.token_command.as_deref()).await?;
    let who = format!("{}/{}", caller.who.owner, caller.who.name);
    let bin = zt::resolve_or_install().await?;
    let caps = zt::proxy_caps(&bin)?;
    if !caps.bind {
        bail!(
            "{} cannot keep its listener on this machine (no `tunnel proxy --bind`): \
             upgrade zt, or use --via access",
            bin.display()
        );
    }
    let session = zt::Session::open(&caller.token).await?.ok_or_else(|| {
        anyhow!("{who} has no identity on Hanzo ZT: ask an admin to grant dial on {service}")
    })?;
    // Older zt builds host Bind-permitted services even in proxy mode; only skip
    // the preflight refusal when `zt tunnel proxy --dial-only` is supported.
    let checked = if caps.dial_only {
        Ok(())
    } else {
        session.dial_only(&who).await
    };
    session.close().await;
    checked?;

    let port = free_port()?;
    let token_command = signer.tunnel_command(cfg)?;
    let mut tunnel = Tunnel(
        Command::new(&bin)
            .args(zt::proxy_args(&service, port, &token_command, caps))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {}", bin.display()))?,
    );
    eprintln!("{} {service} via Hanzo ZT on 127.0.0.1:{port}", "→".green());
    tunnel.ready(port)?;
    launch::exec(ssh, &zt_ssh_args(machine, port, user, args))
}

fn over_access(ssh: &Path, machine: &str, user: Option<&str>, args: &[String]) -> Result<()> {
    let cloudflared = launch::resolve("HANZO_CLOUDFLARED_BIN", &["cloudflared"]).ok_or_else(|| {
        anyhow!("--via access needs cloudflared on PATH (https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)")
    })?;
    let host = access_host(machine);
    eprintln!(
        "{} {host} through Access; in a browser: {}",
        "→".green(),
        format!("https://{host}").cyan()
    );
    launch::exec(ssh, &access_ssh_args(&cloudflared, &host, user, args))
}

/// A machine name: one DNS label, lowercased.
fn machine_name(s: &str) -> Result<String> {
    let l = s.trim().to_ascii_lowercase();
    let inner = |i: usize| i > 0 && i + 1 < l.len();
    if l.is_empty()
        || l.len() > 63
        || !l
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b.is_ascii_digit() || (b == b'-' && inner(i)))
    {
        bail!("{s:?} is not a machine name: 1-63 lowercase letters, digits and inner hyphens");
    }
    Ok(l)
}

/// The fabric service that carries a machine's sshd.
fn service_name(machine: &str) -> String {
    format!("ssh.{machine}.hanzo")
}

/// The Access application's hostname: one label under the zone, so the zone's
/// certificate covers it.
fn access_host(machine: &str) -> String {
    format!("ssh-{machine}.{ACCESS_ZONE}")
}

/// The key the machine's host key is remembered under. The address is a
/// loopback port that changes every session, so known_hosts must not key on it.
fn host_key_alias(machine: &str) -> String {
    format!("{machine}.hanzo")
}

/// `zt tunnel proxy SERVICE:PORT --bind 127.0.0.1 …`.
#[cfg(test)]
fn proxy_args(service: &str, port: u16, token_command: &str) -> Vec<String> {
    zt::proxy_args(
        service,
        port,
        token_command,
        zt::ProxyCaps {
            bind: true,
            dial_only: false,
            socks: false,
        },
    )
}

fn destination(host: &str, user: Option<&str>) -> String {
    match user {
        Some(u) => format!("{u}@{host}"),
        None => host.to_string(),
    }
}

fn unified_zt_ssh_args(
    hanzo_bin: &Path,
    machine: &str,
    user: Option<&str>,
    args: &[String],
) -> Vec<String> {
    let service = service_name(machine);
    let mut a = vec![
        "-o".to_string(),
        format!(
            "ProxyCommand={} link dial-stdio {service} 22",
            shell_quote(&hanzo_bin.display().to_string())
        ),
        "-o".to_string(),
        format!("HostKeyAlias={}", host_key_alias(machine)),
        "-o".to_string(),
        "CheckHostIP=no".to_string(),
        destination(&service, user),
    ];
    a.extend(args.iter().cloned());
    a
}

fn zt_ssh_args(machine: &str, port: u16, user: Option<&str>, args: &[String]) -> Vec<String> {
    let mut a = vec![
        "-p".to_string(),
        port.to_string(),
        "-o".to_string(),
        format!("HostKeyAlias={}", host_key_alias(machine)),
        "-o".to_string(),
        "CheckHostIP=no".to_string(),
        destination(&Ipv4Addr::LOCALHOST.to_string(), user),
    ];
    a.extend(args.iter().cloned());
    a
}

fn access_ssh_args(
    cloudflared: &Path,
    host: &str,
    user: Option<&str>,
    args: &[String],
) -> Vec<String> {
    let mut a = vec![
        "-o".to_string(),
        format!(
            "ProxyCommand={} access ssh --hostname %h",
            shell_quote(&cloudflared.display().to_string())
        ),
        destination(host, user),
    ];
    a.extend(args.iter().cloned());
    a
}

/// ssh runs ProxyCommand through a shell; quote a path that needs it.
fn shell_quote(s: &str) -> String {
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+:".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// A loopback port free right now. The listener closes before zt opens it; a
/// race loses only this session, and zt then exits, which `ready` reports.
fn free_port() -> Result<u16> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("finding a free loopback port")?;
    Ok(l.local_addr()?.port())
}

/// The tunnel process; dropped, it stops.
struct Tunnel(Child);

impl Tunnel {
    /// Wait for the listener, or report why zt exited first.
    fn ready(&mut self, port: u16) -> Result<()> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let start = Instant::now();
        while start.elapsed() < READY {
            if let Some(status) = self.0.try_wait()? {
                let mut err = String::new();
                if let Some(mut e) = self.0.stderr.take() {
                    use std::io::Read;
                    let _ = e.read_to_string(&mut err);
                }
                let tail: Vec<&str> = err.lines().rev().take(5).collect();
                bail!(
                    "zt exited ({status}) before its listener opened:\n{}",
                    tail.into_iter().rev().collect::<Vec<_>>().join("\n")
                );
            }
            if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        bail!("zt's listener did not open within {}s", READY.as_secs())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_token_command_is_who_dials() {
        let signer = Signer {
            token_command: Some("false".into()),
        };
        let err = run(
            &mut Config::default(),
            "dgx".into(),
            None,
            Via::Zt,
            signer,
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("false"), "{err:#}");
    }

    #[test]
    fn a_machine_is_one_lowercase_label() {
        assert_eq!(machine_name(" DGX ").unwrap(), "dgx");
        for bad in [
            "",
            "dgx.local",
            "-dgx",
            "dgx-",
            "d g x",
            "dgx;id",
            &"a".repeat(64),
        ] {
            assert!(machine_name(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn names_follow_the_machine() {
        assert_eq!(service_name("dgx"), "ssh.dgx.hanzo");
        assert_eq!(access_host("van"), "ssh-van.hanzo.ai");
        assert_eq!(host_key_alias("evo"), "evo.hanzo");
    }

    #[test]
    fn the_tunnel_listens_on_loopback_only() {
        let a = proxy_args("ssh.dgx.hanzo", 40022, "/bin/hanzo auth token");
        assert_eq!(&a[..3], ["tunnel", "proxy", "ssh.dgx.hanzo:40022"]);
        let bind = a.iter().position(|x| x == "--bind").expect("--bind");
        assert_eq!(a[bind + 1], "127.0.0.1");
        let tc = a
            .iter()
            .position(|x| x == "--token-command")
            .expect("--token-command");
        assert_eq!(a[tc + 1], "/bin/hanzo auth token");
    }

    #[test]
    fn ssh_dials_the_local_port_and_remembers_the_machine_key() {
        let a = zt_ssh_args("dgx", 40022, Some("z"), &["uptime".into()]);
        assert_eq!(
            a,
            [
                "-p",
                "40022",
                "-o",
                "HostKeyAlias=dgx.hanzo",
                "-o",
                "CheckHostIP=no",
                "z@127.0.0.1",
                "uptime"
            ]
        );
        assert_eq!(
            zt_ssh_args("van", 1, None, &[]).last().unwrap(),
            "127.0.0.1"
        );
    }

    #[test]
    fn access_runs_cloudflared_as_the_proxy_command() {
        let a = access_ssh_args(
            Path::new("/opt/my tools/cloudflared"),
            "ssh-dgx.hanzo.ai",
            None,
            &[],
        );
        assert_eq!(
            a,
            [
                "-o",
                "ProxyCommand='/opt/my tools/cloudflared' access ssh --hostname %h",
                "ssh-dgx.hanzo.ai"
            ]
        );
        let plain = access_ssh_args(Path::new("/usr/local/bin/cloudflared"), "h", Some("z"), &[]);
        assert_eq!(
            plain[1],
            "ProxyCommand=/usr/local/bin/cloudflared access ssh --hostname %h"
        );
        assert_eq!(plain[2], "z@h");
    }

    #[test]
    fn unified_zt_uses_dial_stdio_proxy_command_and_preserves_host_key_alias() {
        let plain = unified_zt_ssh_args(
            Path::new("/usr/local/bin/hanzo"),
            "dgx",
            Some("z"),
            &["uptime".into()],
        );
        assert_eq!(
            plain,
            [
                "-o",
                "ProxyCommand=/usr/local/bin/hanzo link dial-stdio ssh.dgx.hanzo 22",
                "-o",
                "HostKeyAlias=dgx.hanzo",
                "-o",
                "CheckHostIP=no",
                "z@ssh.dgx.hanzo",
                "uptime",
            ]
        );
        let spaced = unified_zt_ssh_args(Path::new("/opt/my tools/hanzo"), "evo", None, &[]);
        assert_eq!(
            spaced[1],
            "ProxyCommand='/opt/my tools/hanzo' link dial-stdio ssh.evo.hanzo 22"
        );
        assert_eq!(spaced.last().unwrap(), "ssh.evo.hanzo");
    }

    #[test]
    fn a_free_port_is_on_loopback_and_nonzero() {
        let p = free_port().unwrap();
        assert!(p > 0);
        TcpListener::bind((Ipv4Addr::LOCALHOST, p)).expect("the port is still free");
    }
}
