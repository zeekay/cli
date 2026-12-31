//! Embedded pure-Rust strict post-quantum Git SSH client (`hanzo git-ssh` / `hanzo-git-ssh`),
//! what git runs as `core.sshCommand`.
//!
//! For a Factory host it is the whole client:
//! - Strict PQ KEX ONLY (`mlkem768x25519-sha256` + `kex-strict-c-v00@openssh.com`, zero classical downgrade).
//! - AEAD transport cipher `aes256-gcm@openssh.com` (RFC 5647 + OpenSSH 4-byte unencrypted length AAD).
//! - Fail-closed Hanzo ZT transport: the local `hanzo link git` tunnel, never public TCP.
//! - `~/.ssh/known_hosts` verification (plain, `[host]:port`, wildcards, `!` negation, `|1|` HMAC-SHA1 hashes, `@revoked`),
//!   rejecting classical NIST ECDSA host keys.
//! - One identity: the IAM user certificate `hanzo auth ssh-cert` writes beside
//!   `~/.ssh/hanzo_ed25519`, minted again when it is within 5 minutes of expiry.
//! - JSONL audit logging to `~/.hanzo/audit/git-push.jsonl` on every run except `-G` probes.
//!
//! Every other host is handed to the system `ssh`, arguments unchanged. A push
//! to GitHub is refused: it is a mirror the Factory writes.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use ed25519_dalek::{Signature, Signer as EdSigner, SigningKey, VerifyingKey};
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::process::Command as TokioCommand;
use tokio::sync::{Mutex, Notify};
use zeroize::{Zeroize, Zeroizing};

mod attempt;
mod factory;
mod recover;
mod session;
mod status;

pub(crate) use attempt::answers_ssh;
use attempt::{lock_in_auth_dir_timeout, GitRun};
pub(crate) use factory::{ensure_known_host, ZT_NAMES};
use factory::{is_factory_host, is_zt_name};
pub(crate) use session::{claim, SUPERVISOR_GRACE, SUPERVISOR_MAX_BACKOFF};
pub(crate) use status::{
    format_duration_compact, inspect_ssh_cert, probe_git_zt_proxy, resolve_git_zt_target,
    resolved_home_for_status, GitZtProxyStatus, SshCertStatus, STATUS_PROBE_TIMEOUT,
};

use crate::commands::auth::{
    mint_ssh_cert, SshCertOptions, DEFAULT_SSH_CERT_AUDIENCE, DEFAULT_SSH_CERT_TTL,
};
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

pub const STRICT_PQ_KEX: &str = "mlkem768x25519-sha256";
const KEX_EXT_INFO_C: &str = "ext-info-c";
const KEX_STRICT_C: &str = "kex-strict-c-v00@openssh.com";
const KEX_STRICT_S: &str = "kex-strict-s-v00@openssh.com";
const CIPHER_AES256_GCM: &str = "aes256-gcm@openssh.com";
const CLIENT_BANNER: &str = "SSH-2.0-hanzo-git-ssh";
/// Default client loopback port for the `git.zt` ZT proxy (non-colliding with
/// the server's `127.0.0.1:2222` listener on `hostNetwork` nodes such as `dgx`).
pub(crate) const DEFAULT_ZT_PORT: u16 = 2224;
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// A certificate this close to its end is minted again before it is used.
const CERT_RENEW_SECS: u64 = 300;
const MAX_PACKET_LEN: usize = 256 * 1024;
const LOCAL_CHANNEL_WINDOW: u32 = 2 * 1024 * 1024;
const LOCAL_MAX_PACKET: u32 = 32 * 1024;
const WINDOW_ADJUST_THRESHOLD: u32 = 512 * 1024;

// SSH message numbers (RFC 4251-4254, RFC 8308, OpenSSH PROTOCOL).
const MSG_DISCONNECT: u8 = 1;
const MSG_IGNORE: u8 = 2;
const MSG_UNIMPLEMENTED: u8 = 3;
const MSG_DEBUG: u8 = 4;
const MSG_SERVICE_REQUEST: u8 = 5;
const MSG_SERVICE_ACCEPT: u8 = 6;
const MSG_EXT_INFO: u8 = 7;
const MSG_KEXINIT: u8 = 20;
const MSG_NEWKEYS: u8 = 21;
const MSG_KEX_HYBRID_INIT: u8 = 30;
const MSG_KEX_HYBRID_REPLY: u8 = 31;
const MSG_USERAUTH_REQUEST: u8 = 50;
const MSG_USERAUTH_FAILURE: u8 = 51;
const MSG_USERAUTH_SUCCESS: u8 = 52;
const MSG_USERAUTH_BANNER: u8 = 53;
const MSG_USERAUTH_PK_OK: u8 = 60;
const MSG_GLOBAL_REQUEST: u8 = 80;
const MSG_REQUEST_FAILURE: u8 = 82;
const MSG_CHANNEL_OPEN: u8 = 90;
const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const MSG_CHANNEL_DATA: u8 = 94;
const MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
const MSG_CHANNEL_EOF: u8 = 96;
const MSG_CHANNEL_CLOSE: u8 = 97;
const MSG_CHANNEL_REQUEST: u8 = 98;
const MSG_CHANNEL_SUCCESS: u8 = 99;
const MSG_CHANNEL_FAILURE: u8 = 100;
const MSG_PING: u8 = 192;
const MSG_PONG: u8 = 193;

pub(crate) const SSH_CERT_TYPE_USER: u32 = 1;
const CERT_ALGO_ED25519_V01: &str = "ssh-ed25519-cert-v01@openssh.com";
const KEY_ALGO_ED25519: &str = "ssh-ed25519";
const KEY_ALGO_RSA: &str = "ssh-rsa";
const KEY_ALGO_RSA_SHA256: &str = "rsa-sha2-256";
const KEY_ALGO_RSA_SHA512: &str = "rsa-sha2-512";

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

// ── Public Entrypoint & Scoped Git Config Helpers ────────────────────────────

fn global_ssh_command(home: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["config", "--file"])
        .arg(home.join(".gitconfig"))
        .args(["--get", "core.sshCommand"])
        .output()
        .ok()?;
    let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !value.is_empty()).then_some(value)
}

/// Whether git runs `git-ssh` for SSH remotes. Global, so that a clone and a
/// push to a URL no remote names reach it too.
pub(crate) fn is_git_ssh_configured(home: &Path) -> bool {
    global_ssh_command(home).is_some_and(|c| c.contains("git-ssh"))
}

/// Set `core.sshCommand` in `<home>/.gitconfig` to `<hanzo_bin> git-ssh`. A
/// command that already runs `git-ssh` is kept; anyone else's is not replaced.
pub(crate) fn ensure_git_ssh_config(home: &Path, hanzo_bin: &Path) -> Result<bool> {
    if let Some(current) = global_ssh_command(home) {
        if current.contains("git-ssh") {
            return Ok(false);
        }
        bail!(
            "git's core.sshCommand is already `{current}`; remove it with \
             `git config --global --unset core.sshCommand` and run this again"
        );
    }
    // git hands the value to a shell.
    let quoted = hanzo_bin.to_string_lossy().replace('\'', "'\\''");
    let status = std::process::Command::new("git")
        .args(["config", "--file"])
        .arg(home.join(".gitconfig"))
        .args(["core.sshCommand", &format!("'{quoted}' git-ssh")])
        .status()
        .context("running git config")?;
    if !status.success() {
        bail!("git config could not set core.sshCommand ({status})");
    }
    Ok(true)
}

fn resolved_home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow!("cannot determine home directory"))
}

/// Top-level CLI entrypoint invoked by `hanzo git-ssh ...` or busybox `hanzo-git-ssh ...`.
pub async fn run_cli(args: &[String]) -> i32 {
    let home = match resolved_home_dir() {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(io::stderr(), "hanzo-git-ssh: home dir: {e}");
            return 1;
        }
    };
    let rc = RunConfig {
        args: args.to_vec(),
        home_dir: home.clone(),
        audit_path: home.join(".hanzo").join("audit").join("git-push.jsonl"),
        ssh_config: home.join(".ssh").join("config"),
        known_hosts: home.join(".ssh").join("known_hosts"),
        zt_addr: std::env::var("HANZO_GIT_ZT_ADDR").unwrap_or_default(),
        probe_zt: true,
    };
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_with_io(rc, Some(Box::new(io::stdin())), &mut stdout, &mut stderr).await
}

/// Whether `host` presenting `key` (`<algo> <base64>`) passes the check a run
/// under `home` makes: its ssh config and its known_hosts.
#[cfg(test)]
pub(crate) fn host_check(home: &Path, host: &str, key: &str) -> Result<()> {
    let ssh = home.join(".ssh");
    let rule = resolve_ssh_config(&ssh.join("config"), host);
    let (algo, b64) = key.split_once(' ').context("key line")?;
    let blob = base64::engine::general_purpose::STANDARD.decode(b64)?;
    KnownHostsDb::load(&ssh.join("known_hosts"))?.verify(&rule.host_name, &rule.port, algo, &blob)
}

// ── Audit Entry & Run Config ─────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditEntry {
    ts_utc: String,
    host: String,
    transport: String,
    kex_negotiated: String,
    host_key_sha256: String,
    identity: String,
    remote_cmd: String,
    exit_code: i32,
    bytes_in: i64,
    bytes_out: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

struct RunConfig {
    args: Vec<String>,
    home_dir: PathBuf,
    audit_path: PathBuf,
    ssh_config: PathBuf,
    known_hosts: PathBuf,
    zt_addr: String,
    probe_zt: bool,
}

#[derive(Debug, Default, Clone)]
struct CliOpts {
    raw_host: String,
    user: String,
    port: String,
    send_env: Vec<String>,
    known_hosts_file: String,
    config_file: String,
    remote_cmd: String,
    print_config: bool,
    verbose: bool,
}

#[derive(Debug, Default, Clone)]
struct SshHostRule {
    patterns: Vec<String>,
    host_name: String,
    port: String,
    user: String,
}

fn append_audit(path: &Path, entry: &AuditEntry) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(&line)?;
    Ok(())
}

async fn run_with_io(
    rc: RunConfig,
    stdin: Option<Box<dyn Read + Send>>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut entry = AuditEntry {
        ts_utc: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        host: String::new(),
        transport: "none".to_string(),
        kex_negotiated: String::new(),
        host_key_sha256: String::new(),
        identity: String::new(),
        remote_cmd: String::new(),
        exit_code: 1,
        bytes_in: 0,
        bytes_out: 0,
        error: None,
    };
    let mut write_audit = true;

    let code = run_inner(&rc, stdin, stdout, stderr, &mut entry, &mut write_audit).await;
    entry.exit_code = code;

    if write_audit {
        if let Err(err) = append_audit(&rc.audit_path, &entry) {
            let _ = writeln!(stderr, "hanzo-git-ssh: audit write failed: {err}");
        }
    }
    code
}

async fn run_inner(
    rc: &RunConfig,
    stdin: Option<Box<dyn Read + Send>>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    entry: &mut AuditEntry,
    write_audit: &mut bool,
) -> i32 {
    let opts = match parse_cli(&rc.args) {
        Ok(o) => o,
        Err(err) => {
            entry.error = Some(err.to_string());
            let _ = writeln!(stderr, "hanzo-git-ssh: {err}");
            return 1;
        }
    };

    entry.host = opts.raw_host.clone();
    entry.remote_cmd = opts.remote_cmd.clone();

    let cfg_path = if opts.config_file.is_empty() {
        rc.ssh_config.clone()
    } else {
        expand_home(&opts.config_file, &rc.home_dir)
    };
    let mut resolved = resolve_ssh_config(&cfg_path, &opts.raw_host);
    // Every `.zt` name of the Factory is the one server `git.zt` is, whether or
    // not ~/.ssh/config lists it.
    if resolved.host_name.is_empty() && is_zt_name(&opts.raw_host) {
        let canonical = resolve_ssh_config(&cfg_path, ZT_NAMES[0]);
        if !canonical.host_name.is_empty() {
            resolved = canonical;
        }
    }

    let connect_host = if resolved.host_name.is_empty() {
        opts.raw_host.clone()
    } else {
        resolved.host_name.clone()
    };

    let factory = is_factory_host(&opts.raw_host) || is_factory_host(&connect_host);
    if (is_github_host(&opts.raw_host) || is_github_host(&connect_host))
        && opts.remote_cmd.starts_with("git-receive-pack")
    {
        entry.transport = "blocked".to_string();
        entry.error = Some(format!(
            "push to {:?} blocked by Factory-only policy",
            opts.raw_host
        ));
        let _ = writeln!(
            stderr,
            "hanzo-git-ssh: refused push to {:?} (Factory-only policy; GitHub is a mirror)",
            opts.raw_host
        );
        return 1;
    }
    if !factory {
        *write_audit = false;
        return system_ssh(&rc.args, stderr).await;
    }

    let user = if !opts.user.is_empty() {
        opts.user.clone()
    } else if !resolved.user.is_empty() {
        resolved.user.clone()
    } else {
        "git".to_string()
    };

    let port = if !opts.port.is_empty() {
        opts.port.clone()
    } else if !resolved.port.is_empty() {
        resolved.port.clone()
    } else {
        "22".to_string()
    };

    // OpenSSH -G probe (used by git to detect SSH capabilities without connecting).
    if opts.print_config {
        *write_audit = false;
        let _ = writeln!(
            stdout,
            "hostname {connect_host}\nuser {user}\nport {port}\nkexalgorithms {STRICT_PQ_KEX}"
        );
        return 0;
    }

    let kh_path = if opts.known_hosts_file.is_empty() {
        rc.known_hosts.clone()
    } else {
        expand_home(&opts.known_hosts_file, &rc.home_dir)
    };
    let kh_db = match KnownHostsDb::load(&kh_path) {
        Ok(db) => db,
        Err(err) => {
            entry.error = Some(format!("known_hosts: {err}"));
            let _ = writeln!(
                stderr,
                "hanzo-git-ssh: load known_hosts {}: {err}",
                kh_path.display()
            );
            return 1;
        }
    };

    let env_vars: Vec<(String, String)> = opts
        .send_env
        .iter()
        .filter_map(|name| std::env::var(name).ok().map(|val| (name.clone(), val)))
        .collect();

    let mut run = GitRun {
        rc,
        opts: &opts,
        user,
        connect_host,
        port,
        kh_path,
        kh_db,
        env_vars,
        stdin,
        stdout,
        stderr,
        entry,
        offered: Vec::new(),
        held: None,
    };
    let guarded = run.guarded();
    let held = session::share(&rc.home_dir, guarded, || {
        let _ = writeln!(
            run.stderr,
            "hanzo-git-ssh: waiting while the tunnel on port {guarded} is being restarted"
        );
    })
    .await;
    run.held = held.ok();
    let user_addr = (!rc.zt_addr.is_empty()).then_some(rc.zt_addr.as_str());
    match recover::drive(&mut run, user_addr).await {
        Ok(code) => {
            run.entry.error = None;
            code
        }
        Err(message) => {
            let _ = writeln!(run.stderr, "hanzo-git-ssh: {message}");
            run.entry.error = Some(message);
            1
        }
    }
}

// ── CLI, ~/.ssh/config, Policy Helpers ───────────────────────────────────────

fn parse_cli(args: &[String]) -> Result<CliOpts> {
    let mut o = CliOpts::default();
    let value_flags = b"BbcDEeFIiJLlmoOPpQRSWw";
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a == "-" {
            break;
        }
        let bytes = a.as_bytes();
        if bytes.len() >= 2 && value_flags.contains(&bytes[1]) {
            let val = if bytes.len() > 2 {
                a[2..].to_string()
            } else {
                i += 1;
                if i >= args.len() {
                    bail!("missing value for flag {a}");
                }
                args[i].clone()
            };
            apply_flag(&mut o, bytes[1], &val);
        } else {
            let rest = &a[1..];
            if rest.contains('v') {
                o.verbose = true;
            }
            if rest.contains('G') {
                o.print_config = true;
            }
        }
        i += 1;
    }

    if i >= args.len() {
        bail!("usage: hanzo-git-ssh [options] [user@]host command");
    }
    let mut target = args[i].as_str();
    i += 1;

    if let Some(at) = target.rfind('@') {
        if o.user.is_empty() {
            o.user = target[..at].to_string();
        }
        target = &target[at + 1..];
    }
    target = target.trim_start_matches('[').trim_end_matches(']');
    o.raw_host = target.trim().to_ascii_lowercase();

    if i < args.len() {
        o.remote_cmd = args[i..].join(" ");
    }
    Ok(o)
}

fn apply_flag(o: &mut CliOpts, flag: u8, val: &str) {
    match flag {
        b'p' | b'P' => o.port = val.to_string(),
        b'l' => o.user = val.to_string(),
        b'F' => o.config_file = val.to_string(),
        b'o' => {
            let (k, v) = split_option(val);
            match k.to_ascii_lowercase().as_str() {
                "sendenv" => o.send_env.push(v),
                "port" => o.port = v,
                "user" => o.user = v,
                "userknownhostsfile" => o.known_hosts_file = v,
                _ => {}
            }
        }
        _ => {}
    }
}

fn split_option(s: &str) -> (String, String) {
    let s = s.trim();
    if let Some(idx) = s.find(['=', ' ', '\t']) {
        let k = s[..idx].trim().to_string();
        let v = s[idx + 1..]
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
        (k, v)
    } else {
        (s.to_string(), String::new())
    }
}

fn resolve_ssh_config(path: &Path, host: &str) -> SshHostRule {
    let mut out = SshHostRule::default();
    let Ok(content) = std::fs::read_to_string(path) else {
        return out;
    };

    let mut rules: Vec<SshHostRule> = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = split_option(line);
        let lk = k.to_ascii_lowercase();
        if lk == "host" {
            rules.push(SshHostRule {
                patterns: v.split_whitespace().map(str::to_string).collect(),
                ..Default::default()
            });
            continue;
        }
        let Some(cur) = rules.last_mut() else {
            continue;
        };
        match lk.as_str() {
            "hostname" if cur.host_name.is_empty() => cur.host_name = v,
            "port" if cur.port.is_empty() => cur.port = v,
            "user" if cur.user.is_empty() => cur.user = v,
            _ => {}
        }
    }

    for r in rules {
        if !match_host_patterns(&r.patterns, host) {
            continue;
        }
        if out.host_name.is_empty() && !r.host_name.is_empty() {
            out.host_name = r.host_name;
        }
        if out.port.is_empty() && !r.port.is_empty() {
            out.port = r.port;
        }
        if out.user.is_empty() && !r.user.is_empty() {
            out.user = r.user;
        }
    }
    out
}

fn match_host_patterns(patterns: &[String], host: &str) -> bool {
    let mut matched = false;
    let host_lc = host.to_ascii_lowercase();
    for p in patterns {
        let (neg, pat) = match p.strip_prefix('!') {
            Some(rest) => (true, rest.to_ascii_lowercase()),
            None => (false, p.to_ascii_lowercase()),
        };
        if wildcard_match(pat.as_bytes(), host_lc.as_bytes()) {
            if neg {
                return false;
            }
            matched = true;
        }
    }
    matched
}

fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn expand_home(p: &str, home: &Path) -> PathBuf {
    if p == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = p.strip_prefix("~/") {
        return home.join(rest);
    }
    PathBuf::from(p)
}

fn is_github_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "github.com"
        || h.ends_with(".github.com")
        || h == "github-zeekay"
        || h == "github-hanzo-dev"
}

/// Any host that is not the Factory's is OpenSSH's to reach.
async fn system_ssh(args: &[String], stderr: &mut dyn Write) -> i32 {
    match TokioCommand::new("ssh").args(args).status().await {
        Ok(status) => status.code().unwrap_or(255),
        Err(err) => {
            let _ = writeln!(stderr, "hanzo-git-ssh: cannot run ssh: {err}");
            255
        }
    }
}

fn is_disallowed_ecdsa_key_algo(algo: &str) -> bool {
    algo.starts_with("ecdsa-sha2-nistp") || algo.starts_with("sk-ecdsa-sha2-nistp")
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn normalize_known_host(host: &str, port: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    if port == "22" {
        if h.contains(':') && !h.starts_with('[') {
            format!("[{h}]")
        } else {
            h
        }
    } else {
        format!("[{h}]:{port}")
    }
}

// ── Transport Dialing (ZT-only, fail closed) ─────────────────────────────────

struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: Box<dyn AsyncRead + Unpin + Send>,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

struct TransportStream {
    reader: Box<dyn AsyncRead + Send + Unpin>,
    writer: Box<dyn AsyncWrite + Send + Unpin>,
}

/// The loopback port of the tunnel: the one `~/.ssh/config` names for a tunnel
/// on this machine (`hanzo link git --port`), else the default.
fn tunnel_port(connect_host: &str, port: &str) -> u16 {
    let local = matches!(connect_host, "127.0.0.1" | "localhost");
    match port.parse() {
        Ok(port) if local && port != 22 => port,
        _ => DEFAULT_ZT_PORT,
    }
}

async fn dial_transport(
    rc: &RunConfig,
    raw_host: &str,
    port: u16,
) -> std::result::Result<(TransportStream, &'static str), (&'static str, anyhow::Error)> {
    let unreachable = |addr: &str| {
        (
            "hanzo-zt",
            anyhow!(
                "Hanzo ZT tunnel unreachable at {addr} for {raw_host:?} (run `hanzo link git`; no public TCP fallback)"
            ),
        )
    };
    if !rc.zt_addr.is_empty() {
        let stream = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(&rc.zt_addr))
            .await
            .map_err(|_| unreachable(&rc.zt_addr))?
            .map_err(|_| unreachable(&rc.zt_addr))?;
        let _ = stream.set_nodelay(true);
        let (r, w) = stream.into_split();
        return Ok((
            TransportStream {
                reader: Box::new(r),
                writer: Box::new(w),
            },
            "hanzo-zt",
        ));
    }
    let addr = format!("127.0.0.1:{port}");
    if rc.probe_zt {
        if let Some(stream) = try_dial_zt(&addr).await {
            return Ok((stream, "hanzo-zt"));
        }
    }
    Err(unreachable(&addr))
}

async fn try_dial_zt(addr: &str) -> Option<TransportStream> {
    let mut stream = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    let mut prefix = Vec::with_capacity(128);
    let mut buf = [0u8; 256];
    tokio::time::timeout(DIAL_TIMEOUT, async {
        loop {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            prefix.extend_from_slice(&buf[..n]);
            if prefix.contains(&b'\n') {
                return Some(());
            }
            if prefix.len() > 256 {
                return None;
            }
        }
    })
    .await
    .ok()??;
    if !prefix.starts_with(b"SSH-2.0-") {
        return None;
    }
    let (r, w) = stream.into_split();
    Some(TransportStream {
        reader: Box::new(PrefixedStream {
            prefix,
            pos: 0,
            inner: Box::new(r),
        }),
        writer: Box::new(w),
    })
}

// ── SSH Wire Encoding / Decoding ─────────────────────────────────────────────

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    #[cfg(test)]
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn bytes(&mut self, data: &[u8]) {
        self.u32(data.len() as u32);
        self.buf.extend_from_slice(data);
    }

    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    fn name_list(&mut self, list: &[&str]) {
        let joined = list.join(",");
        self.str(&joined);
    }

    fn raw(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8> {
        if self.remaining() < 1 {
            bail!("unexpected EOF reading u8");
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn bool(&mut self) -> Result<bool> {
        Ok(self.u8()? != 0)
    }

    fn u32(&mut self) -> Result<u32> {
        if self.remaining() < 4 {
            bail!("unexpected EOF reading u32");
        }
        let v = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64> {
        if self.remaining() < 8 {
            bail!("unexpected EOF reading u64");
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_be_bytes(arr))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        if self.remaining() < N {
            bail!("unexpected EOF reading {N} bytes");
        }
        let mut arr = [0u8; N];
        arr.copy_from_slice(&self.data[self.pos..self.pos + N]);
        self.pos += N;
        Ok(arr)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if self.remaining() < len {
            bail!("unexpected EOF reading string of length {len}");
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    fn str(&mut self) -> Result<&'a str> {
        let b = self.bytes()?;
        std::str::from_utf8(b).context("invalid UTF-8 in SSH string")
    }

    fn name_list(&mut self) -> Result<Vec<String>> {
        let s = self.str()?;
        if s.is_empty() {
            return Ok(Vec::new());
        }
        Ok(s.split(',').map(str::to_string).collect())
    }
}

fn sha256_fingerprint(pubkey_blob: &[u8]) -> String {
    let digest = Sha256::digest(pubkey_blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

// ── AES-256-GCM OpenSSH Packet Cipher (RFC 5647) ─────────────────────────────

struct Aes256GcmState {
    cipher: Aes256Gcm,
    iv: [u8; 12],
}

impl Aes256GcmState {
    fn new(key: &[u8; 32], iv: [u8; 12]) -> Self {
        let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256 key");
        Self { cipher, iv }
    }

    /// Increment the 64-bit invocation counter in bytes 4..12 (big-endian) per RFC 5647 §7.1.
    fn inc_iv(&mut self) {
        let ctr = u64::from_be_bytes(self.iv[4..12].try_into().expect("8 bytes"));
        self.iv[4..12].copy_from_slice(&ctr.wrapping_add(1).to_be_bytes());
    }

    /// Encrypt SSH payload into wire bytes: `aad(4B) || ciphertext(packet_len) || tag(16B)`.
    fn seal_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > MAX_PACKET_LEN {
            bail!("SSH packet payload too large ({} bytes)", payload.len());
        }
        let mut padding = 16 - ((1 + payload.len()) % 16);
        if padding < 4 {
            padding += 16;
        }
        let packet_len = (1 + payload.len() + padding) as u32;
        let aad = packet_len.to_be_bytes();

        let mut buf = Vec::with_capacity(4 + packet_len as usize + 16);
        buf.extend_from_slice(&aad);
        buf.push(padding as u8);
        buf.extend_from_slice(payload);
        let pad_start = buf.len();
        buf.resize(pad_start + padding, 0);
        OsRng.fill_bytes(&mut buf[pad_start..]);

        let nonce = Nonce::from(self.iv);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, &aad, &mut buf[4..])
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;
        buf.extend_from_slice(&tag[..]);
        self.inc_iv();
        Ok(buf)
    }

    /// Decrypt SSH packet given unencrypted 4-byte length prefix (`aad`) and `ct || tag(16B)`.
    fn open_packet(&mut self, aad: [u8; 4], mut ct_and_tag: Vec<u8>) -> Result<Vec<u8>> {
        if ct_and_tag.len() < 16 + 5 {
            bail!("AES-256-GCM packet too short");
        }
        let tag_offset = ct_and_tag.len() - 16;
        let tag_arr: [u8; 16] = ct_and_tag[tag_offset..].try_into().expect("16B GCM tag");
        let tag = Tag::from(tag_arr);
        ct_and_tag.truncate(tag_offset);

        let nonce = Nonce::from(self.iv);
        self.cipher
            .decrypt_in_place_detached(&nonce, &aad, &mut ct_and_tag, &tag)
            .map_err(|_| anyhow!("AES-256-GCM authentication tag verification failed"))?;
        self.inc_iv();

        let padding = ct_and_tag[0] as usize;
        if padding < 4 || 1 + padding > ct_and_tag.len() {
            bail!("invalid SSH padding length {padding}");
        }
        let payload_end = ct_and_tag.len() - padding;
        Ok(ct_and_tag[1..payload_end].to_vec())
    }
}

// ── Packet Transport (Reader / Writer Split) ─────────────────────────────────

struct PacketWriter {
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    cipher: Option<Aes256GcmState>,
    seq: u32,
    strict_mode: bool,
}

impl PacketWriter {
    fn new(writer: Box<dyn AsyncWrite + Unpin + Send>) -> Self {
        Self {
            writer,
            cipher: None,
            seq: 0,
            strict_mode: false,
        }
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes).await?;
        self.writer.flush().await?;
        Ok(())
    }

    async fn write_packet(&mut self, payload: &[u8]) -> Result<()> {
        let frame = if let Some(ref mut aead) = self.cipher {
            aead.seal_packet(payload)?
        } else {
            // Unencrypted SSH packet: total (4 + 1 + payload + pad) aligned to 8 bytes, pad >= 4.
            let mut padding = 8 - ((5 + payload.len()) % 8);
            if padding < 4 {
                padding += 8;
            }
            let packet_len = (1 + payload.len() + padding) as u32;
            let mut buf = Vec::with_capacity(4 + packet_len as usize);
            buf.extend_from_slice(&packet_len.to_be_bytes());
            buf.push(padding as u8);
            buf.extend_from_slice(payload);
            let pad_start = buf.len();
            buf.resize(pad_start + padding, 0);
            OsRng.fill_bytes(&mut buf[pad_start..]);
            buf
        };
        self.writer.write_all(&frame).await?;
        self.writer.flush().await?;
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }

    fn activate_cipher(&mut self, aead: Aes256GcmState) {
        self.cipher = Some(aead);
        if self.strict_mode {
            self.seq = 0;
        }
    }
}

struct PacketReader {
    reader: Box<dyn AsyncRead + Unpin + Send>,
    cipher: Option<Aes256GcmState>,
    seq: u32,
    strict_mode: bool,
}

impl PacketReader {
    fn new(reader: Box<dyn AsyncRead + Unpin + Send>) -> Self {
        Self {
            reader,
            cipher: None,
            seq: 0,
            strict_mode: false,
        }
    }

    /// Read the server identification string (`SSH-2.0-...`), skipping any RFC 4253 §4.2 pre-banner lines.
    async fn read_banner(&mut self) -> Result<String> {
        let mut lines = 0usize;
        loop {
            lines += 1;
            if lines > 64 {
                bail!("too many pre-banner lines before SSH identification");
            }
            let mut line = Vec::with_capacity(64);
            let mut byte = [0u8; 1];
            loop {
                let n = self.reader.read(&mut byte).await?;
                if n == 0 {
                    bail!("unexpected EOF reading SSH banner");
                }
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    line.push(byte[0]);
                }
                if line.len() > 255 {
                    bail!("SSH banner line exceeds 255 bytes");
                }
            }
            if line.starts_with(b"SSH-") {
                let banner = String::from_utf8(line).context("invalid UTF-8 in SSH banner")?;
                if !banner.starts_with("SSH-2.0-") {
                    bail!("unsupported SSH protocol version: {banner:?}");
                }
                return Ok(banner);
            }
        }
    }

    async fn read_packet(&mut self) -> Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        self.reader.read_exact(&mut len_buf).await?;
        let packet_len = u32::from_be_bytes(len_buf) as usize;
        if !(5..=MAX_PACKET_LEN).contains(&packet_len) {
            bail!("invalid SSH packet length {packet_len}");
        }
        let payload = if let Some(ref mut aead) = self.cipher {
            let mut body = vec![0u8; packet_len + 16];
            self.reader.read_exact(&mut body).await?;
            aead.open_packet(len_buf, body)?
        } else {
            let mut body = vec![0u8; packet_len];
            self.reader.read_exact(&mut body).await?;
            let padding = body[0] as usize;
            if padding < 4 || 1 + padding > body.len() {
                bail!("invalid unencrypted SSH padding length {padding}");
            }
            body[1..body.len() - padding].to_vec()
        };
        self.seq = self.seq.wrapping_add(1);
        Ok(payload)
    }

    fn activate_cipher(&mut self, aead: Aes256GcmState) {
        self.cipher = Some(aead);
        if self.strict_mode {
            self.seq = 0;
        }
    }
}

// ── Known Hosts Verification ─────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct KnownHostEntry {
    /// Where it stands in the file, from 1.
    line: usize,
    revoked: bool,
    cert_authority: bool,
    host_field: String,
    key_algo: String,
    key_blob: Vec<u8>,
}

#[derive(Debug, Clone)]
struct KnownHostsDb {
    path: PathBuf,
    entries: Vec<KnownHostEntry>,
}

impl KnownHostsDb {
    fn load(path: &Path) -> Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            ..Self::parse(&raw)
        })
    }

    fn parse(raw: &str) -> Self {
        let mut entries = Vec::new();
        for (index, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            let (revoked, cert_authority, host_field) = if first == "@revoked" {
                let Some(h) = parts.next() else { continue };
                (true, false, h)
            } else if first == "@cert-authority" {
                let Some(h) = parts.next() else { continue };
                (false, true, h)
            } else if first.starts_with('@') {
                continue;
            } else {
                (false, false, first)
            };
            let (Some(key_algo), Some(b64_blob)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Ok(key_blob) = base64::engine::general_purpose::STANDARD.decode(b64_blob) else {
                continue;
            };
            entries.push(KnownHostEntry {
                line: index + 1,
                revoked,
                cert_authority,
                host_field: host_field.to_string(),
                key_algo: key_algo.to_string(),
                key_blob,
            });
        }
        Self {
            path: PathBuf::new(),
            entries,
        }
    }

    fn covers(&self, target: &str) -> bool {
        self.entries.iter().any(|e| {
            !e.revoked && !e.cert_authority && known_host_field_matches(&e.host_field, target)
        })
    }

    fn verify(&self, host: &str, port: &str, key_algo: &str, key_blob: &[u8]) -> Result<()> {
        if is_disallowed_ecdsa_key_algo(key_algo) {
            bail!("classical NIST ECDSA host key {key_algo:?} is disabled; use ML-DSA or Ed25519");
        }
        let target = normalize_known_host(host, port);
        let mut other = None;
        let mut saw_key_match = false;
        for entry in &self.entries {
            if entry.cert_authority {
                continue;
            }
            if entry.revoked && entry.key_blob != key_blob {
                continue;
            }
            if entry.revoked {
                bail!(
                    "known_hosts: host key for {target} is revoked at line {} of {}",
                    entry.line,
                    self.path.display()
                );
            }
            if known_host_field_matches(&entry.host_field, &target) {
                other.get_or_insert(entry.line);
                if entry.key_blob == key_blob {
                    saw_key_match = true;
                }
            }
        }
        if saw_key_match {
            return Ok(());
        }
        if let Some(line) = other {
            bail!(
                "known_hosts: host key mismatch for {target}: line {line} of {} holds another key than the server's {}",
                self.path.display(),
                sha256_fingerprint(key_blob)
            );
        }
        bail!(
            "known_hosts: unknown host {target} (fingerprint {})",
            sha256_fingerprint(key_blob)
        );
    }
}

fn known_host_field_matches(host_field: &str, target: &str) -> bool {
    if let Some(rest) = host_field.strip_prefix("|1|") {
        let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
            return false;
        };
        let Ok(salt) = base64::engine::general_purpose::STANDARD.decode(salt_b64) else {
            return false;
        };
        let Ok(expected) = base64::engine::general_purpose::STANDARD.decode(hash_b64) else {
            return false;
        };
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
        let tag = ring::hmac::sign(&key, target.as_bytes());
        return tag.as_ref() == expected.as_slice();
    }

    let mut matched = false;
    let target_lc = target.to_ascii_lowercase();
    for raw_pat in host_field.split(',') {
        let (neg, pat) = match raw_pat.strip_prefix('!') {
            Some(r) => (true, r.to_ascii_lowercase()),
            None => (false, raw_pat.to_ascii_lowercase()),
        };
        if wildcard_match(pat.as_bytes(), target_lc.as_bytes()) {
            if neg {
                return false;
            }
            matched = true;
        }
    }
    matched
}

fn preferred_host_key_algos(kh_path: &Path, host: &str, port: &str) -> Vec<String> {
    let base = [KEY_ALGO_ED25519, KEY_ALGO_RSA_SHA256, KEY_ALGO_RSA_SHA512];
    let target = normalize_known_host(host, port);
    let mut front: Vec<String> = Vec::new();
    if let Ok(db) = KnownHostsDb::load(kh_path) {
        for entry in db.entries {
            if entry.revoked || entry.cert_authority {
                continue;
            }
            if !known_host_field_matches(&entry.host_field, &target) {
                continue;
            }
            if is_disallowed_ecdsa_key_algo(&entry.key_algo) {
                continue;
            }
            let algo = if entry.key_algo == KEY_ALGO_RSA {
                KEY_ALGO_RSA_SHA256.to_string()
            } else {
                entry.key_algo
            };
            if base.contains(&algo.as_str()) && !front.contains(&algo) {
                front.push(algo);
            }
        }
    }
    let mut out = front;
    for a in base {
        let s = a.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

fn parse_host_key_algo(key_blob: &[u8]) -> Result<String> {
    let mut r = WireReader::new(key_blob);
    Ok(r.str()?.to_string())
}

fn verify_host_signature(
    host_key_blob: &[u8],
    exchange_hash: &[u8],
    sig_blob: &[u8],
) -> Result<()> {
    let mut kr = WireReader::new(host_key_blob);
    let key_type = kr.str()?;
    if is_disallowed_ecdsa_key_algo(key_type) {
        bail!("classical NIST ECDSA host key {key_type:?} is disabled");
    }

    let mut sr = WireReader::new(sig_blob);
    let sig_algo = sr.str()?;
    let sig_bytes = sr.bytes()?;

    match key_type {
        KEY_ALGO_ED25519 => {
            if sig_algo != KEY_ALGO_ED25519 {
                bail!("unexpected host signature algorithm {sig_algo:?} for ssh-ed25519");
            }
            let pk_bytes = kr.bytes()?;
            let pk_arr: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| anyhow!("invalid Ed25519 host public key length"))?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| anyhow!("invalid Ed25519 host signature length"))?;
            let vk = VerifyingKey::from_bytes(&pk_arr)
                .map_err(|e| anyhow!("invalid Ed25519 host public key: {e}"))?;
            vk.verify_strict(exchange_hash, &Signature::from_bytes(&sig_arr))
                .map_err(|_| anyhow!("Ed25519 host key signature verification failed"))?;
            Ok(())
        }
        KEY_ALGO_RSA => {
            let e = kr.bytes()?;
            let n = kr.bytes()?;
            let alg = match sig_algo {
                KEY_ALGO_RSA_SHA256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                KEY_ALGO_RSA_SHA512 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
                other => bail!("unsupported or insecure RSA host signature algorithm {other:?}"),
            };
            let rsa = ring::signature::RsaPublicKeyComponents {
                n: strip_leading_zeros(n),
                e: strip_leading_zeros(e),
            };
            rsa.verify(alg, exchange_hash, sig_bytes)
                .map_err(|_| anyhow!("RSA host key signature verification failed"))?;
            Ok(())
        }
        other => bail!("unsupported host key type {other:?}"),
    }
}

fn strip_leading_zeros(b: &[u8]) -> &[u8] {
    let first_nz = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[first_nz..]
}

// ── OpenSSH Private Keys & User Certificates ─────────────────────────────────

#[derive(Clone)]
struct AuthSigner {
    algo: String,
    pubkey_blob: Vec<u8>,
    signing_key: SigningKey,
    label: String,
}

impl AuthSigner {
    fn sign_ssh(&self, data: &[u8]) -> Vec<u8> {
        let sig = self.signing_key.sign(data).to_bytes();
        let mut w = WireWriter::new();
        // RFC 4252 / PROTOCOL.certkeys: inner Signature.Format is always the underlying key algo.
        w.str(KEY_ALGO_ED25519);
        w.bytes(&sig);
        w.into_vec()
    }
}

#[cfg(test)]
fn ed25519_pubkey_blob(pub_bytes: &[u8; 32]) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.str(KEY_ALGO_ED25519);
    w.bytes(pub_bytes);
    w.into_vec()
}

/// Parse an unencrypted OpenSSH Ed25519 private key (`-----BEGIN OPENSSH PRIVATE KEY-----`).
fn parse_openssh_ed25519_private_key(pem_bytes: &[u8]) -> Result<(SigningKey, [u8; 32])> {
    let text = std::str::from_utf8(pem_bytes).context("private key is not UTF-8")?;
    let mut b64 = String::new();
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            in_block = true;
            continue;
        }
        if trimmed == "-----END OPENSSH PRIVATE KEY-----" {
            break;
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    if !in_block || b64.is_empty() {
        bail!("not an OPENSSH PRIVATE KEY PEM block");
    }

    let raw = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .context("decoding OpenSSH private key base64")?,
    );
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if raw.len() < MAGIC.len() || &raw[..MAGIC.len()] != MAGIC {
        bail!("invalid openssh-key-v1 magic");
    }

    let mut r = WireReader::new(&raw[MAGIC.len()..]);
    let cipher_name = r.str()?;
    let kdf_name = r.str()?;
    let kdf_opts = r.bytes()?;
    if cipher_name != "none" || kdf_name != "none" || !kdf_opts.is_empty() {
        bail!("encrypted OpenSSH private keys are not supported");
    }
    let num_keys = r.u32()?;
    if num_keys != 1 {
        bail!("multi-key OpenSSH private key files are not supported");
    }
    let _pub_blob = r.bytes()?;
    let priv_block = r.bytes()?;

    let mut pr = WireReader::new(priv_block);
    let check1 = pr.u32()?;
    let check2 = pr.u32()?;
    if check1 != check2 {
        bail!("OpenSSH private key checkint mismatch");
    }
    let key_type = pr.str()?;
    if is_disallowed_ecdsa_key_algo(key_type) {
        bail!("classical NIST ECDSA private key {key_type:?} is disallowed");
    }
    if key_type != KEY_ALGO_ED25519 {
        bail!("unsupported OpenSSH private key type {key_type:?}");
    }
    let pub_slice = pr.bytes()?;
    let priv_slice = pr.bytes()?;
    let _comment = pr.str()?;

    // Verify OpenSSH deterministic padding (1, 2, 3, ...).
    let pad = &priv_block[pr.pos..];
    for (idx, &b) in pad.iter().enumerate() {
        if b != (idx + 1) as u8 {
            bail!("invalid OpenSSH private key padding");
        }
    }

    if pub_slice.len() != 32 || priv_slice.len() != 64 {
        bail!("unexpected Ed25519 key material length");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&priv_slice[..32]);
    let signing_key = SigningKey::from_bytes(&seed);
    let derived_pub = signing_key.verifying_key().to_bytes();
    if derived_pub.as_slice() != pub_slice || derived_pub.as_slice() != &priv_slice[32..64] {
        bail!("Ed25519 private key public portion mismatch");
    }
    Ok((signing_key, derived_pub))
}

#[derive(Debug, Clone)]
struct ParsedUserCert {
    cert_blob: Vec<u8>,
    pub_bytes: [u8; 32],
    key_id: String,
    valid_after: u64,
    valid_before: u64,
}

fn is_cert_fresh(valid_before: u64, margin: u64, now: SystemTime) -> bool {
    let Ok(now) = now.duration_since(UNIX_EPOCH) else {
        return false;
    };
    now.as_secs().saturating_add(margin) < valid_before
}

fn parse_ed25519_user_cert(cert_line: &str) -> Result<ParsedUserCert> {
    let mut fields = cert_line.split_whitespace();
    let Some(cert_type_str) = fields.next() else {
        bail!("empty certificate file");
    };
    if cert_type_str != CERT_ALGO_ED25519_V01 {
        bail!("not an ssh-ed25519-cert-v01@openssh.com certificate ({cert_type_str})");
    }
    let Some(b64) = fields.next() else {
        bail!("missing certificate base64 payload");
    };
    let cert_blob = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .context("decoding certificate base64")?;

    let mut r = WireReader::new(&cert_blob);
    let wire_type = r.str()?;
    if wire_type != CERT_ALGO_ED25519_V01 {
        bail!("certificate wire type mismatch: {wire_type}");
    }
    let _nonce = r.bytes()?;
    let pk_slice = r.bytes()?;
    let pub_bytes: [u8; 32] = pk_slice
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 public key length in certificate"))?;
    let _serial = r.u64()?;
    let cert_type = r.u32()?;
    if cert_type != SSH_CERT_TYPE_USER {
        bail!("certificate type {cert_type} is not SSH_CERT_TYPE_USER (1)");
    }
    let key_id = r.str()?.to_string();
    let _valid_principals = r.bytes()?;
    let valid_after = r.u64()?;
    let valid_before = r.u64()?;
    let _critical_options = r.bytes()?;
    let _extensions = r.bytes()?;
    let _reserved = r.bytes()?;
    let _signature_key = r.bytes()?;
    let _signature = r.bytes()?;
    if r.remaining() != 0 {
        bail!("unexpected trailing bytes in OpenSSH certificate");
    }

    Ok(ParsedUserCert {
        cert_blob,
        pub_bytes,
        key_id,
        valid_after,
        valid_before,
    })
}

/// The IAM identity: `~/.ssh/hanzo_ed25519` with its valid user certificate
/// (checking `~/.ssh/hanzo_ed25519-cert.pub` and `~/.hanzo/auth/ssh-cert.pub`),
/// good for at least `margin` more seconds and matching the private key.
fn iam_signer(home: &Path, margin: u64, now: SystemTime) -> Result<AuthSigner> {
    let key = home.join(".ssh").join("hanzo_ed25519");
    let primary_cert = home.join(".ssh").join("hanzo_ed25519-cert.pub");
    let auth_cert = home.join(".hanzo").join("auth").join("ssh-cert.pub");
    let pem =
        Zeroizing::new(std::fs::read(&key).with_context(|| format!("reading {}", key.display()))?);
    let (signing_key, pub_bytes) = parse_openssh_ed25519_private_key(&pem)?;

    let load_valid = |path: &Path| -> Result<(ParsedUserCert, String)> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cert = parse_ed25519_user_cert(&raw)?;
        if cert.pub_bytes != pub_bytes {
            bail!("{} is for another key", path.display());
        }
        if !is_cert_fresh(cert.valid_before, margin, now) {
            bail!("{} has expired", path.display());
        }
        Ok((cert, raw))
    };

    let cert = match load_valid(&primary_cert) {
        Ok((cert, raw)) => {
            // Keep `~/.hanzo/auth/ssh-cert.pub` synchronized atomically (`0600`) if missing/stale.
            if load_valid(&auth_cert).is_err() {
                let _ = crate::commands::auth::write_certificate_atomic(&auth_cert, &raw);
            }
            cert
        }
        Err(primary_err) => match load_valid(&auth_cert) {
            Ok((cert, raw)) => {
                let _ = crate::commands::auth::write_certificate_atomic(&primary_cert, &raw);
                cert
            }
            Err(_) => return Err(primary_err),
        },
    };
    Ok(AuthSigner {
        algo: CERT_ALGO_ED25519_V01.to_string(),
        pubkey_blob: cert.cert_blob,
        signing_key,
        label: format!("cert:{}", cert.key_id),
    })
}

/// Maximum time to wait for another process renewing the IAM SSH certificate.
const SSH_CERT_LOCK_TIMEOUT: Duration = Duration::from_secs(20);
/// Upper bound on a single SSH certificate mint operation while holding the renewal lock.
const SSH_CERT_MINT_TIMEOUT: Duration = Duration::from_secs(35);

/// [`iam_signer`], serialized under a bounded OS file lock and running `mint`
/// when the certificate is missing, malformed, or within [`CERT_RENEW_SECS`]
/// (5 min) of expiry. Concurrent callers wait up to [`SSH_CERT_LOCK_TIMEOUT`]
/// and reuse the newly minted cert; any mint failure or timeout releases the
/// lock immediately.
async fn fresh_signer(
    home: &Path,
    now: SystemTime,
    mint: impl std::future::Future<Output = Result<()>>,
) -> Result<AuthSigner> {
    fresh_signer_with_timeouts(
        home,
        now,
        SSH_CERT_LOCK_TIMEOUT,
        SSH_CERT_MINT_TIMEOUT,
        mint,
    )
    .await
}

async fn fresh_signer_with_timeouts(
    home: &Path,
    now: SystemTime,
    lock_timeout: Duration,
    mint_timeout: Duration,
    mint: impl std::future::Future<Output = Result<()>>,
) -> Result<AuthSigner> {
    if let Ok(signer) = iam_signer(home, CERT_RENEW_SECS, now) {
        return Ok(signer);
    }
    let _guard = lock_in_auth_dir_timeout(home, "ssh-cert.pub", lock_timeout).await?;
    // Re-check after acquiring the OS flock: a concurrent `hanzo git-ssh` may have just minted it.
    if let Ok(signer) = iam_signer(home, CERT_RENEW_SECS, now) {
        return Ok(signer);
    }
    match tokio::time::timeout(mint_timeout, mint).await {
        Ok(res) => res?,
        Err(_) => bail!(
            "timed out after {:.1}s minting IAM SSH certificate — lock released; verify api.hanzo.ai health or run `hanzo auth ssh-cert`",
            mint_timeout.as_secs_f64()
        ),
    }
    iam_signer(home, 0, now)
}

/// What `hanzo auth ssh-cert` does, without a word on stdout: git reads it.
/// Mints fabric-first over private `.zt` Pure-PQ ZAP (`iam.zt:9653` / `cloud.zt:9653`)
/// via `mint_ssh_cert`, falling back to public HTTPS only when Pure-PQ certs are
/// absent or `.zt` is unreachable and `HANZO_ZAP_ONLY` is unset.
async fn mint_iam_cert() -> Result<()> {
    let mut cfg = Config::load(None)?;
    mint_ssh_cert(
        &mut cfg,
        DEFAULT_BRAND,
        &SshCertOptions {
            key_path: None,
            ttl: DEFAULT_SSH_CERT_TTL.to_string(),
            audience: DEFAULT_SSH_CERT_AUDIENCE.to_string(),
            source_address: None,
            issuer: None,
            configure_ssh: false,
            json: false,
        },
    )
    .await?;
    Ok(())
}

// ── SSHv2 Handshake, Strict PQ KEX, Auth & Exec Session ──────────────────────

/// The tunnel said nothing an SSH server says.
#[derive(Debug)]
struct NoBanner;

impl std::fmt::Display for NoBanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no SSH banner from the tunnel")
    }
}

struct KexInfo {
    kex_negotiated: String,
    host_key_sha256: String,
}

struct SessionOutcome {
    /// Factory's refusal of the certificate, held back from stderr.
    unvouched: Option<String>,
    exit_code: i32,
    bytes_in: i64,
    bytes_out: i64,
}

struct SshConnection {
    reader: PacketReader,
    writer: Arc<Mutex<PacketWriter>>,
    session_id: Vec<u8>,
}

struct KexInitParsed {
    kex_algos: Vec<String>,
    host_key_algos: Vec<String>,
    ciphers_c2s: Vec<String>,
    ciphers_s2c: Vec<String>,
    compression_c2s: Vec<String>,
    compression_s2c: Vec<String>,
    first_kex_packet_follows: bool,
}

fn build_client_kexinit(host_key_algos: &[String]) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.u8(MSG_KEXINIT);
    let mut cookie = [0u8; 16];
    OsRng.fill_bytes(&mut cookie);
    w.raw(&cookie);
    w.name_list(&[STRICT_PQ_KEX, KEX_EXT_INFO_C, KEX_STRICT_C]);
    let hk_refs: Vec<&str> = host_key_algos.iter().map(String::as_str).collect();
    w.name_list(&hk_refs);
    w.name_list(&[CIPHER_AES256_GCM]);
    w.name_list(&[CIPHER_AES256_GCM]);
    w.name_list(&["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]);
    w.name_list(&["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]);
    w.name_list(&["none"]);
    w.name_list(&["none"]);
    w.name_list(&[]);
    w.name_list(&[]);
    w.bool(false);
    w.u32(0);
    w.into_vec()
}

fn parse_kexinit(payload: &[u8]) -> Result<KexInitParsed> {
    let mut r = WireReader::new(payload);
    let msg_type = r.u8()?;
    if msg_type != MSG_KEXINIT {
        bail!("expected SSH_MSG_KEXINIT (20), got {msg_type}");
    }
    let _cookie = r.fixed::<16>()?;
    let kex_algos = r.name_list()?;
    let host_key_algos = r.name_list()?;
    let ciphers_c2s = r.name_list()?;
    let ciphers_s2c = r.name_list()?;
    let _macs_c2s = r.name_list()?;
    let _macs_s2c = r.name_list()?;
    let compression_c2s = r.name_list()?;
    let compression_s2c = r.name_list()?;
    let _lang_c2s = r.name_list()?;
    let _lang_s2c = r.name_list()?;
    let first_kex_packet_follows = r.bool()?;
    let _reserved = r.u32()?;
    Ok(KexInitParsed {
        kex_algos,
        host_key_algos,
        ciphers_c2s,
        ciphers_s2c,
        compression_c2s,
        compression_s2c,
        first_kex_packet_follows,
    })
}

fn negotiate_first<'a>(what: &str, client: &'a [String], server: &[String]) -> Result<&'a str> {
    for c in client {
        if server.iter().any(|s| s == c) {
            return Ok(c.as_str());
        }
    }
    bail!(
        "no common {what} algorithm (client offered {:?}, server offered {:?})",
        client,
        server
    )
}

/// Derive SSH transport key material per RFC 4253 §7.2 using SHA-256.
/// `k_wire` is already SSH-string encoded (`ssh_string(SHA256(k_pq || k_cl))`).
fn derive_key_sha256(
    k_wire: &[u8],
    h: &[u8],
    letter: u8,
    session_id: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut hasher = Sha256::new();
    hasher.update(k_wire);
    hasher.update(h);
    hasher.update([letter]);
    hasher.update(session_id);
    out.extend_from_slice(&hasher.finalize());

    while out.len() < out_len {
        let mut h2 = Sha256::new();
        h2.update(k_wire);
        h2.update(h);
        h2.update(&out);
        out.extend_from_slice(&h2.finalize());
    }
    out.truncate(out_len);
    out
}

struct HybridKexTranscript<'a> {
    client_banner: &'a str,
    server_banner: &'a str,
    client_kexinit: &'a [u8],
    server_kexinit: &'a [u8],
    host_key_blob: &'a [u8],
    c_init: &'a [u8],
    s_reply: &'a [u8],
}

/// Compute `mlkem768x25519-sha256` combined shared secret (`K` as SSH string) and exchange hash `H`.
fn compute_mlkem768x25519_exchange(
    transcript: &HybridKexTranscript<'_>,
    k_pq: &[u8],
    k_cl: &[u8],
) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let mut secret_hasher = Sha256::new();
    secret_hasher.update(k_pq);
    secret_hasher.update(k_cl);
    let mut secret = Zeroizing::new(secret_hasher.finalize().to_vec());

    // draft-kampanakis-curdle-ssh-pq-ke §2.3.3: K is encoded as SSH string, NOT mpint.
    let mut kw = WireWriter::new();
    kw.bytes(&secret);
    let k_wire = Zeroizing::new(kw.into_vec());
    secret.zeroize();

    let mut h_hasher = Sha256::new();
    let feed_str = |hasher: &mut Sha256, data: &[u8]| {
        hasher.update((data.len() as u32).to_be_bytes());
        hasher.update(data);
    };
    feed_str(&mut h_hasher, transcript.client_banner.as_bytes());
    feed_str(&mut h_hasher, transcript.server_banner.as_bytes());
    feed_str(&mut h_hasher, transcript.client_kexinit);
    feed_str(&mut h_hasher, transcript.server_kexinit);
    feed_str(&mut h_hasher, transcript.host_key_blob);
    feed_str(&mut h_hasher, transcript.c_init);
    feed_str(&mut h_hasher, transcript.s_reply);
    h_hasher.update(&*k_wire);

    let exchange_hash = h_hasher.finalize().to_vec();
    (k_wire, exchange_hash)
}

impl SshConnection {
    async fn handshake(
        stream: TransportStream,
        host: &str,
        port: &str,
        host_key_algos: &[String],
        kh_db: &KnownHostsDb,
        _verbose: bool,
    ) -> std::result::Result<(Self, KexInfo), (Option<String>, anyhow::Error)> {
        let TransportStream { reader, writer } = stream;
        let mut reader = PacketReader::new(reader);
        let mut writer = PacketWriter::new(writer);

        // 1. Exchange SSH version banners.
        let banner_wire = format!("{CLIENT_BANNER}\r\n");
        writer
            .write_raw(banner_wire.as_bytes())
            .await
            .map_err(|e| (None, e.context(NoBanner)))?;
        let server_banner = tokio::time::timeout(DIAL_TIMEOUT, reader.read_banner())
            .await
            .map_err(|_| {
                (
                    None,
                    anyhow!("timed out reading SSH server banner").context(NoBanner),
                )
            })?
            .map_err(|e| (None, e.context(NoBanner)))?;

        // 2. Send client SSH_MSG_KEXINIT (strict PQ ONLY + kex-strict).
        let client_kexinit_payload = build_client_kexinit(host_key_algos);
        writer
            .write_packet(&client_kexinit_payload)
            .await
            .map_err(|e| (None, e.context("sending SSH_MSG_KEXINIT")))?;

        // 3. Receive server SSH_MSG_KEXINIT (in strict mode, must be the very first packet).
        let server_kexinit_payload = tokio::time::timeout(DIAL_TIMEOUT, reader.read_packet())
            .await
            .map_err(|_| (None, anyhow!("timed out reading server SSH_MSG_KEXINIT")))?
            .map_err(|e| (None, e))?;
        let server_kex = parse_kexinit(&server_kexinit_payload).map_err(|e| (None, e))?;

        let strict_mode = server_kex.kex_algos.iter().any(|a| a == KEX_STRICT_S);
        reader.strict_mode = strict_mode;
        writer.strict_mode = strict_mode;

        // 4. Negotiate algorithms (strict PQ KEX & AES-256-GCM AEAD only).
        let client_kex_list = vec![STRICT_PQ_KEX.to_string()];
        let negotiated_kex =
            negotiate_first("key exchange", &client_kex_list, &server_kex.kex_algos)
                .map_err(|e| (None, e))?
                .to_string();
        if negotiated_kex != STRICT_PQ_KEX {
            return Err((
                None,
                anyhow!("refused non-PQ key exchange algorithm {negotiated_kex:?}"),
            ));
        }

        let negotiated_hk = negotiate_first("host key", host_key_algos, &server_kex.host_key_algos)
            .map_err(|e| (None, e))?
            .to_string();
        if is_disallowed_ecdsa_key_algo(&negotiated_hk) {
            return Err((
                None,
                anyhow!("classical NIST ECDSA host key {negotiated_hk:?} is disabled"),
            ));
        }

        let client_ciphers = vec![CIPHER_AES256_GCM.to_string()];
        let _c2s = negotiate_first("cipher c2s", &client_ciphers, &server_kex.ciphers_c2s)
            .map_err(|e| (None, e))?;
        let _s2c = negotiate_first("cipher s2c", &client_ciphers, &server_kex.ciphers_s2c)
            .map_err(|e| (None, e))?;
        let client_comp = vec!["none".to_string()];
        let _comp_c2s =
            negotiate_first("compression c2s", &client_comp, &server_kex.compression_c2s)
                .map_err(|e| (None, e))?;
        let _comp_s2c =
            negotiate_first("compression s2c", &client_comp, &server_kex.compression_s2c)
                .map_err(|e| (None, e))?;

        if server_kex.first_kex_packet_follows {
            let kex_guess_ok =
                server_kex.kex_algos.first().map(String::as_str) == Some(STRICT_PQ_KEX);
            let hk_guess_ok = server_kex.host_key_algos.first() == host_key_algos.first();
            if !kex_guess_ok || !hk_guess_ok {
                let _ = reader.read_packet().await.map_err(|e| (None, e))?;
            }
        }

        // 5. Execute mlkem768x25519-sha256 hybrid PQ key exchange.
        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut OsRng);
        let ek_encoded = mlkem_ek.as_bytes();
        let x_priv = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let x_pub = x25519_dalek::PublicKey::from(&x_priv).to_bytes();

        let mut c_init = Vec::with_capacity(MLKEM768_EK_LEN + X25519_LEN);
        c_init.extend_from_slice(ek_encoded.as_ref());
        c_init.extend_from_slice(&x_pub);
        debug_assert_eq!(c_init.len(), MLKEM768_EK_LEN + X25519_LEN);

        let mut init_pkt = WireWriter::new();
        init_pkt.u8(MSG_KEX_HYBRID_INIT);
        init_pkt.bytes(&c_init);
        writer
            .write_packet(&init_pkt.into_vec())
            .await
            .map_err(|e| (None, e.context("sending SSH_MSG_KEX_HYBRID_INIT")))?;

        let reply_pkt = Self::read_kex_packet(&mut reader, MSG_KEX_HYBRID_REPLY, strict_mode)
            .await
            .map_err(|e| (None, e))?;
        let mut rr = WireReader::new(&reply_pkt);
        let _msg_type = rr.u8().map_err(|e| (None, e))?;
        let host_key_blob = rr.bytes().map_err(|e| (None, e))?.to_vec();
        let s_reply = rr.bytes().map_err(|e| (None, e))?.to_vec();
        let sig_blob = rr.bytes().map_err(|e| (None, e))?.to_vec();

        let host_key_fp = sha256_fingerprint(&host_key_blob);
        let host_key_algo =
            parse_host_key_algo(&host_key_blob).map_err(|e| (Some(host_key_fp.clone()), e))?;
        kh_db
            .verify(host, port, &host_key_algo, &host_key_blob)
            .map_err(|e| (Some(host_key_fp.clone()), e))?;

        if s_reply.len() != MLKEM768_CT_LEN + X25519_LEN {
            return Err((
                Some(host_key_fp),
                anyhow!(
                    "invalid mlkem768x25519 server reply length {} (expected {})",
                    s_reply.len(),
                    MLKEM768_CT_LEN + X25519_LEN
                ),
            ));
        }

        let ct = Ciphertext::<MlKem768>::try_from(&s_reply[..MLKEM768_CT_LEN]).map_err(|_| {
            (
                Some(host_key_fp.clone()),
                anyhow!("invalid ML-KEM-768 ciphertext"),
            )
        })?;
        let k_pq = Zeroizing::new(
            mlkem_dk
                .decapsulate(&ct)
                .map_err(|_| {
                    (
                        Some(host_key_fp.clone()),
                        anyhow!("ML-KEM-768 decapsulate failed"),
                    )
                })?
                .to_vec(),
        );

        let peer_x: [u8; 32] = s_reply[MLKEM768_CT_LEN..]
            .try_into()
            .expect("32-byte X25519 public key");
        let x_shared = x_priv.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
        if !x_shared.was_contributory() {
            return Err((
                Some(host_key_fp),
                anyhow!("peer X25519 public key is non-contributory"),
            ));
        }
        let k_cl = Zeroizing::new(x_shared.to_bytes());

        let (k_wire, exchange_hash) = compute_mlkem768x25519_exchange(
            &HybridKexTranscript {
                client_banner: CLIENT_BANNER,
                server_banner: &server_banner,
                client_kexinit: &client_kexinit_payload,
                server_kexinit: &server_kexinit_payload,
                host_key_blob: &host_key_blob,
                c_init: &c_init,
                s_reply: &s_reply,
            },
            &k_pq,
            &k_cl[..],
        );

        // Verify server host key signature over H.
        verify_host_signature(&host_key_blob, &exchange_hash, &sig_blob)
            .map_err(|e| (Some(host_key_fp.clone()), e))?;

        // 6. Derive AES-256-GCM transport keys & IVs (RFC 4253 §7.2) and exchange NEWKEYS.
        let session_id = exchange_hash.clone();
        let mut iv_c2s_vec = Zeroizing::new(derive_key_sha256(
            &k_wire,
            &exchange_hash,
            b'A',
            &session_id,
            12,
        ));
        let mut iv_s2c_vec = Zeroizing::new(derive_key_sha256(
            &k_wire,
            &exchange_hash,
            b'B',
            &session_id,
            12,
        ));
        let key_c2s_vec = Zeroizing::new(derive_key_sha256(
            &k_wire,
            &exchange_hash,
            b'C',
            &session_id,
            32,
        ));
        let key_s2c_vec = Zeroizing::new(derive_key_sha256(
            &k_wire,
            &exchange_hash,
            b'D',
            &session_id,
            32,
        ));

        let iv_c2s: [u8; 12] = iv_c2s_vec.as_slice().try_into().expect("12B IV");
        let iv_s2c: [u8; 12] = iv_s2c_vec.as_slice().try_into().expect("12B IV");
        let mut key_c2s: [u8; 32] = key_c2s_vec.as_slice().try_into().expect("32B key");
        let mut key_s2c: [u8; 32] = key_s2c_vec.as_slice().try_into().expect("32B key");
        iv_c2s_vec.zeroize();
        iv_s2c_vec.zeroize();

        writer.write_packet(&[MSG_NEWKEYS]).await.map_err(|e| {
            (
                Some(host_key_fp.clone()),
                e.context("sending SSH_MSG_NEWKEYS"),
            )
        })?;
        writer.activate_cipher(Aes256GcmState::new(&key_c2s, iv_c2s));
        key_c2s.zeroize();

        let _newkeys = Self::read_kex_packet(&mut reader, MSG_NEWKEYS, strict_mode)
            .await
            .map_err(|e| (Some(host_key_fp.clone()), e))?;
        reader.activate_cipher(Aes256GcmState::new(&key_s2c, iv_s2c));
        key_s2c.zeroize();

        Ok((
            Self {
                reader,
                writer: Arc::new(Mutex::new(writer)),
                session_id,
            },
            KexInfo {
                kex_negotiated: negotiated_kex,
                host_key_sha256: host_key_fp,
            },
        ))
    }

    async fn read_kex_packet(
        reader: &mut PacketReader,
        expected: u8,
        strict_mode: bool,
    ) -> Result<Vec<u8>> {
        loop {
            let pkt = tokio::time::timeout(DIAL_TIMEOUT, reader.read_packet())
                .await
                .map_err(|_| anyhow!("timed out waiting for SSH KEX packet {expected}"))??;
            let Some(&msg_type) = pkt.first() else {
                bail!("empty SSH packet during KEX");
            };
            if msg_type == expected {
                return Ok(pkt);
            }
            if msg_type == MSG_DISCONNECT {
                return Err(parse_disconnect_error(&pkt));
            }
            if !strict_mode && matches!(msg_type, MSG_IGNORE | MSG_DEBUG) {
                continue;
            }
            bail!(
                "unexpected SSH packet type {msg_type} during KEX (expected {expected}, strict={strict_mode})"
            );
        }
    }

    async fn read_next_control_packet(&mut self) -> Result<Vec<u8>> {
        loop {
            let pkt = self.reader.read_packet().await?;
            let Some(&msg_type) = pkt.first() else {
                bail!("empty SSH packet");
            };
            match msg_type {
                MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED => continue,
                MSG_DISCONNECT => return Err(parse_disconnect_error(&pkt)),
                MSG_PING => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let data = r.bytes().unwrap_or_default();
                    let mut w = WireWriter::new();
                    w.u8(MSG_PONG);
                    w.bytes(data);
                    let _ = self.writer.lock().await.write_packet(&w.into_vec()).await;
                    continue;
                }
                MSG_GLOBAL_REQUEST => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let _req_name = r.str().unwrap_or_default();
                    if r.bool().unwrap_or(false) {
                        let _ = self
                            .writer
                            .lock()
                            .await
                            .write_packet(&[MSG_REQUEST_FAILURE])
                            .await;
                    }
                    continue;
                }
                _ => return Ok(pkt),
            }
        }
    }

    /// Authenticate via `ssh-userauth` publickey trying signers in order (UserCerts first, then bare keys).
    async fn authenticate(
        &mut self,
        user: &str,
        signers: &[AuthSigner],
    ) -> std::result::Result<String, (Option<String>, anyhow::Error)> {
        let mut srv_req = WireWriter::new();
        srv_req.u8(MSG_SERVICE_REQUEST);
        srv_req.str("ssh-userauth");
        self.writer
            .lock()
            .await
            .write_packet(&srv_req.into_vec())
            .await
            .map_err(|e| (None, e))?;

        // Wait for SSH_MSG_SERVICE_ACCEPT, consuming optional RFC 8308 SSH_MSG_EXT_INFO first.
        loop {
            let pkt = self
                .read_next_control_packet()
                .await
                .map_err(|e| (None, e))?;
            match pkt[0] {
                MSG_EXT_INFO => continue,
                MSG_SERVICE_ACCEPT => break,
                other => {
                    return Err((
                        None,
                        anyhow!("expected SSH_MSG_SERVICE_ACCEPT (6), got {other}"),
                    ))
                }
            }
        }

        let mut last_attempted: Option<String> = None;

        for signer in signers {
            // Step 1: Public key query (has_sig = false).
            let mut query = WireWriter::new();
            query.u8(MSG_USERAUTH_REQUEST);
            query.str(user);
            query.str("ssh-connection");
            query.str("publickey");
            query.bool(false);
            query.str(&signer.algo);
            query.bytes(&signer.pubkey_blob);
            self.writer
                .lock()
                .await
                .write_packet(&query.into_vec())
                .await
                .map_err(|e| (last_attempted.clone(), e))?;

            let pk_ok = loop {
                let pkt = self
                    .read_next_control_packet()
                    .await
                    .map_err(|e| (last_attempted.clone(), e))?;
                match pkt[0] {
                    MSG_USERAUTH_BANNER | MSG_EXT_INFO => continue,
                    MSG_USERAUTH_PK_OK => break true,
                    MSG_USERAUTH_FAILURE => break false,
                    other => {
                        return Err((
                            last_attempted,
                            anyhow!("unexpected message {other} during publickey query"),
                        ))
                    }
                }
            };
            if !pk_ok {
                continue;
            }

            // Step 2: Signed public key authentication (has_sig = true).
            last_attempted = Some(signer.label.clone());
            let mut to_sign = WireWriter::new();
            to_sign.bytes(&self.session_id);
            to_sign.u8(MSG_USERAUTH_REQUEST);
            to_sign.str(user);
            to_sign.str("ssh-connection");
            to_sign.str("publickey");
            to_sign.bool(true);
            to_sign.str(&signer.algo);
            to_sign.bytes(&signer.pubkey_blob);
            let sig_wire = signer.sign_ssh(&to_sign.into_vec());

            let mut auth_req = WireWriter::new();
            auth_req.u8(MSG_USERAUTH_REQUEST);
            auth_req.str(user);
            auth_req.str("ssh-connection");
            auth_req.str("publickey");
            auth_req.bool(true);
            auth_req.str(&signer.algo);
            auth_req.bytes(&signer.pubkey_blob);
            auth_req.bytes(&sig_wire);

            self.writer
                .lock()
                .await
                .write_packet(&auth_req.into_vec())
                .await
                .map_err(|e| (last_attempted.clone(), e))?;

            loop {
                let pkt = self
                    .read_next_control_packet()
                    .await
                    .map_err(|e| (last_attempted.clone(), e))?;
                match pkt[0] {
                    MSG_USERAUTH_BANNER | MSG_EXT_INFO => continue,
                    MSG_USERAUTH_SUCCESS => return Ok(signer.label.clone()),
                    MSG_USERAUTH_FAILURE => break,
                    other => {
                        return Err((
                            last_attempted,
                            anyhow!("unexpected message {other} during publickey auth"),
                        ))
                    }
                }
            }
        }

        Err((
            last_attempted,
            anyhow!("ssh: unable to authenticate, no supported publickey/certificate accepted"),
        ))
    }

    async fn run_exec_session(
        &mut self,
        remote_cmd: &str,
        env_vars: &[(String, String)],
        stdin: &mut Option<Box<dyn Read + Send>>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<SessionOutcome> {
        let local_channel: u32 = 0;

        // 1. Open session channel.
        let mut open = WireWriter::new();
        open.u8(MSG_CHANNEL_OPEN);
        open.str("session");
        open.u32(local_channel);
        open.u32(LOCAL_CHANNEL_WINDOW);
        open.u32(LOCAL_MAX_PACKET);
        self.writer
            .lock()
            .await
            .write_packet(&open.into_vec())
            .await?;

        let (remote_channel, initial_remote_window, remote_max_packet) = loop {
            let pkt = self.read_next_control_packet().await?;
            match pkt[0] {
                MSG_CHANNEL_OPEN_CONFIRMATION => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let _recipient = r.u32()?;
                    let sender = r.u32()?;
                    let window = r.u32()?;
                    let max_pkt = r.u32()?;
                    break (sender, window, max_pkt);
                }
                MSG_CHANNEL_OPEN_FAILURE => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let _recipient = r.u32()?;
                    let reason = r.u32()?;
                    let desc = r.str().unwrap_or("");
                    bail!("session channel open failed (reason {reason}): {desc}");
                }
                _ => continue,
            }
        };

        // 2. Forward SendEnv variables (ignore rejections, matching OpenSSH & Go).
        for (name, val) in env_vars {
            let mut req = WireWriter::new();
            req.u8(MSG_CHANNEL_REQUEST);
            req.u32(remote_channel);
            req.str("env");
            req.bool(true);
            req.str(name);
            req.str(val);
            self.writer
                .lock()
                .await
                .write_packet(&req.into_vec())
                .await?;
            let _ = self.wait_channel_reply().await?;
        }

        // 3. Start remote exec command.
        let mut exec_req = WireWriter::new();
        exec_req.u8(MSG_CHANNEL_REQUEST);
        exec_req.u32(remote_channel);
        exec_req.str("exec");
        exec_req.bool(true);
        exec_req.str(remote_cmd);
        self.writer
            .lock()
            .await
            .write_packet(&exec_req.into_vec())
            .await?;
        if !self.wait_channel_reply().await? {
            bail!("remote server rejected exec request for {remote_cmd:?}");
        }

        // 4. Full-duplex streaming: spawn stdin pump with window-adjust flow control.
        let remote_window = Arc::new(AtomicU32::new(initial_remote_window));
        let window_notify = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let bytes_out = Arc::new(AtomicI64::new(0));
        let max_chunk = (remote_max_packet as usize).clamp(1, 32 * 1024);

        let writer = Arc::clone(&self.writer);
        let pump = |input: Option<Box<dyn Read + Send>>| {
            let writer_for_stdin = Arc::clone(&writer);
            let rw_for_stdin = Arc::clone(&remote_window);
            let notify_for_stdin = Arc::clone(&window_notify);
            let closed_for_stdin = Arc::clone(&closed);
            let bytes_out_for_stdin = Arc::clone(&bytes_out);

            tokio::spawn(async move {
                let Some(mut input) = input else {
                    let mut eof = WireWriter::new();
                    eof.u8(MSG_CHANNEL_EOF);
                    eof.u32(remote_channel);
                    let _ = writer_for_stdin
                        .lock()
                        .await
                        .write_packet(&eof.into_vec())
                        .await;
                    return;
                };

                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
                let closed_reader = Arc::clone(&closed_for_stdin);
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; max_chunk];
                    loop {
                        if closed_reader.load(Ordering::Relaxed) {
                            break;
                        }
                        match input.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if tx.blocking_send(buf[..n].to_vec()).is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                });

                while let Some(chunk) = rx.recv().await {
                    let mut off = 0usize;
                    while off < chunk.len() {
                        if closed_for_stdin.load(Ordering::Acquire) {
                            return;
                        }
                        let want = (chunk.len() - off).min(max_chunk) as u32;
                        let granted = reserve_window(&rw_for_stdin, want);
                        if granted == 0 {
                            let notified = notify_for_stdin.notified();
                            if closed_for_stdin.load(Ordering::Acquire) {
                                return;
                            }
                            if rw_for_stdin.load(Ordering::Acquire) == 0 {
                                notified.await;
                            }
                            continue;
                        }
                        let slice = &chunk[off..off + granted as usize];
                        let mut pkt = WireWriter::new();
                        pkt.u8(MSG_CHANNEL_DATA);
                        pkt.u32(remote_channel);
                        pkt.bytes(slice);
                        if writer_for_stdin
                            .lock()
                            .await
                            .write_packet(&pkt.into_vec())
                            .await
                            .is_err()
                        {
                            return;
                        }
                        bytes_out_for_stdin.fetch_add(granted as i64, Ordering::Relaxed);
                        off += granted as usize;
                    }
                }

                if !closed_for_stdin.load(Ordering::Acquire) {
                    let mut eof = WireWriter::new();
                    eof.u8(MSG_CHANNEL_EOF);
                    eof.u32(remote_channel);
                    let _ = writer_for_stdin
                        .lock()
                        .await
                        .write_packet(&eof.into_vec())
                        .await;
                }
            })
        };
        // git's server speaks first; only `upload-archive` and the rest may not.
        let server_first =
            remote_cmd.starts_with("git-upload-pack") || remote_cmd.starts_with("git-receive-pack");
        let mut stdin_task = None;
        if !server_first || stdin.is_none() {
            stdin_task = Some(pump(stdin.take()));
        }

        // 5. Read loop: dispatch stdout/stderr, send WINDOW_ADJUST, capture exit-status & CLOSE.
        let mut bytes_in: i64 = 0;
        let mut local_consumed: u32 = 0;
        let mut exit_status: Option<i32> = None;
        // stderr before the first byte of data, until it is known what it is.
        let mut held: Vec<u8> = Vec::new();

        loop {
            let pkt = match self.read_next_control_packet().await {
                Ok(p) => p,
                Err(err) => {
                    if exit_status.is_some() {
                        break;
                    }
                    closed.store(true, Ordering::Release);
                    window_notify.notify_waiters();
                    let _ = stderr.write_all(&held);
                    return Err(err);
                }
            };
            match pkt[0] {
                MSG_CHANNEL_DATA => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let _recipient = r.u32()?;
                    let data = r.bytes()?;
                    if stdin_task.is_none() {
                        stdin_task = Some(pump(stdin.take()));
                    }
                    stderr.write_all(&std::mem::take(&mut held))?;
                    stdout.write_all(data)?;
                    stdout.flush()?;
                    bytes_in += data.len() as i64;
                    local_consumed = local_consumed.saturating_add(data.len() as u32);
                    if local_consumed >= WINDOW_ADJUST_THRESHOLD {
                        let mut adj = WireWriter::new();
                        adj.u8(MSG_CHANNEL_WINDOW_ADJUST);
                        adj.u32(remote_channel);
                        adj.u32(local_consumed);
                        self.writer
                            .lock()
                            .await
                            .write_packet(&adj.into_vec())
                            .await?;
                        local_consumed = 0;
                    }
                }
                MSG_CHANNEL_EXTENDED_DATA => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let _recipient = r.u32()?;
                    let data_type = r.u32()?;
                    let data = r.bytes()?;
                    if data_type == 1 {
                        if bytes_in == 0 && held.len() + data.len() <= MAX_PACKET_LEN {
                            held.extend_from_slice(data);
                        } else {
                            stderr.write_all(&std::mem::take(&mut held))?;
                            stderr.write_all(data)?;
                            stderr.flush()?;
                        }
                    }
                    local_consumed = local_consumed.saturating_add(data.len() as u32);
                    if local_consumed >= WINDOW_ADJUST_THRESHOLD {
                        let mut adj = WireWriter::new();
                        adj.u8(MSG_CHANNEL_WINDOW_ADJUST);
                        adj.u32(remote_channel);
                        adj.u32(local_consumed);
                        self.writer
                            .lock()
                            .await
                            .write_packet(&adj.into_vec())
                            .await?;
                        local_consumed = 0;
                    }
                }
                MSG_CHANNEL_WINDOW_ADJUST => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let _recipient = r.u32()?;
                    let additional = r.u32()?;
                    let mut cur = remote_window.load(Ordering::Acquire);
                    loop {
                        let next = cur.saturating_add(additional);
                        match remote_window.compare_exchange_weak(
                            cur,
                            next,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                    window_notify.notify_waiters();
                }
                MSG_CHANNEL_REQUEST => {
                    let mut r = WireReader::new(&pkt[1..]);
                    let _recipient = r.u32()?;
                    let req_type = r.str()?;
                    let want_reply = r.bool()?;
                    match req_type {
                        "exit-status" => {
                            if let Ok(code) = r.u32() {
                                exit_status = Some(code as i32);
                            }
                        }
                        "exit-signal" => {
                            let sig_name = r.str().unwrap_or("");
                            exit_status = Some(signal_exit_code(sig_name));
                        }
                        _ => {}
                    }
                    if want_reply {
                        let mut fail = WireWriter::new();
                        fail.u8(MSG_CHANNEL_FAILURE);
                        fail.u32(remote_channel);
                        let _ = self
                            .writer
                            .lock()
                            .await
                            .write_packet(&fail.into_vec())
                            .await;
                    }
                }
                MSG_CHANNEL_EOF => {}
                MSG_CHANNEL_CLOSE => {
                    closed.store(true, Ordering::Release);
                    window_notify.notify_waiters();
                    let mut close_pkt = WireWriter::new();
                    close_pkt.u8(MSG_CHANNEL_CLOSE);
                    close_pkt.u32(remote_channel);
                    let _ = self
                        .writer
                        .lock()
                        .await
                        .write_packet(&close_pkt.into_vec())
                        .await;
                    break;
                }
                _ => {}
            }
        }

        closed.store(true, Ordering::Release);
        window_notify.notify_waiters();
        if let Some(task) = stdin_task {
            let _ = tokio::time::timeout(Duration::from_millis(100), task).await;
        }

        let unvouched = certificate_refusal(bytes_in, exit_status.unwrap_or(0), &held);
        if unvouched.is_none() {
            stderr.write_all(&held)?;
            stderr.flush()?;
        }

        Ok(SessionOutcome {
            unvouched,
            exit_code: exit_status.unwrap_or(0),
            bytes_in,
            bytes_out: bytes_out.load(Ordering::Relaxed),
        })
    }

    async fn wait_channel_reply(&mut self) -> Result<bool> {
        loop {
            let pkt = self.read_next_control_packet().await?;
            match pkt[0] {
                MSG_CHANNEL_SUCCESS => return Ok(true),
                MSG_CHANNEL_FAILURE => return Ok(false),
                MSG_CHANNEL_WINDOW_ADJUST => continue,
                other => bail!("unexpected SSH packet {other} waiting for channel reply"),
            }
        }
    }
}

/// What Factory says when IAM will not stand behind the certificate: an exit
/// with that on stderr and not a byte of git data.
fn certificate_refusal(bytes_in: i64, exit: i32, stderr: &[u8]) -> Option<String> {
    let said = String::from_utf8_lossy(stderr);
    (bytes_in == 0 && exit != 0 && said.contains("does not vouch")).then(|| said.trim().to_string())
}

fn reserve_window(window: &AtomicU32, want: u32) -> u32 {
    let mut cur = window.load(Ordering::Acquire);
    loop {
        if cur == 0 {
            return 0;
        }
        let take = cur.min(want);
        match window.compare_exchange_weak(cur, cur - take, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return take,
            Err(actual) => cur = actual,
        }
    }
}

fn signal_exit_code(sig: &str) -> i32 {
    match sig {
        "HUP" => 129,
        "INT" => 130,
        "QUIT" => 131,
        "KILL" => 137,
        "PIPE" => 141,
        "TERM" => 143,
        _ => 1,
    }
}

fn parse_disconnect_error(pkt: &[u8]) -> anyhow::Error {
    let mut r = WireReader::new(&pkt[1..]);
    let reason = r.u32().unwrap_or(0);
    let desc = r.str().unwrap_or("");
    anyhow!("ssh: disconnect, reason {reason}: {desc:?}")
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ml_kem::kem::Encapsulate;

    pub(crate) fn make_test_openssh_ed25519_key(
        seed: [u8; 32],
        comment: &str,
    ) -> (SigningKey, String, String) {
        let sk = SigningKey::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes();

        let pub_blob = ed25519_pubkey_blob(&pk);
        let mut priv_block = WireWriter::new();
        priv_block.u32(0x11223344);
        priv_block.u32(0x11223344);
        priv_block.str(KEY_ALGO_ED25519);
        priv_block.bytes(&pk);
        let mut priv64 = [0u8; 64];
        priv64[..32].copy_from_slice(&seed);
        priv64[32..].copy_from_slice(&pk);
        priv_block.bytes(&priv64);
        priv_block.str(comment);
        let mut pb = priv_block.into_vec();
        let pad_len = (8 - (pb.len() % 8)) % 8;
        for i in 1..=pad_len {
            pb.push(i as u8);
        }

        let mut outer = WireWriter::new();
        outer.raw(b"openssh-key-v1\0");
        outer.str("none");
        outer.str("none");
        outer.bytes(&[]);
        outer.u32(1);
        outer.bytes(&pub_blob);
        outer.bytes(&pb);

        let b64 = base64::engine::general_purpose::STANDARD.encode(outer.into_vec());
        let pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n"
        );
        let pub_line = format!(
            "ssh-ed25519 {} {comment}\n",
            base64::engine::general_purpose::STANDARD.encode(&pub_blob)
        );
        (sk, pem, pub_line)
    }

    pub(crate) fn make_test_user_cert(
        ca_sk: &SigningKey,
        user_pub: &[u8; 32],
        cert_type: u32,
        key_id: &str,
        valid_after: u64,
        valid_before: u64,
    ) -> String {
        let ca_pub_blob = ed25519_pubkey_blob(&ca_sk.verifying_key().to_bytes());
        let mut w = WireWriter::new();
        w.str(CERT_ALGO_ED25519_V01);
        w.bytes(&[7u8; 32]); // nonce
        w.bytes(user_pub);
        w.u64(42);
        w.u32(cert_type);
        w.str(key_id);
        let mut principals = WireWriter::new();
        principals.str("git");
        w.bytes(&principals.into_vec());
        w.u64(valid_after);
        w.u64(valid_before);
        w.bytes(&[]); // critical options
        w.bytes(&[]); // extensions
        w.bytes(&[]); // reserved
        w.bytes(&ca_pub_blob);
        let body = w.into_vec();

        let sig = ca_sk.sign(&body).to_bytes();
        let mut sig_w = WireWriter::new();
        sig_w.str(KEY_ALGO_ED25519);
        sig_w.bytes(&sig);

        let mut full = WireWriter::new();
        full.raw(&body);
        full.bytes(&sig_w.into_vec());
        let b64 = base64::engine::general_purpose::STANDARD.encode(full.into_vec());
        format!("{CERT_ALGO_ED25519_V01} {b64} {key_id}\n")
    }

    #[test]
    fn aes256_gcm_packet_roundtrip_iv_increment_and_aad_integrity() {
        let key = [0x42u8; 32];
        let iv = [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0xfe];
        let mut enc = Aes256GcmState::new(&key, iv);
        let mut dec = Aes256GcmState::new(&key, iv);

        for idx in 0..5u8 {
            let payload = vec![idx; 13 + idx as usize * 37];
            let wire = enc.seal_packet(&payload).unwrap();
            let aad: [u8; 4] = wire[..4].try_into().unwrap();
            let pkt_len = u32::from_be_bytes(aad) as usize;
            assert_eq!(wire.len(), 4 + pkt_len + 16);
            assert_eq!(pkt_len % 16, 0);
            let opened = dec.open_packet(aad, wire[4..].to_vec()).unwrap();
            assert_eq!(opened, payload);
        }
        // Fixed 4-byte IV prefix unchanged; 64-bit invocation counter wrapped 0xfe + 5 = 0x103.
        assert_eq!(&enc.iv[..4], &[1, 2, 3, 4]);
        assert_eq!(u64::from_be_bytes(enc.iv[4..12].try_into().unwrap()), 0x103);

        // Tampering with AAD length bytes must fail tag verification.
        let wire = enc.seal_packet(b"tamper-check").unwrap();
        let mut bad_aad: [u8; 4] = wire[..4].try_into().unwrap();
        bad_aad[3] ^= 1;
        assert!(dec.open_packet(bad_aad, wire[4..].to_vec()).is_err());
    }

    #[test]
    fn mlkem768x25519_hybrid_exchange_derives_identical_shared_secret_and_hash() {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let c_xpriv = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let c_xpub = x25519_dalek::PublicKey::from(&c_xpriv).to_bytes();

        let (ct, s_kpq) = ek.encapsulate(&mut OsRng).unwrap();
        let s_xpriv = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let s_xpub = x25519_dalek::PublicKey::from(&s_xpriv).to_bytes();

        let c_kpq = dk.decapsulate(&ct).unwrap();
        assert_eq!(c_kpq.as_slice(), s_kpq.as_slice());

        let c_kcl = c_xpriv.diffie_hellman(&x25519_dalek::PublicKey::from(s_xpub));
        let s_kcl = s_xpriv.diffie_hellman(&x25519_dalek::PublicKey::from(c_xpub));
        assert!(c_kcl.was_contributory());
        assert_eq!(c_kcl.as_bytes(), s_kcl.as_bytes());

        let mut c_init = Vec::new();
        c_init.extend_from_slice(ek.as_bytes().as_ref());
        c_init.extend_from_slice(&c_xpub);
        let mut s_reply = Vec::new();
        s_reply.extend_from_slice(ct.as_ref());
        s_reply.extend_from_slice(&s_xpub);

        let transcript = HybridKexTranscript {
            client_banner: CLIENT_BANNER,
            server_banner: "SSH-2.0-test",
            client_kexinit: b"ic",
            server_kexinit: b"is",
            host_key_blob: b"ks",
            c_init: &c_init,
            s_reply: &s_reply,
        };
        let (k1, h1) =
            compute_mlkem768x25519_exchange(&transcript, c_kpq.as_slice(), c_kcl.as_bytes());
        let (k2, h2) =
            compute_mlkem768x25519_exchange(&transcript, s_kpq.as_slice(), s_kcl.as_bytes());
        // K is SSH string: 4-byte length (32) + 32-byte SHA-256 secret = 36 bytes.
        assert_eq!(k1.len(), 36);
        assert_eq!(&k1[..4], &32u32.to_be_bytes());
        assert_eq!(*k1, *k2);
        assert_eq!(h1, h2);
    }

    fn home_with_cert(valid_for: Option<i64>) -> (tempfile::TempDir, SystemTime) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".ssh")).unwrap();
        let (_, pem, _) = make_test_openssh_ed25519_key([3u8; 32], "z@hanzo.ai");
        std::fs::write(dir.path().join(".ssh").join("hanzo_ed25519"), pem).unwrap();
        let now = SystemTime::now();
        if let Some(secs) = valid_for {
            write_cert(dir.path(), [3u8; 32], SSH_CERT_TYPE_USER, "held", now, secs);
        }
        (dir, now)
    }

    fn write_cert(
        home: &Path,
        seed: [u8; 32],
        cert_type: u32,
        key_id: &str,
        now: SystemTime,
        valid_for: i64,
    ) {
        let (ca_sk, _, _) = make_test_openssh_ed25519_key([9u8; 32], "ca");
        let (user_sk, _, _) = make_test_openssh_ed25519_key(seed, "user");
        let now = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let cert = make_test_user_cert(
            &ca_sk,
            &user_sk.verifying_key().to_bytes(),
            cert_type,
            key_id,
            now - 7200,
            now.saturating_add_signed(valid_for),
        );
        std::fs::write(home.join(".ssh").join("hanzo_ed25519-cert.pub"), cert).unwrap();
    }

    #[tokio::test]
    async fn a_fresh_cert_is_used_without_minting() {
        let (home, now) = home_with_cert(Some(3600));
        let signer = fresh_signer(home.path(), now, async { bail!("minted") })
            .await
            .unwrap();
        assert_eq!(signer.algo, CERT_ALGO_ED25519_V01);
        assert_eq!(signer.label, "cert:held");
    }

    #[tokio::test]
    async fn an_expired_expiring_or_missing_cert_is_minted_again() {
        for held in [Some(-10), Some(CERT_RENEW_SECS as i64 - 5), None] {
            let (home, now) = home_with_cert(held);
            let signer = fresh_signer(home.path(), now, async {
                write_cert(home.path(), [3u8; 32], SSH_CERT_TYPE_USER, "new", now, 3600);
                Ok(())
            })
            .await
            .unwrap();
            assert_eq!(signer.label, "cert:new", "held {held:?}");
        }
    }

    #[tokio::test]
    async fn a_failed_mint_is_the_error_and_the_old_cert_is_not_used() {
        for held in [-10, 60] {
            let (home, now) = home_with_cert(Some(held));
            let iam = "SSH certificate request failed (401): token is expired";
            let err = fresh_signer(home.path(), now, async { Err(anyhow!(iam)) })
                .await
                .err()
                .expect("no signer");
            assert_eq!(err.to_string(), iam);
        }
    }

    /// Seen live: an expired certificate for another key, both where `ssh-cert`
    /// writes and at the older `~/.hanzo/auth/ssh-cert.pub`. Neither is offered:
    /// the default path is minted over and the other is never read.
    #[tokio::test]
    async fn a_stale_cert_for_another_key_is_replaced_and_never_offered() {
        let (home, now) = home_with_cert(None);
        write_cert(
            home.path(),
            [5u8; 32],
            SSH_CERT_TYPE_USER,
            "stale",
            now,
            -10,
        );
        let auth = home.path().join(".hanzo").join("auth");
        std::fs::create_dir_all(&auth).unwrap();
        std::fs::copy(
            home.path().join(".ssh").join("hanzo_ed25519-cert.pub"),
            auth.join("ssh-cert.pub"),
        )
        .unwrap();
        let signer = fresh_signer(home.path(), now, async {
            write_cert(home.path(), [3u8; 32], SSH_CERT_TYPE_USER, "new", now, 3600);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(signer.label, "cert:new");
    }

    #[tokio::test]
    async fn concurrent_fresh_signer_callers_serialize_and_mint_once() {
        let (home, now) = home_with_cert(Some(60)); // expiring within 5m
        let home_path = Arc::new(home.path().to_path_buf());
        let mint_calls = Arc::new(AtomicU32::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(4));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let hp = Arc::clone(&home_path);
            let calls = Arc::clone(&mint_calls);
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let hp_mint = Arc::clone(&hp);
                let calls_mint = Arc::clone(&calls);
                fresh_signer(&hp, now, async move {
                    calls_mint.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    write_cert(&hp_mint, [3u8; 32], SSH_CERT_TYPE_USER, "once", now, 3600);
                    Ok(())
                })
                .await
            }));
        }
        for h in handles {
            let signer = h.await.unwrap().unwrap();
            assert_eq!(signer.label, "cert:once");
        }
        assert_eq!(
            mint_calls.load(Ordering::SeqCst),
            1,
            "file lock must serialize concurrent renewals and prevent duplicate mints"
        );
        let auth_cert = home.path().join(".hanzo").join("auth").join("ssh-cert.pub");
        assert!(
            auth_cert.is_file(),
            "fresh cert mirrored to ~/.hanzo/auth/ssh-cert.pub"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&auth_cert).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn fresh_signer_releases_lock_on_mint_failure_and_timeout() {
        let (home, now) = home_with_cert(Some(-10));
        let lock_subject = home.path().join(".hanzo").join("auth").join("ssh-cert.pub");

        // 1. Failed mint must release the renewal lock immediately.
        let err = fresh_signer_with_timeouts(
            home.path(),
            now,
            Duration::from_millis(200),
            Duration::from_millis(200),
            async { bail!("ca unavailable") },
        )
        .await
        .err()
        .expect("mint failure must return error");
        assert!(err.to_string().contains("ca unavailable"), "{err}");
        assert!(
            crate::config::Lock::acquire_timeout(&lock_subject, Duration::from_millis(50)).is_ok(),
            "renewal lock must be released after mint error"
        );

        // 2. Hung mint must time out promptly and release the renewal lock.
        let started = std::time::Instant::now();
        let err = fresh_signer_with_timeouts(
            home.path(),
            now,
            Duration::from_millis(200),
            Duration::from_millis(120),
            std::future::pending::<Result<()>>(),
        )
        .await
        .err()
        .expect("hung mint must time out");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(
            crate::config::Lock::acquire_timeout(&lock_subject, Duration::from_millis(50)).is_ok(),
            "renewal lock must be released after mint timeout"
        );

        // 3. Contended renewal lock must time out cleanly instead of blocking forever.
        let _held = crate::config::Lock::acquire(&lock_subject).unwrap();
        let started = std::time::Instant::now();
        let err = fresh_signer_with_timeouts(
            home.path(),
            now,
            Duration::from_millis(120),
            Duration::from_millis(200),
            async { Ok(()) },
        )
        .await
        .err()
        .expect("contended lock must time out");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[test]
    fn a_host_cert_or_another_keys_cert_is_refused() {
        let (home, now) = home_with_cert(None);
        for (seed, cert_type) in [([3u8; 32], 2), ([5u8; 32], SSH_CERT_TYPE_USER)] {
            write_cert(home.path(), seed, cert_type, "bad", now, 3600);
            assert!(iam_signer(home.path(), 0, now).is_err());
        }
    }

    #[test]
    fn known_hosts_supports_plain_port_hashed_revoked_and_rejects_ecdsa() {
        let (_, _, pub_line) = make_test_openssh_ed25519_key([5u8; 32], "srv");
        let b64_blob = pub_line.split_whitespace().nth(1).unwrap();
        let blob = base64::engine::general_purpose::STANDARD
            .decode(b64_blob)
            .unwrap();

        // Build a hashed |1| entry for [127.0.0.1]:2222.
        let salt = [0x11u8; 20];
        let hkey = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
        let tag = ring::hmac::sign(&hkey, b"[127.0.0.1]:2222");
        let hashed_host = format!(
            "|1|{}|{}",
            base64::engine::general_purpose::STANDARD.encode(salt),
            base64::engine::general_purpose::STANDARD.encode(tag.as_ref())
        );

        let kh_text =
            format!("git.zt ssh-ed25519 {b64_blob}\n{hashed_host} ssh-ed25519 {b64_blob}\n");
        let db = KnownHostsDb::parse(&kh_text);

        assert!(db.verify("git.zt", "22", KEY_ALGO_ED25519, &blob).is_ok());
        assert!(db
            .verify("127.0.0.1", "2222", KEY_ALGO_ED25519, &blob)
            .is_ok());
        assert!(db
            .verify("unknown.zt", "22", KEY_ALGO_ED25519, &blob)
            .is_err());
        assert!(db
            .verify("git.zt", "22", "ecdsa-sha2-nistp256", &blob)
            .is_err());

        // Revoked key fails closed even when host also matches.
        let revoked_text = format!("@revoked * ssh-ed25519 {b64_blob}\n{kh_text}");
        let rev_db = KnownHostsDb::parse(&revoked_text);
        assert!(rev_db
            .verify("git.zt", "22", KEY_ALGO_ED25519, &blob)
            .is_err());
    }

    #[tokio::test]
    async fn cli_probe_blocked_github_and_zt_fail_closed_write_correct_audit() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let audit_path = home.join("audit.jsonl");

        // 1. -G probe outputs strict PQ KEX without writing audit.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_io(
            RunConfig {
                args: vec!["-G".into(), "git@git.zt".into()],
                home_dir: home.to_path_buf(),
                audit_path: audit_path.clone(),
                ssh_config: home.join("no-config"),
                known_hosts: home.join("no-kh"),
                zt_addr: String::new(),
                probe_zt: false,
            },
            None,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, 0);
        let out_str = String::from_utf8(out).unwrap();
        assert!(out_str.contains("hostname git.zt"));
        assert!(out_str.contains("user git"));
        assert!(out_str.contains(&format!("kexalgorithms {STRICT_PQ_KEX}")));
        assert!(!audit_path.exists(), "-G probe must not write audit log");

        // 2. github.com is blocked fail-closed and audited.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_io(
            RunConfig {
                args: vec![
                    "git@github.com".into(),
                    "git-receive-pack 'hanzoai/foo.git'".into(),
                ],
                home_dir: home.to_path_buf(),
                audit_path: audit_path.clone(),
                ssh_config: home.join("no-config"),
                known_hosts: home.join("no-kh"),
                zt_addr: String::new(),
                probe_zt: false,
            },
            None,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, 1);
        assert!(String::from_utf8(err).unwrap().contains("refused push"));
        let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
        let entry: AuditEntry = serde_json::from_str(audit_raw.trim()).unwrap();
        assert_eq!(entry.transport, "blocked");
        assert_eq!(entry.exit_code, 1);
    }

    #[test]
    fn git_ssh_config_is_global_and_never_replaces_another_command() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        assert!(!is_git_ssh_configured(home));
        assert!(ensure_git_ssh_config(home, Path::new("/opt/my tools/hanzo")).unwrap());
        assert_eq!(
            global_ssh_command(home).as_deref(),
            Some("'/opt/my tools/hanzo' git-ssh")
        );
        assert!(!ensure_git_ssh_config(home, Path::new("/elsewhere/hanzo")).unwrap());

        std::fs::write(home.join(".gitconfig"), "[core]\n\tsshCommand = ssh -4\n").unwrap();
        assert!(ensure_git_ssh_config(home, Path::new("/x/hanzo")).is_err());
        assert_eq!(global_ssh_command(home).as_deref(), Some("ssh -4"));
    }

    /// A banner that takes longer than a glance is a slow tunnel, not a dead one.
    #[tokio::test]
    async fn a_slow_banner_is_still_a_banner() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(6)).await;
            let _ = sock.write_all(b"SSH-2.0-Go\r\n").await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        assert!(try_dial_zt(&addr).await.is_some());
    }

    #[tokio::test]
    async fn the_port_ssh_config_names_is_the_one_dialed() {
        assert_eq!(tunnel_port("127.0.0.1", "2299"), 2299);
        assert_eq!(tunnel_port("127.0.0.1", "22"), DEFAULT_ZT_PORT);
        assert_eq!(tunnel_port("git.zt", "2299"), DEFAULT_ZT_PORT);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.write_all(b"SSH-2.0-Go\r\n").await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let home = tempfile::tempdir().unwrap();
        let rc = RunConfig {
            args: Vec::new(),
            home_dir: home.path().to_path_buf(),
            audit_path: home.path().join("audit"),
            ssh_config: home.path().join("config"),
            known_hosts: home.path().join("kh"),
            zt_addr: String::new(),
            probe_zt: true,
        };
        assert!(dial_transport(&rc, "git.zt", port).await.is_ok());
    }

    /// The dial goes where ssh config says, and while the run lives nobody may
    /// end the tunnel it went through.
    #[tokio::test]
    async fn a_run_dials_the_configured_port_and_holds_its_share() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (home, _) = home_with_cert(Some(3600));
        let config = home.path().join("config");
        std::fs::write(
            &config,
            format!("Host git.zt\n  HostName 127.0.0.1\n  Port {port}\n"),
        )
        .unwrap();
        let known_hosts = home.path().join("kh");
        std::fs::write(&known_hosts, "").unwrap();
        let rc = RunConfig {
            args: vec!["git@git.zt".into(), "git-upload-pack 'a/b.git'".into()],
            home_dir: home.path().to_path_buf(),
            audit_path: home.path().join("audit"),
            ssh_config: config,
            known_hosts,
            zt_addr: String::new(),
            probe_zt: true,
        };
        let server = async {
            let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
            let (mut sock, _) = accepted.expect("the configured port was dialed").unwrap();
            sock.write_all(b"SSH-2.0-Go\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(
                session::alone(home.path(), port).is_none(),
                "the run holds no share"
            );
            drop(sock);
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (code, ()) = tokio::join!(run_with_io(rc, None, &mut out, &mut err), server);
        assert_eq!(code, 1);
        assert!(session::alone(home.path(), port).is_some(), "released");
    }
}
