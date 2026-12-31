//! Local `git.zt` tunnel health probe and redacted IAM SSH certificate status
//! inspector for `hanzo link status` / `hanzo link ls`.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::{
    parse_ed25519_user_cert, parse_openssh_ed25519_private_key, resolve_ssh_config,
    resolved_home_dir, tunnel_port, ParsedUserCert, CERT_RENEW_SECS, DEFAULT_ZT_PORT,
};

/// Bounded connect + SSH banner read timeout for status probes so `hanzo link status`
/// stays snappy even when a local tunnel is stalled.
pub(crate) const STATUS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Resolved local address for the `git.zt` ZT proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct GitZtTarget {
    pub addr: String,
    pub source: &'static str,
    pub managed: bool,
}

/// Health snapshot of the local `git.zt` ZT proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct GitZtProxyStatus {
    pub addr: String,
    pub source: &'static str,
    pub managed: bool,
    pub state: &'static str,
    pub tcp_reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_banner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Redacted IAM SSH user certificate validity status (never includes key material,
/// raw certificate base64, or auth tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SshCertStatus {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_after_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_before_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<i64>,
    pub key_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub(crate) fn resolved_home_for_status() -> Option<std::path::PathBuf> {
    resolved_home_dir().ok()
}

/// Resolve the local `git.zt` tunnel target matching `hanzo git-ssh`:
/// `HANZO_GIT_ZT_ADDR` if set, else `~/.ssh/config` `Host git.zt` local port,
/// else `127.0.0.1:2224`.
pub(crate) fn resolve_git_zt_target(home: Option<&Path>, env_addr: Option<&str>) -> GitZtTarget {
    if let Some(addr) = env_addr.map(str::trim).filter(|s| !s.is_empty()) {
        return GitZtTarget {
            addr: addr.to_string(),
            source: "HANZO_GIT_ZT_ADDR",
            managed: false,
        };
    }
    let port = home
        .map(|h| {
            let rule = resolve_ssh_config(&h.join(".ssh").join("config"), "git.zt");
            tunnel_port(&rule.host_name, &rule.port)
        })
        .unwrap_or(DEFAULT_ZT_PORT);
    GitZtTarget {
        addr: format!("127.0.0.1:{port}"),
        source: if port != DEFAULT_ZT_PORT {
            "ssh_config"
        } else {
            "default"
        },
        managed: true,
    }
}

/// Probe TCP reachability and SSHv2 server banner on the resolved `git.zt` proxy.
pub(crate) async fn probe_git_zt_proxy(
    target: GitZtTarget,
    timeout: Duration,
) -> GitZtProxyStatus {
    let connect = tokio::time::timeout(timeout, TcpStream::connect(&target.addr)).await;
    let Ok(Ok(mut stream)) = connect else {
        let detail = if target.managed {
            "not listening (run `hanzo link git`)"
        } else {
            "not listening (check HANZO_GIT_ZT_ADDR or run `unset HANZO_GIT_ZT_ADDR` and `hanzo link git`)"
        };
        return GitZtProxyStatus {
            addr: target.addr,
            source: target.source,
            managed: target.managed,
            state: "unreachable",
            tcp_reachable: false,
            ssh_banner: None,
            detail: Some(detail.to_string()),
        };
    };

    let _ = stream.set_nodelay(true);
    let mut line = Vec::with_capacity(128);
    let mut buf = [0u8; 256];
    let read_res = tokio::time::timeout(timeout, async {
        loop {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            line.extend_from_slice(&buf[..n]);
            if line.contains(&b'\n') {
                return Some(());
            }
            if line.len() > 256 {
                return None;
            }
        }
    })
    .await;

    if matches!(read_res, Ok(Some(()))) && line.starts_with(b"SSH-2.0-") {
        let raw = String::from_utf8_lossy(&line);
        let first_line = raw.lines().next().unwrap_or_default().trim();
        let banner = sanitize_ascii_label(first_line, 128);
        return GitZtProxyStatus {
            addr: target.addr,
            source: target.source,
            managed: target.managed,
            state: "healthy",
            tcp_reachable: true,
            ssh_banner: (!banner.is_empty()).then_some(banner),
            detail: None,
        };
    }

    let detail = if target.managed {
        "TCP connected but no SSH banner (tunnel stalled — run `hanzo link git`)"
    } else {
        "TCP connected but no SSH banner (restart proxy serving HANZO_GIT_ZT_ADDR)"
    };
    GitZtProxyStatus {
        addr: target.addr,
        source: target.source,
        managed: target.managed,
        state: "no_banner",
        tcp_reachable: true,
        ssh_banner: None,
        detail: Some(detail.to_string()),
    }
}

/// Inspect `~/.ssh/hanzo_ed25519-cert.pub` and `~/.hanzo/auth/ssh-cert.pub` for
/// validity window and private key alignment without ever exposing secrets.
pub(crate) fn inspect_ssh_cert(home: &Path, now: SystemTime) -> SshCertStatus {
    let key_path = home.join(".ssh").join("hanzo_ed25519");
    let primary_cert = home.join(".ssh").join("hanzo_ed25519-cert.pub");
    let auth_cert = home.join(".hanzo").join("auth").join("ssh-cert.pub");

    let key_present = key_path.exists();
    let derived_pub: Option<[u8; 32]> = if key_present {
        std::fs::read(&key_path)
            .ok()
            .map(Zeroizing::new)
            .and_then(|pem| parse_openssh_ed25519_private_key(&pem).ok())
            .map(|(_, pk)| pk)
    } else {
        None
    };

    let candidates = [&primary_cert, &auth_cert];
    let mut parsed: Vec<(&Path, ParsedUserCert)> = Vec::new();
    let mut first_existing_unparsed: Option<&Path> = None;

    for path in candidates {
        if !path.exists() {
            continue;
        }
        match std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| parse_ed25519_user_cert(&raw).ok())
        {
            Some(cert) => parsed.push((path, cert)),
            None => {
                if first_existing_unparsed.is_none() {
                    first_existing_unparsed = Some(path);
                }
            }
        }
    }

    let chosen = parsed.into_iter().max_by_key(|(_, cert)| {
        let matches_key = derived_pub.is_some_and(|pk| pk == cert.pub_bytes);
        (matches_key, cert.valid_before)
    });

    let Some((cert_path, cert)) = chosen else {
        if let Some(bad_path) = first_existing_unparsed {
            return SshCertStatus {
                state: "invalid",
                path: Some(bad_path.display().to_string()),
                key_id: None,
                valid_after_utc: None,
                valid_before_utc: None,
                remaining_secs: None,
                key_present,
                key_matches: None,
                detail: Some(
                    "malformed or unsupported OpenSSH Ed25519 user certificate (run `hanzo auth ssh-cert`)"
                        .to_string(),
                ),
            };
        }
        return SshCertStatus {
            state: "missing",
            path: None,
            key_id: None,
            valid_after_utc: None,
            valid_before_utc: None,
            remaining_secs: None,
            key_present,
            key_matches: None,
            detail: Some(
                "no IAM SSH certificate found (run `hanzo auth ssh-cert`, or `hanzo git-ssh` mints automatically)"
                    .to_string(),
            ),
        };
    };

    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let valid_after_utc = format_utc(cert.valid_after);
    let valid_before_utc = format_utc(cert.valid_before);
    let key_matches = derived_pub.map(|pk| pk == cert.pub_bytes);
    let key_id = {
        let clean = sanitize_ascii_label(&cert.key_id, 160);
        (!clean.is_empty()).then_some(clean)
    };

    let (mut state, remaining_secs, mut detail) = if now_secs < cert.valid_after {
        let rem = (cert.valid_before as i128 - now_secs as i128)
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        (
            "not_yet_valid",
            Some(rem),
            Some(format!(
                "certificate not valid until {}",
                valid_after_utc.as_deref().unwrap_or("unknown")
            )),
        )
    } else if now_secs >= cert.valid_before {
        let ago = now_secs - cert.valid_before;
        (
            "expired",
            Some(-(ago.min(i64::MAX as u64) as i64)),
            Some(
                "certificate expired (run `hanzo auth ssh-cert` or let `hanzo git-ssh` auto-renew)"
                    .to_string(),
            ),
        )
    } else {
        let rem = cert.valid_before - now_secs;
        let rem_i64 = rem.min(i64::MAX as u64) as i64;
        if rem <= CERT_RENEW_SECS {
            (
                "expiring_soon",
                Some(rem_i64),
                Some(
                    "within 5m renewal window (auto-renews on next `hanzo git-ssh` or run `hanzo auth ssh-cert`)"
                        .to_string(),
                ),
            )
        } else {
            ("valid", Some(rem_i64), None)
        }
    };

    if key_matches == Some(false) {
        state = "key_mismatch";
        detail = Some(
            "certificate public key does not match ~/.ssh/hanzo_ed25519 (run `hanzo auth ssh-cert`)"
                .to_string(),
        );
    } else if !key_present && detail.is_none() {
        detail = Some("private key ~/.ssh/hanzo_ed25519 missing (run `hanzo auth ssh-cert`)".into());
    }

    SshCertStatus {
        state,
        path: Some(cert_path.display().to_string()),
        key_id,
        valid_after_utc,
        valid_before_utc,
        remaining_secs,
        key_present,
        key_matches,
        detail,
    }
}

/// Format a non-negative duration in seconds compactly (`2h 15m`, `4m 30s`, `12s`).
pub(crate) fn format_duration_compact(secs: u64) -> String {
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

fn format_utc(epoch_secs: u64) -> Option<String> {
    let secs = i64::try_from(epoch_secs).ok()?;
    DateTime::<Utc>::from_timestamp(secs, 0).map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn sanitize_ascii_label(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::git_ssh::tests::{make_test_openssh_ed25519_key, make_test_user_cert};
    use crate::commands::git_ssh::SSH_CERT_TYPE_USER;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn resolves_default_env_and_ssh_config_git_zt_targets() {
        let home = tempfile::tempdir().unwrap();
        let def = resolve_git_zt_target(Some(home.path()), None);
        assert_eq!(def.addr, format!("127.0.0.1:{DEFAULT_ZT_PORT}"));
        assert_eq!(def.source, "default");
        assert!(def.managed);

        let env_override = resolve_git_zt_target(Some(home.path()), Some("127.0.0.1:49284"));
        assert_eq!(env_override.addr, "127.0.0.1:49284");
        assert_eq!(env_override.source, "HANZO_GIT_ZT_ADDR");
        assert!(!env_override.managed);

        std::fs::create_dir_all(home.path().join(".ssh")).unwrap();
        std::fs::write(
            home.path().join(".ssh").join("config"),
            "Host git.zt\n  HostName 127.0.0.1\n  Port 2244\n",
        )
        .unwrap();
        let from_cfg = resolve_git_zt_target(Some(home.path()), Some("   "));
        assert_eq!(from_cfg.addr, "127.0.0.1:2244");
        assert_eq!(from_cfg.source, "ssh_config");
        assert!(from_cfg.managed);
    }

    #[tokio::test]
    async fn probes_healthy_stalled_and_unreachable_git_zt_proxy() {
        // 1. Healthy mock SSH banner server
        let healthy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy.local_addr().unwrap();
        let h_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = healthy.accept().await {
                let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.9p1 HanzoFactory\r\n").await;
            }
        });
        let st = probe_git_zt_proxy(
            GitZtTarget {
                addr: healthy_addr.to_string(),
                source: "default",
                managed: true,
            },
            Duration::from_secs(2),
        )
        .await;
        h_task.await.unwrap();
        assert_eq!(st.state, "healthy");
        assert!(st.tcp_reachable);
        assert_eq!(
            st.ssh_banner.as_deref(),
            Some("SSH-2.0-OpenSSH_9.9p1 HanzoFactory")
        );

        // 2. Connected TCP socket that drops without sending an SSH banner
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let s_task = tokio::spawn(async move {
            if let Ok((sock, _)) = silent.accept().await {
                drop(sock);
            }
        });
        let st_silent = probe_git_zt_proxy(
            GitZtTarget {
                addr: silent_addr.to_string(),
                source: "HANZO_GIT_ZT_ADDR",
                managed: false,
            },
            Duration::from_millis(500),
        )
        .await;
        s_task.await.unwrap();
        assert_eq!(st_silent.state, "no_banner");
        assert!(st_silent.tcp_reachable);
        assert!(st_silent.ssh_banner.is_none());
        assert!(st_silent
            .detail
            .as_deref()
            .unwrap()
            .contains("HANZO_GIT_ZT_ADDR"));

        // 3. Unreachable port
        let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = unused.local_addr().unwrap();
        drop(unused);
        let st_dead = probe_git_zt_proxy(
            GitZtTarget {
                addr: dead_addr.to_string(),
                source: "default",
                managed: true,
            },
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(st_dead.state, "unreachable");
        assert!(!st_dead.tcp_reachable);
        assert!(st_dead.ssh_banner.is_none());
    }

    #[test]
    fn inspects_ssh_cert_validity_windows_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let ssh_dir = dir.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();

        let now_secs = 1_798_700_000u64;
        let now = UNIX_EPOCH + Duration::from_secs(now_secs);

        // Missing cert
        let missing = inspect_ssh_cert(dir.path(), now);
        assert_eq!(missing.state, "missing");
        assert!(!missing.key_present);

        // Write private key + valid cert
        let (ca_sk, _, _) = make_test_openssh_ed25519_key([9u8; 32], "ca");
        let (user_sk, user_pem, _) = make_test_openssh_ed25519_key([7u8; 32], "z@hanzo.ai");
        std::fs::write(ssh_dir.join("hanzo_ed25519"), &user_pem).unwrap();

        let valid_cert = make_test_user_cert(
            &ca_sk,
            &user_sk.verifying_key().to_bytes(),
            SSH_CERT_TYPE_USER,
            "hanzo:hanzo/z:sub-123",
            now_secs - 600,
            now_secs + 3600,
        );
        std::fs::write(ssh_dir.join("hanzo_ed25519-cert.pub"), &valid_cert).unwrap();

        let valid = inspect_ssh_cert(dir.path(), now);
        assert_eq!(valid.state, "valid");
        assert_eq!(valid.key_id.as_deref(), Some("hanzo:hanzo/z:sub-123"));
        assert_eq!(valid.remaining_secs, Some(3600));
        assert!(valid.valid_after_utc.is_some());
        assert!(valid.valid_before_utc.is_some());
        assert!(valid.key_present);
        assert_eq!(valid.key_matches, Some(true));

        // Verify serialized JSON never leaks private key or raw cert base64
        let json = serde_json::to_string(&valid).unwrap();
        assert!(!json.contains("OPENSSH PRIVATE KEY"));
        assert!(!json.contains(&user_pem));
        let cert_b64 = valid_cert.split_whitespace().nth(1).unwrap();
        assert!(!json.contains(cert_b64));

        // Expiring soon (< 5m)
        let soon_cert = make_test_user_cert(
            &ca_sk,
            &user_sk.verifying_key().to_bytes(),
            SSH_CERT_TYPE_USER,
            "hanzo:hanzo/z:sub-123",
            now_secs - 600,
            now_secs + 120,
        );
        std::fs::write(ssh_dir.join("hanzo_ed25519-cert.pub"), &soon_cert).unwrap();
        let soon = inspect_ssh_cert(dir.path(), now);
        assert_eq!(soon.state, "expiring_soon");
        assert_eq!(soon.remaining_secs, Some(120));

        // Expired
        let expired_cert = make_test_user_cert(
            &ca_sk,
            &user_sk.verifying_key().to_bytes(),
            SSH_CERT_TYPE_USER,
            "hanzo:hanzo/z:sub-123",
            now_secs - 7200,
            now_secs - 90,
        );
        std::fs::write(ssh_dir.join("hanzo_ed25519-cert.pub"), &expired_cert).unwrap();
        let expired = inspect_ssh_cert(dir.path(), now);
        assert_eq!(expired.state, "expired");
        assert_eq!(expired.remaining_secs, Some(-90));

        // Key mismatch
        let (other_sk, _, _) = make_test_openssh_ed25519_key([4u8; 32], "other");
        let mismatch_cert = make_test_user_cert(
            &ca_sk,
            &other_sk.verifying_key().to_bytes(),
            SSH_CERT_TYPE_USER,
            "hanzo:hanzo/z:other",
            now_secs - 600,
            now_secs + 3600,
        );
        std::fs::write(ssh_dir.join("hanzo_ed25519-cert.pub"), &mismatch_cert).unwrap();
        let mismatch = inspect_ssh_cert(dir.path(), now);
        assert_eq!(mismatch.state, "key_mismatch");
        assert_eq!(mismatch.key_matches, Some(false));

        // Corrupt file containing a fake secret MUST NOT echo that secret
        let secret_sentinel = "eyJhbGciOiJSUzI1NiJ9.SECRET_TOKEN_NEVER_PRINT_999";
        std::fs::write(ssh_dir.join("hanzo_ed25519-cert.pub"), secret_sentinel).unwrap();
        let invalid = inspect_ssh_cert(dir.path(), now);
        assert_eq!(invalid.state, "invalid");
        let invalid_json = serde_json::to_string(&invalid).unwrap();
        assert!(!invalid_json.contains(secret_sentinel));
        assert!(!invalid_json.contains("SECRET_TOKEN"));
    }
}
