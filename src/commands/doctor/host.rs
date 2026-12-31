//! Read-only host diagnostics for `hanzo doctor` (kubeconfig, default ports, runtime sockets).

use std::{
    collections::BTreeSet,
    io::ErrorKind,
    net::{TcpListener, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) const DEFAULT_LOCAL_PORTS: &[(u16, &str)] = &[
    (8080, "Hanzo Cloud"),
    (9090, "Metrics / Prometheus"),
    (1234, "Hanzo Engine"),
    (8000, "IAM / Gateway"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiagLine {
    pub(crate) status: &'static str,
    pub(crate) label: String,
    pub(crate) detail: String,
}

impl DiagLine {
    fn new(status: &'static str, label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status,
            label: label.into(),
            detail: detail.into(),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn format_line(&self) -> String {
        format!("{:<4} {}: {}", self.status, self.label, self.detail)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SocketCandidate {
    pub(crate) label: String,
    pub(crate) socket_path: PathBuf,
    pub(crate) pid_path: Option<PathBuf>,
}

/// Determine which default local ports are actively owned by a running Hanzo service.
pub(crate) fn active_hanzo_ports(
    engine_healthy: bool,
    k8s_cloud_up: bool,
    hanzod_pid_alive: bool,
    hanzod_dev_healthy: bool,
) -> BTreeSet<u16> {
    let mut active = BTreeSet::new();
    if engine_healthy {
        active.insert(1234);
    }
    if k8s_cloud_up || hanzod_pid_alive || hanzod_dev_healthy {
        active.insert(8080);
    }
    active
}

/// Run the local host checks for kubeconfigs, default local port collisions, and
/// orphaned daemon/VM runtime sockets without mutating anything on disk.
pub(crate) async fn run_local_host_diagnostics() -> Vec<DiagLine> {
    let mut out = Vec::new();
    for path in default_kubeconfig_paths() {
        if let Some(line) = diagnose_kubeconfig_path(&path) {
            out.push(line);
        }
    }

    let engine_healthy = crate::commands::lifecycle::resources::local_engine_healthy().await;
    let k8s_cloud_up = match crate::commands::lifecycle::resources::local_kube_client() {
        Some(kube) => kube
            .cloud_replicas()
            .await
            .ok()
            .flatten()
            .is_some_and(|n| n > 0),
        None => false,
    };
    let hanzod_pid_alive = crate::commands::host::running_pid().is_some();
    let hanzod_dev_healthy = crate::commands::daemon::probe_dev_health().await.is_some();

    let active_ports = active_hanzo_ports(
        engine_healthy,
        k8s_cloud_up,
        hanzod_pid_alive,
        hanzod_dev_healthy,
    );
    if !crate::commands::lifecycle::client::hermetic_test_mode() {
        out.extend(diagnose_port_collisions(DEFAULT_LOCAL_PORTS, &active_ports));
    }
    out.extend(diagnose_runtime_sockets(&default_socket_candidates()));
    out
}

fn default_kubeconfig_paths() -> Vec<PathBuf> {
    let mut raw = Vec::new();
    if let Ok(kc) = crate::commands::up::kubeconfig_path() {
        raw.push(kc);
    }
    if let Some(legacy) = crate::commands::up::legacy_kubeconfig_path() {
        raw.push(legacy);
    }
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for path in raw {
        let key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if seen.insert(key) {
            unique.push(path);
        }
    }
    unique
}

pub(crate) fn default_socket_candidates_in(
    hanzo_data_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> Vec<SocketCandidate> {
    let mut out = Vec::new();
    if let Some(data) = hanzo_data_dir {
        out.push(SocketCandidate {
            label: "hanzod".into(),
            socket_path: data.join("hanzod.zap.sock"),
            pid_path: Some(data.join("hanzod.pid")),
        });
    }
    if let Some(home) = home_dir {
        let up_dir = home.join(".hanzo").join("up");
        out.push(SocketCandidate {
            label: "hanzo-up control".into(),
            socket_path: up_dir.join("control.sock"),
            pid_path: Some(up_dir.join("supervisor.pid")),
        });
    }
    out
}

fn default_socket_candidates() -> Vec<SocketCandidate> {
    let data = if crate::commands::lifecycle::client::hermetic_test_mode() {
        std::env::var_os("HANZO_HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("node"))
            .or_else(|| {
                std::env::var_os("XDG_DATA_HOME")
                    .filter(|v| !v.is_empty())
                    .map(|d| PathBuf::from(d).join("hanzo"))
            })
    } else {
        Some(crate::paths::node_dir_path())
    };
    let home = crate::commands::up::home_root();
    default_socket_candidates_in(data.as_deref(), home.as_deref())
}

fn parse_http_host_port(server: &str) -> Option<(String, u16)> {
    let (default_port, rest) = if let Some(s) = server.strip_prefix("https://") {
        (443u16, s)
    } else {
        (80u16, server.strip_prefix("http://")?)
    };
    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if tail.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else {
        Some((authority.to_string(), default_port))
    }
}

/// Validate a kubeconfig file when present on disk and detect malformed YAML or
/// unreachable loopback endpoints.
pub(crate) fn diagnose_kubeconfig_path(path: &Path) -> Option<DiagLine> {
    if !path.exists() {
        return None;
    }
    let label = format!("Kubeconfig ({})", path.display());
    let raw = match std::fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => s,
        Ok(_) => {
            return Some(DiagLine::new(
                "FAIL",
                label,
                format!(
                    "malformed kubeconfig (empty file) — regenerate with: rm -f {} && hanzo start",
                    path.display()
                ),
            ));
        }
        Err(e) => {
            return Some(DiagLine::new(
                "FAIL",
                label,
                format!(
                    "unreadable kubeconfig ({e}) — regenerate with: rm -f {} && hanzo start",
                    path.display()
                ),
            ));
        }
    };

    let doc: serde_norway::Value = match serde_norway::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(DiagLine::new(
                "FAIL",
                label,
                format!(
                    "malformed YAML ({e}) — regenerate with: rm -f {} && hanzo start",
                    path.display()
                ),
            ));
        }
    };

    let has_contexts = doc
        .get("contexts")
        .and_then(|v| v.as_sequence())
        .is_some_and(|s| !s.is_empty());
    let has_users = doc
        .get("users")
        .and_then(|v| v.as_sequence())
        .is_some_and(|s| !s.is_empty());
    let server = doc
        .get("clusters")
        .and_then(|v| v.as_sequence())
        .and_then(|s| s.first())
        .and_then(|c| c.get("cluster"))
        .and_then(|c| c.get("server"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (Some(server), true, true) = (server, has_contexts, has_users) else {
        return Some(DiagLine::new(
            "FAIL",
            label,
            format!(
                "malformed kubeconfig (missing clusters/contexts/users/server) — regenerate with: rm -f {} && hanzo start",
                path.display()
            ),
        ));
    };

    let Some((host, port)) = parse_http_host_port(server) else {
        return Some(DiagLine::new(
            "FAIL",
            label,
            format!(
                "malformed cluster server URL `{server}` — regenerate with: rm -f {} && hanzo start",
                path.display()
            ),
        ));
    };

    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if is_loopback {
        let reachable = (host.as_str(), port)
            .to_socket_addrs()
            .ok()
            .is_some_and(|addrs| {
                addrs.into_iter().any(|addr| {
                    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
                })
            });
        if !reachable {
            return Some(DiagLine::new(
                "WARN",
                label,
                format!(
                    "stale cluster endpoint {server} is unreachable — refresh with: hanzo start (or remove stale file: rm -f {})",
                    path.display()
                ),
            ));
        }
    }

    Some(DiagLine::new(
        "OK  ",
        label,
        format!("valid cluster endpoint {server}"),
    ))
}

/// Probe default local ports on `127.0.0.1` unless owned by an already-active
/// Hanzo service, printing an exact platform inspection command on conflicts.
pub(crate) fn diagnose_port_collisions(
    ports: &[(u16, &str)],
    active_hanzo_ports: &BTreeSet<u16>,
) -> Vec<DiagLine> {
    let mut out = Vec::new();
    for &(port, service) in ports {
        if active_hanzo_ports.contains(&port) {
            continue;
        }
        if let Err(err) = TcpListener::bind(("127.0.0.1", port)) {
            if err.kind() == ErrorKind::AddrInUse {
                #[cfg(unix)]
                let inspect = format!(
                    "lsof -nP -iTCP:{port} -sTCP:LISTEN (or free with: kill $(lsof -tiTCP:{port} -sTCP:LISTEN))"
                );
                #[cfg(windows)]
                let inspect = format!("netstat -ano | findstr :{port}");
                #[cfg(all(not(unix), not(windows)))]
                let inspect = format!("ss -ltnp | grep :{port}");
                out.push(DiagLine::new(
                    "WARN",
                    format!("Port {port} ({service})"),
                    format!(
                        "local port 127.0.0.1:{port} is already in use — inspect/free with: {inspect}"
                    ),
                ));
            }
        }
    }
    if out.is_empty() {
        let port_list = ports
            .iter()
            .map(|(p, _)| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        out.push(DiagLine::new(
            "OK  ",
            "Local Ports",
            format!("default ports {port_list} are free of conflicts"),
        ));
    }
    out
}

fn read_pid_file(path: &Path) -> Option<i32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Detect leftover daemon/VM runtime sockets whose listener is dead. On Unix, a
/// live socket requires `UnixStream::connect` to succeed so recycled PIDs or
/// `ECONNREFUSED` dead sockets never produce a false `OK`.
pub(crate) fn diagnose_runtime_sockets(candidates: &[SocketCandidate]) -> Vec<DiagLine> {
    let mut out = Vec::new();
    for cand in candidates {
        if std::fs::symlink_metadata(&cand.socket_path).is_err() {
            continue;
        }
        #[cfg(unix)]
        let sock_live = std::os::unix::net::UnixStream::connect(&cand.socket_path).is_ok();
        #[cfg(not(unix))]
        let sock_live = false;

        let pid_live = cand
            .pid_path
            .as_deref()
            .and_then(read_pid_file)
            .is_some_and(crate::commands::vm::alive);

        #[cfg(unix)]
        let healthy = sock_live;
        #[cfg(not(unix))]
        let healthy = sock_live || pid_live;

        let label = format!("Runtime Socket ({})", cand.label);
        if healthy {
            out.push(DiagLine::new(
                "OK  ",
                label,
                format!("active at {}", cand.socket_path.display()),
            ));
        } else {
            let reason = if pid_live {
                "refuses connections despite live pidfile"
            } else {
                "listener is not alive"
            };
            out.push(DiagLine::new(
                "WARN",
                label,
                format!(
                    "orphaned socket at {} ({reason}) — remove stale socket with: rm -f {} && hanzo start",
                    cand.socket_path.display(),
                    cand.socket_path.display()
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// Parallel unit tests in this binary spawn subprocesses (`Command::new`).
    /// On Linux, `SOCK_CLOEXEC` closes inherited listener fds on `execve`, not
    /// `fork`, so a listener can stay accepting for a few milliseconds after
    /// `drop(listener)` if another test forked concurrently. Wait briefly until
    /// the kernel finishes tearing down the listener before asserting `WARN`.
    fn wait_until_closed(mut is_closed: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn kubeconfig_validation_distinguishes_malformed_stale_and_reachable() {
        let dir = tempfile::tempdir().unwrap();

        let missing = dir.path().join("missing.yaml");
        assert!(diagnose_kubeconfig_path(&missing).is_none());

        let broken = dir.path().join("broken.yaml");
        std::fs::write(&broken, "clusters: [not_a_cluster\n").unwrap();
        let line_broken = diagnose_kubeconfig_path(&broken).unwrap();
        assert_eq!(line_broken.status, "FAIL");
        assert!(line_broken.detail.contains("rm -f"));
        assert!(line_broken.detail.contains("hanzo start"));

        let incomplete = dir.path().join("incomplete.yaml");
        std::fs::write(
            &incomplete,
            "clusters:\n  - cluster:\n      server: https://127.0.0.1:6443\ncontexts: []\nusers: []\n",
        )
        .unwrap();
        let line_incomplete = diagnose_kubeconfig_path(&incomplete).unwrap();
        assert_eq!(line_incomplete.status, "FAIL");
        assert!(line_incomplete.detail.contains("missing"));

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let live_addr = listener.local_addr().unwrap();
        let live_port = live_addr.port();
        let healthy = dir.path().join("healthy.yaml");
        std::fs::write(
            &healthy,
            format!(
                "clusters:\n  - name: hanzo\n    cluster:\n      server: https://127.0.0.1:{live_port}\ncontexts:\n  - name: hanzo\nusers:\n  - name: hanzo\n"
            ),
        )
        .unwrap();
        let line_ok = diagnose_kubeconfig_path(&healthy).unwrap();
        assert_eq!(line_ok.status, "OK  ");
        assert!(line_ok.detail.contains(&live_port.to_string()));

        drop(listener);
        wait_until_closed(|| {
            TcpStream::connect_timeout(&live_addr, Duration::from_millis(50)).is_err()
        });
        let stale = dir.path().join("stale.yaml");
        std::fs::write(
            &stale,
            format!(
                "clusters:\n  - name: hanzo\n    cluster:\n      server: https://127.0.0.1:{live_port}\ncontexts:\n  - name: hanzo\nusers:\n  - name: hanzo\n"
            ),
        )
        .unwrap();
        let line_stale = diagnose_kubeconfig_path(&stale).unwrap();
        assert_eq!(line_stale.status, "WARN");
        assert!(line_stale.detail.contains("unreachable"));
        assert!(line_stale.detail.contains("hanzo start"));
    }

    #[test]
    fn port_collision_check_reports_unowned_busy_ports_and_skips_active_hanzo_ports() {
        let busy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy_port = busy.local_addr().unwrap().port();

        let free_probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let free_addr = free_probe.local_addr().unwrap();
        let free_port = free_addr.port();
        drop(free_probe);
        wait_until_closed(|| {
            TcpStream::connect_timeout(&free_addr, Duration::from_millis(50)).is_err()
        });

        let unowned = diagnose_port_collisions(
            &[(busy_port, "Test Service"), (free_port, "Free Service")],
            &BTreeSet::new(),
        );
        assert_eq!(unowned.len(), 1);
        assert_eq!(unowned[0].status, "WARN");
        assert!(unowned[0].detail.contains(&busy_port.to_string()));
        assert!(
            unowned[0].detail.contains("lsof")
                || unowned[0].detail.contains("netstat")
                || unowned[0].detail.contains("ss ")
        );

        let mut owned_set = BTreeSet::new();
        owned_set.insert(busy_port);
        let owned = diagnose_port_collisions(&[(busy_port, "Test Service")], &owned_set);
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].status, "OK  ");

        let from_pid = active_hanzo_ports(false, false, true, false);
        assert!(from_pid.contains(&8080));
        assert!(!from_pid.contains(&1234));

        let from_health = active_hanzo_ports(true, false, false, true);
        assert!(from_health.contains(&8080));
        assert!(from_health.contains(&1234));
    }

    #[test]
    fn runtime_socket_check_detects_orphaned_vs_live_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let absent = SocketCandidate {
            label: "absent".into(),
            socket_path: dir.path().join("absent.sock"),
            pid_path: None,
        };
        assert!(diagnose_runtime_sockets(&[absent]).is_empty());

        let stale_sock = dir.path().join("hanzod.zap.sock");
        let stale_pid = dir.path().join("hanzod.pid");
        std::fs::write(&stale_sock, b"").unwrap();
        std::fs::write(&stale_pid, "99999999").unwrap();
        let stale_out = diagnose_runtime_sockets(&[SocketCandidate {
            label: "hanzod".into(),
            socket_path: stale_sock.clone(),
            pid_path: Some(stale_pid),
        }]);
        assert_eq!(stale_out.len(), 1);
        assert_eq!(stale_out[0].status, "WARN");
        assert!(stale_out[0].detail.contains("orphaned socket"));
        assert!(stale_out[0].detail.contains("rm -f"));

        #[cfg(unix)]
        {
            let live_sock = dir.path().join("control.sock");
            let live_pid = dir.path().join("supervisor.pid");
            let listener = std::os::unix::net::UnixListener::bind(&live_sock).unwrap();
            std::fs::write(&live_pid, std::process::id().to_string()).unwrap();

            let live_out = diagnose_runtime_sockets(&[SocketCandidate {
                label: "hanzo-up control".into(),
                socket_path: live_sock.clone(),
                pid_path: Some(live_pid.clone()),
            }]);
            assert_eq!(live_out.len(), 1);
            assert_eq!(live_out[0].status, "OK  ");

            // Drop listener while leaving the socket path and a live PID on disk:
            // ECONNREFUSED must still warn instead of reporting a false OK.
            drop(listener);
            wait_until_closed(|| std::os::unix::net::UnixStream::connect(&live_sock).is_err());
            let refused_out = diagnose_runtime_sockets(&[SocketCandidate {
                label: "hanzo-up control".into(),
                socket_path: live_sock,
                pid_path: Some(live_pid),
            }]);
            assert_eq!(refused_out.len(), 1);
            assert_eq!(refused_out[0].status, "WARN");
            assert!(refused_out[0].detail.contains("orphaned socket"));
        }

        #[cfg(not(unix))]
        {
            let live_sock = dir.path().join("live.sock");
            let live_pid = dir.path().join("live.pid");
            std::fs::write(&live_sock, b"").unwrap();
            std::fs::write(&live_pid, std::process::id().to_string()).unwrap();
            let live_out = diagnose_runtime_sockets(&[SocketCandidate {
                label: "live-daemon".into(),
                socket_path: live_sock,
                pid_path: Some(live_pid),
            }]);
            assert_eq!(live_out.len(), 1);
            assert_eq!(live_out[0].status, "OK  ");
        }
    }

    #[test]
    fn default_socket_candidates_are_read_only_and_use_control_sock() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("xdg_data").join("hanzo");
        let home_dir = dir.path().join("home");

        let cands = default_socket_candidates_in(Some(&data_dir), Some(&home_dir));
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].socket_path, data_dir.join("hanzod.zap.sock"));
        assert_eq!(
            cands[0].pid_path.as_deref(),
            Some(data_dir.join("hanzod.pid").as_path())
        );
        assert_eq!(
            cands[1].socket_path,
            home_dir.join(".hanzo").join("up").join("control.sock")
        );
        assert_eq!(
            cands[1].pid_path.as_deref(),
            Some(
                home_dir
                    .join(".hanzo")
                    .join("up")
                    .join("supervisor.pid")
                    .as_path()
            )
        );
        assert!(!data_dir.exists());
        assert!(!home_dir.exists());
    }
}
