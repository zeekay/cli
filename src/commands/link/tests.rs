use super::fabric::{listens_in, tunnels, Tunnel};
use super::network::tests::Fake;
use super::*;

/// A tmux server of the test's own, at a socket in a temp dir, stopped when
/// the test ends: a link test must never reach the server a person works in.
struct Server {
    _dir: tempfile::TempDir,
    tmux: Tmux,
}

impl Server {
    fn start() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let tmux = Tmux(Some(dir.path().join("tmux.sock")));
        Server { _dir: dir, tmux }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let (Some(bin), Some(socket)) = (hanzo_gen::exe::find("tmux"), &self.tmux.0) {
            let _ = hanzo_gen::exe::command(bin)
                .arg("-S")
                .arg(socket)
                .arg("kill-server")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}
use anyhow::anyhow;

/// The tunnel signs in with `--as <org>` only for an identity held in that
/// org; for any other `--as` the default signs in, as before.
#[test]
fn the_tunnel_carries_as_only_for_a_held_identity() {
    let mut cfg = Config::default();
    for owner in ["hanzo", "admin"] {
        cfg.auth.identities.push(crate::config::StoredIdentity {
            brand: "hanzo".into(),
            owner: owner.into(),
            name: "z".into(),
        });
    }
    cfg.auth.active.insert("hanzo".into(), "hanzo/z".into());
    let command = |cfg: &Config| Signer::default().tunnel_command(cfg).unwrap();
    assert!(command(&cfg).ends_with(" auth token") && !command(&cfg).contains("--as"));
    cfg.org = Some("admin".into());
    assert!(
        command(&cfg).ends_with(" --as admin auth token"),
        "{}",
        command(&cfg)
    );
    cfg.org = Some("lux".into());
    assert!(!command(&cfg).contains("--as"), "{}", command(&cfg));
}

/// While a link serves, the machine's own heartbeat carries the shell's url, and
/// when it ends the machine says it is gone — before its beat is dropped.
#[tokio::test]
async fn while_serving_the_machines_beat_carries_the_terminal() {
    struct Signed;
    impl hanzo_gen::Host for Signed {
        fn profile(&self) -> hanzo_gen::host::Pending<'_, hanzo_gen::Profile> {
            Box::pin(async { hanzo_gen::Profile::unread() })
        }
        fn account<'a>(
            &'a self,
            _: &'a str,
        ) -> hanzo_gen::host::Pending<'a, Result<Option<hanzo_gen::Account>>> {
            Box::pin(async {
                Ok(Some(hanzo_gen::Account {
                    owner: "acme".into(),
                    name: "box".into(),
                    token: "T".into(),
                }))
            })
        }
        fn refresh(&self, _: &str) -> Vec<String> {
            Vec::new()
        }
        fn key(&self, _: hanzo_gen::Provider) -> Result<Option<String>> {
            Ok(None)
        }
        fn meter<'a>(
            &'a self,
            _: &'a str,
            _: &'a [String],
        ) -> hanzo_gen::host::Pending<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Err("no meter".to_string()) })
        }
    }
    let fake = Fake::serve(200, r#"{"id":"tgt_1"}"#).await;
    let dir = tempfile::tempdir().unwrap();
    let root = Root::at(dir.path());
    let machine = target::beat(
        std::sync::Arc::new(Signed),
        &root,
        "hanzo",
        &fake.base,
        "mach_1",
        "box",
    );
    let said = |url: &str| {
        fake.all().iter().any(|r| {
            r.1.starts_with("/v1/agent/targets") && r.4.contains(&format!(r#""terminal":"{url}""#))
        })
    };

    let held = async {
        for _ in 0..3000 {
            if said("https://box.share.hanzo.ai") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the machine never stated the terminal");
    };
    on_machine(&machine, "https://box.share.hanzo.ai", held).await;
    assert!(
        said(""),
        "the machine withdrew the terminal when the link ended"
    );
}

/// A link that ended cleanly is DONE — and saying so is what stops the row
/// from outliving the shell. The ending is one PATCH carrying both facts, so
/// the console can never see a finished session still advertising a terminal.
#[tokio::test]
async fn a_clean_exit_closes_the_session_and_withdraws_the_terminal() {
    let fake = Fake::serve(200, "{}").await;
    let client = SessionClient::new(&fake.base, "T").unwrap();

    let server = Server::start();
    finish(&server.tmux, &client, Some("sess_1"), Ok(()))
        .await
        .unwrap();
    // The bar it cleared was the test's own server's, not the one a person works in.
    if hanzo_gen::exe::find("tmux").is_some() {
        assert!(
            server.tmux.0.as_ref().unwrap().exists(),
            "finish spoke to some other tmux server"
        );
    }

    // One act, one request.
    let (method, path, _, _, body) = fake.one();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(method, "PATCH");
    assert_eq!(path, "/v1/agents/sessions/sess_1");
    assert_eq!(body["status"], "done");
    assert_eq!(body["terminal"], "");
}

/// The failing exits are the ones that used to leak: a tunnel that died, a
/// publish that never landed, a shell that could not start. They END the
/// session too — as an error — and the caller still gets its error back
/// unchanged, because recording an ending must not swallow one.
#[tokio::test]
async fn a_failed_link_ends_as_an_error_and_still_reports_it() {
    let fake = Fake::serve(200, "{}").await;
    let client = SessionClient::new(&fake.base, "T").unwrap();

    let server = Server::start();
    let err = finish(
        &server.tmux,
        &client,
        Some("sess_1"),
        Err(anyhow!("share ended: exit 1")),
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("share ended"), "got: {err}");
    let reqs = fake.all();
    assert_eq!(
        reqs.len(),
        2,
        "failed link emits closing status event then terminal PATCH: {reqs:?}"
    );
    let ev: serde_json::Value = serde_json::from_str(&reqs[0].4).unwrap();
    assert_eq!(reqs[0].0, "POST");
    assert_eq!(reqs[0].1, "/v1/agents/sessions/sess_1/events");
    assert_eq!(ev["kind"], "status");
    assert_eq!(ev["payload"]["status"], "error");
    assert_eq!(ev["payload"]["error"], "share ended: exit 1");

    let body: serde_json::Value = serde_json::from_str(&reqs[1].4).unwrap();
    assert_eq!(reqs[1].0, "PATCH");
    assert_eq!(reqs[1].1, "/v1/agents/sessions/sess_1");
    assert_eq!(body["status"], "error");
    assert_eq!(body["terminal"], "");
    assert_eq!(body["error"], "share ended: exit 1");
}

/// Cloud being unreachable costs a stale row, never a failed command: the
/// shell already ran, and refusing to return its result because a PATCH 403'd
/// would be reporting the wrong thing.
#[tokio::test]
async fn a_control_plane_that_refuses_the_close_does_not_fail_the_link() {
    let fake = Fake::serve(403, "{}").await;
    let client = SessionClient::new(&fake.base, "T").unwrap();

    let server = Server::start();
    assert!(finish(&server.tmux, &client, Some("sess_1"), Ok(()))
        .await
        .is_ok());
}

// ONE LINK, MANY SHELLS. The default runs a wrapper rather than a fixed tmux
// command, so a pane can ask for a shell by name over the SAME tunnel — one
// port, one gate sign-in, N independent tmux sessions. Proven against ttyd
// 1.7.7: connecting with ?arg=alpha and ?arg=beta created two separate
// sessions from one server.
#[test]
fn the_default_serves_a_shell_the_url_can_name() {
    let sh = Shell::from_flag(None);
    assert!(sh.url_arg(), "the query has to be able to name a shell");
    let argv = sh.argv();
    // `sh -c SCRIPT $0` — the placeholder is what puts the client's arg in $1.
    assert_eq!(argv[0], "sh");
    assert_eq!(argv[1], "-c");
    assert_eq!(
        argv[3], "hanzo-shell",
        "a $0 placeholder, so the arg lands in $1"
    );
    assert!(argv[2].contains("tmux new -A -s"), "{}", argv[2]);
}

// `tmux` names what the default already is; it must not become a second way.
#[test]
fn asking_for_tmux_asks_for_the_default() {
    assert_eq!(
        Shell::from_flag(Some("tmux")).argv(),
        Shell::from_flag(None).argv()
    );
}

// A NAMED COMMAND TAKES NO URL ARGUMENT, and this is the security-critical
// half. `--url-arg` appends the query to argv, so `--shell bash` plus
// `?arg=-c&arg=whoami` would be `bash -c whoami` — remote execution handed
// over by a query string. The wrapper is written to be given arguments; a raw
// command is not, so it is never offered them.
#[test]
fn a_named_shell_is_never_given_the_url() {
    for cmd in ["bash", "zsh", "fish"] {
        let sh = Shell::from_flag(Some(cmd));
        assert_eq!(sh.argv(), vec![cmd.to_string()]);
        assert!(!sh.url_arg(), "`--shell {cmd}` must not read the query");
    }
}

/// The kernel's own table decides whether a proxy still listens: LISTEN is
/// state 0A, and the port is the hex after the local address's colon.
#[test]
fn a_listener_is_read_off_the_kernels_socket_table() {
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:66DB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0
   1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 2 1 0 20 4 30 10 -1";
    assert!(listens_in(table, 26331), "0x66DB listens");
    assert!(
        !listens_in(table, 8080),
        "0x1F90 is an established connection, not a listener"
    );
    assert!(!listens_in(table, 26443));
}

/// A tunnel is found by what it runs, whichever unit or shell started it.
#[test]
fn tunnels_are_read_off_the_process_table() {
    let ps = "\
            1 /sbin/init\n\
            4021838 /usr/local/bin/zt tunnel host --controller https://zt-api.hanzo.ai --token-command /etc/hanzo/link/token\n\
            3804505 /usr/local/bin/zt tunnel proxy k8s.hanzo:26443 --controller https://zt-api.hanzo.ai --token-command /home/z/.local/bin/hanzo auth token\n\
            77 /usr/bin/vim zt tunnel\n\
            78 zt version\n";
    assert_eq!(
        tunnels(ps),
        [
            Tunnel {
                pid: 4021838,
                what: "host".into(),
                port: None
            },
            Tunnel {
                pid: 3804505,
                what: "proxy k8s.hanzo:26443".into(),
                port: Some(26443)
            },
        ]
    );
}

// The name reaching tmux is bounded BEFORE tmux sees it: `;` is tmux's own
// command separator, and --url-arg lets a caller send several args.
#[test]
fn named_shell_skips_tmux_check_and_falls_back_cleanly_without_ttyd() {
    let zsh = Shell::from_flag(Some("zsh"));
    assert_eq!(
        dependencies::missing(matches!(zsh, Shell::Multiplexed), |_| false),
        ["ttyd"]
    );
    let mux = Shell::from_flag(None);
    assert_eq!(
        dependencies::missing(matches!(mux, Shell::Multiplexed), |b| b == "sh"
            || b == "tr"
            || b == "cut"),
        ["ttyd", "tmux"]
    );
}

#[test]
fn the_wrapper_strips_a_name_down_to_something_safe() {
    let script = &Shell::from_flag(None).argv()[2];
    assert!(
        script.contains("tr -cd"),
        "the name must be reduced to a rune set"
    );
    assert!(script.contains("cut -c1-32"), "and bounded in length");
    assert!(script.contains("${1:-hanzo}"), "and read from $1 alone");
    assert!(
        !script.contains("$2"),
        "extra arguments are ignored, never used"
    );
}

#[test]
fn hanzo_link_is_the_one_way_with_device_flags_and_devices_link_is_gone() {
    use clap::Parser;

    let parsed = crate::Cli::try_parse_from([
        "hanzo",
        "link",
        "--name",
        "evo",
        "--zap",
        "https://zap.hanzo.ai/v1/dev/zap/evo",
        "--share-providers",
        "--private",
        "--once",
        "--json",
    ])
    .expect("top-level hanzo link accepts moved device-host flags");

    let Some(crate::Commands::Link {
        target,
        command,
        opts,
    }) = parsed.command
    else {
        panic!("expected Commands::Link");
    };
    assert!(target.is_none());
    assert!(command.is_none());
    assert_eq!(opts.name.as_deref(), Some("evo"));
    assert_eq!(
        opts.zap.as_deref(),
        Some("https://zap.hanzo.ai/v1/dev/zap/evo")
    );
    assert!(opts.share_providers);
    assert!(opts.private);
    assert!(opts.once);
    assert!(opts.json);
    assert!(opts.has_explicit_machine_flags());

    let host = opts.host_opts();
    assert_eq!(host.name.as_deref(), Some("evo"));
    assert!(host.private);
    assert!(host.once);
    assert!(host.json);
    assert!(host.share_providers);

    // Bare `hanzo link` defaults to org share (`private == false`) and no explicit device flags.
    let bare = crate::Cli::try_parse_from(["hanzo", "link"]).expect("bare hanzo link parses");
    let Some(crate::Commands::Link {
        target: None,
        command: None,
        opts: bare_opts,
    }) = bare.command
    else {
        panic!("expected bare Commands::Link");
    };
    assert!(!bare_opts.private);
    assert!(!bare_opts.once);
    assert!(!bare_opts.has_explicit_machine_flags());

    // `hanzo link 3000` publishes a local port directly over Hanzo ZT.
    let port_link =
        crate::Cli::try_parse_from(["hanzo", "link", "3000"]).expect("hanzo link 3000 parses");
    let Some(crate::Commands::Link {
        target: Some(port),
        command: None,
        ..
    }) = port_link.command
    else {
        panic!("expected Commands::Link with port target");
    };
    assert_eq!(port, "3000");

    // Flags conflict cleanly with subcommands (`args_conflicts_with_subcommands = true`).
    assert!(crate::Cli::try_parse_from(["hanzo", "link", "--private", "ls"]).is_err());

    // Nested duplicates and legacy host/dial ceremony are gone (strict one-way).
    assert!(crate::Cli::try_parse_from(["hanzo", "compute", "link"]).is_err());
    assert!(crate::Cli::try_parse_from(["hanzo", "compute", "devices", "link"]).is_err());
    assert!(
        crate::Cli::try_parse_from(["hanzo", "compute", "devices", "link", "--private"]).is_err()
    );
    assert!(crate::Cli::try_parse_from(["hanzo", "link", "host", "ssh", "127.0.0.1:22"]).is_err());
    assert!(crate::Cli::try_parse_from(["hanzo", "link", "dial", "git.hanzo", "2222"]).is_err());
}

#[test]
fn git_zt_client_defaults_to_non_colliding_loopback_port_and_updates_managed_ssh_config() {
    assert_eq!(fabric::default_git_port(false), 2224);
    assert_eq!(fabric::default_git_port(true), 2222);

    let added = fabric::update_unified_ssh_config(
        "Host dgx\n  HostName 10.0.0.19\n",
        2224,
        "/usr/local/bin/hanzo",
    )
    .expect("adds unified managed stanza");
    assert!(added.contains("# Managed by hanzo link\nHost git.zt factory.zt git.hanzo.zt factory.hanzo.zt git-ssh.hanzo.zt ssh.hanzo.zt\n  HostName 127.0.0.1\n  Port 2224\n  User git\n  ProxyCommand none\n  StrictHostKeyChecking accept-new\nHost *.zt\n  ProxyCommand '/usr/local/bin/hanzo' link dial-stdio %h %p\n  CheckHostIP no\n  StrictHostKeyChecking accept-new\n# End managed by hanzo link\n"), "{added}");
    assert!(fabric::update_unified_ssh_config(&added, 2224, "/usr/local/bin/hanzo").is_none());

    let legacy = "Host dgx\n  HostName 10.0.0.19\n\n# Managed by `hanzo link git`\nHost git.zt\n  HostName 127.0.0.1\n  Port 2222\n  User git\n";
    let migrated = fabric::update_git_zt_ssh_config(legacy, 2224).expect("upgrades legacy block");
    assert!(migrated.contains("# Managed by hanzo link\n"), "{migrated}");
    assert!(
        !migrated.contains("# Managed by `hanzo link git`"),
        "{migrated}"
    );
    assert!(migrated.contains("  Port 2224\n"), "{migrated}");
    assert!(!migrated.contains("  Port 2222\n"), "{migrated}");
    assert!(
        migrated.contains("Host *.zt\n  ProxyCommand 'hanzo' link dial-stdio %h %p\n"),
        "{migrated}"
    );
    assert!(migrated.ends_with('\n'));
    assert!(fabric::update_git_zt_ssh_config(&migrated, 2224).is_none());

    let legacy_plain = "# Managed by hanzo link git\nHost git.zt\n  HostName 127.0.0.1\n  Port 2222\n\nHost prod\n  HostName 10.0.0.99\n";
    let upgraded_plain =
        fabric::update_git_zt_ssh_config(legacy_plain, 2224).expect("upgrades plain legacy header");
    assert!(upgraded_plain.contains("Host prod\n  HostName 10.0.0.99\n"));
    assert!(upgraded_plain.contains("Host *.zt\n"));
    assert!(fabric::update_git_zt_ssh_config(&upgraded_plain, 2224).is_none());

    let unmanaged = "Host git.zt\n  HostName 127.0.0.1\n  Port 2299\n";
    assert!(fabric::update_git_zt_ssh_config(unmanaged, 2224).is_none());
}

#[test]
fn an_older_managed_stanza_gains_every_factory_name() {
    let old = "# Managed by `hanzo link git`\nHost git.zt\n  HostName 127.0.0.1\n  Port 2224\n";
    let new = fabric::update_git_zt_ssh_config(old, 2224).unwrap();
    assert!(new.contains("Host git.zt factory.zt git.hanzo.zt"), "{new}");
    assert!(new.contains("Host *.zt"), "{new}");
    assert_eq!(fabric::update_git_zt_ssh_config(&new, 2224), None);
    let own = "Host git.zt git.hanzo.zt\n  Port 2299\n";
    assert_eq!(fabric::update_git_zt_ssh_config(own, 2224), None);
}

#[test]
fn unified_zt_args_honors_socks_and_dial_only_capabilities() {
    let proxies = vec![("git.hanzo".to_string(), 2224u16)];
    let full_caps = zt::ProxyCaps {
        bind: true,
        dial_only: true,
        socks: true,
    };
    let with_socks = zt::unified_args(
        &proxies,
        Some(zt::DEFAULT_SOCKS_PORT),
        false,
        "hanzo auth token",
        full_caps,
    );
    assert_eq!(
        with_socks,
        [
            "tunnel",
            "proxy",
            "--bind",
            "127.0.0.1",
            "--socks",
            "127.0.0.1:1085",
            "--controller",
            zt::CONTROLLER,
            "--token-command",
            "hanzo auth token",
            "git.hanzo:2224",
        ]
    );

    let dial_only = zt::unified_args(
        &proxies,
        Some(zt::DEFAULT_SOCKS_PORT),
        true,
        "hanzo auth token",
        full_caps,
    );
    assert!(dial_only.contains(&"--dial-only".to_string()));
    assert!(dial_only
        .windows(2)
        .any(|w| w == ["--socks", "127.0.0.1:1085"]));

    let no_socks_caps = zt::ProxyCaps {
        bind: true,
        dial_only: true,
        socks: false,
    };
    let without_socks = zt::unified_args(
        &proxies,
        Some(zt::DEFAULT_SOCKS_PORT),
        false,
        "hanzo auth token",
        no_socks_caps,
    );
    assert!(!without_socks.contains(&"--socks".to_string()));
    assert_eq!(without_socks.last().unwrap(), "git.hanzo:2224");
}

#[test]
fn socks5_connect_request_encodes_domain_and_port() {
    let req = fabric::encode_socks5_connect("ssh.dgx.hanzo", 22).unwrap();
    assert_eq!(&req[..5], &[0x05, 0x01, 0x00, 0x03, 13]);
    assert_eq!(&req[5..18], b"ssh.dgx.hanzo");
    assert_eq!(&req[18..20], &[0x00, 0x16]);

    assert!(fabric::encode_socks5_connect("", 22).is_err());
    assert!(fabric::encode_socks5_connect(&"a".repeat(256), 22).is_err());
}

#[tokio::test]
async fn socks5_reply_decoder_handles_ipv4_domain_ipv6_and_errors() {
    // IPv4 reply (ATYP=0x01) followed by trailing SSH banner byte that must remain unread.
    let mut ipv4 =
        std::io::Cursor::new(vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x16, b'S']);
    fabric::read_socks5_reply(&mut ipv4, "dgx.zt", 22)
        .await
        .unwrap();
    assert_eq!(ipv4.position(), 10);

    // Domain reply (ATYP=0x03).
    let mut dom = std::io::Cursor::new(vec![
        0x05, 0x00, 0x00, 0x03, 3, b'z', b't', b'1', 0x04, 0x3d,
    ]);
    fabric::read_socks5_reply(&mut dom, "dgx.zt", 22)
        .await
        .unwrap();
    assert_eq!(dom.position(), 10);

    // IPv6 reply (ATYP=0x04).
    let mut v6 = vec![0x05, 0x00, 0x00, 0x04];
    v6.extend_from_slice(&[0u8; 18]);
    let mut v6_cur = std::io::Cursor::new(v6);
    fabric::read_socks5_reply(&mut v6_cur, "dgx.zt", 22)
        .await
        .unwrap();
    assert_eq!(v6_cur.position(), 22);

    // Connection refused reply (REP=0x05).
    let mut refused = std::io::Cursor::new(vec![0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    let err = fabric::read_socks5_reply(&mut refused, "dgx.zt", 22)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("connection refused"),
        "unexpected error: {err}"
    );
}

#[test]
fn hidden_dial_stdio_subcommand_parses_with_default_and_explicit_port() {
    use clap::Parser;

    let default_port = crate::Cli::try_parse_from(["hanzo", "link", "dial-stdio", "dgx.zt"])
        .expect("dial-stdio with default port parses");
    let Some(crate::Commands::Link {
        command: Some(crate::LinkCommands::DialStdio { host, port }),
        ..
    }) = default_port.command
    else {
        panic!("expected LinkCommands::DialStdio");
    };
    assert_eq!(host, "dgx.zt");
    assert_eq!(port, 22);

    let explicit_port =
        crate::Cli::try_parse_from(["hanzo", "link", "dial-stdio", "ssh.dgx.hanzo", "2222"])
            .expect("dial-stdio with explicit port parses");
    let Some(crate::Commands::Link {
        command: Some(crate::LinkCommands::DialStdio { host, port }),
        ..
    }) = explicit_port.command
    else {
        panic!("expected LinkCommands::DialStdio");
    };
    assert_eq!(host, "ssh.dgx.hanzo");
    assert_eq!(port, 2222);
}

/// What `link git` writes on a machine with nothing is what the first clone needs.
#[test]
fn a_first_run_on_an_empty_home_ends_with_a_passing_host_check() {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    crate::commands::git_ssh::ensure_known_host(home.path(), 2224).unwrap();
    let config = fabric::update_git_zt_ssh_config("", 2224).unwrap();
    std::fs::write(ssh.join("config"), config).unwrap();
    // Factory's live Ed25519 key.
    let live = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAw9mZmfVwfUmnKg5T1Rzz8huXxbGE08wGo6+Sq3qYRk";
    for name in ["git.zt", "factory.zt"] {
        crate::commands::git_ssh::host_check(home.path(), name, live).unwrap();
    }
}

#[test]
fn hanzo_link_status_parses_cleanly_and_is_not_rejected_as_unknown_target() {
    use clap::Parser;

    // `hanzo link status` MUST parse as LinkCommands::Status, not fail as unknown [TARGET].
    let parsed = crate::Cli::try_parse_from(["hanzo", "link", "status"])
        .expect("hanzo link status must parse");
    let Some(crate::Commands::Link {
        target: None,
        command: Some(crate::LinkCommands::Status { json, signer }),
        ..
    }) = parsed.command
    else {
        panic!("expected LinkCommands::Status");
    };
    assert!(!json);
    assert!(signer.token_command.is_none());

    let parsed_json = crate::Cli::try_parse_from([
        "hanzo",
        "link",
        "status",
        "--json",
        "--token-command",
        "/etc/hanzo/link/token",
    ])
    .expect("hanzo link status --json parses");
    let Some(crate::Commands::Link {
        command: Some(crate::LinkCommands::Status { json, signer }),
        ..
    }) = parsed_json.command
    else {
        panic!("expected LinkCommands::Status with --json");
    };
    assert!(json);
    assert_eq!(
        signer.token_command.as_deref(),
        Some("/etc/hanzo/link/token")
    );

    // `hanzo link ls --json` also parses.
    let parsed_ls = crate::Cli::try_parse_from(["hanzo", "link", "ls", "--json"])
        .expect("hanzo link ls --json parses");
    let Some(crate::Commands::Link {
        command: Some(crate::LinkCommands::Ls { json, .. }),
        ..
    }) = parsed_ls.command
    else {
        panic!("expected LinkCommands::Ls");
    };
    assert!(json);

    // Unknown words still fail cleanly and list `status` in the hint.
    let err = crate::Cli::try_parse_from(["hanzo", "link", "bogus"])
        .err()
        .expect("unknown target must fail")
        .to_string();
    assert!(err.contains("status"), "error hint should list status: {err}");
}

#[test]
fn tunnels_parses_both_legacy_and_unified_flags_first_zt_proxies() {
    let ps = "\
        44827 /Users/z/.local/bin/hanzo-zt tunnel proxy --bind 127.0.0.1 --socks 127.0.0.1:1085 --controller https://api.hanzo.ai/v1/zt --token-command /Users/z/.hanzo/link/token git.hanzo:2224 ssh.hanzo:2225\n\
        30708 /Users/z/.local/bin/hanzo-zt tunnel proxy git.hanzo:2224 --bind 127.0.0.1 --controller https://zt-api.hanzo.ai --token-command /Users/z/.local/bin/hanzo auth token --dial-only\n";
    let parsed = tunnels(ps);
    assert_eq!(
        parsed,
        [
            Tunnel {
                pid: 44827,
                what: "proxy git.hanzo:2224 ssh.hanzo:2225".into(),
                port: Some(2224),
            },
            Tunnel {
                pid: 30708,
                what: "proxy git.hanzo:2224".into(),
                port: Some(2224),
            },
        ]
    );
}

#[tokio::test]
async fn link_status_reports_git_zt_proxy_health_and_redacted_ssh_cert_window() {
    use std::time::{Duration, UNIX_EPOCH};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    // Spin up a local loopback mock SSH banner server to simulate a healthy git ZT proxy.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.9 HanzoZT\r\n").await;
        }
    });

    // Prepare an isolated home directory with an Ed25519 keypair + valid IAM user cert.
    let home = tempfile::tempdir().unwrap();
    let ssh_dir = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    let now_secs = 1_798_700_000u64;
    let now = UNIX_EPOCH + Duration::from_secs(now_secs);
    let (ca_sk, _, _) =
        crate::commands::git_ssh::tests::make_test_openssh_ed25519_key([11u8; 32], "ca");
    let (user_sk, user_pem, _) =
        crate::commands::git_ssh::tests::make_test_openssh_ed25519_key([12u8; 32], "z@hanzo.ai");
    std::fs::write(ssh_dir.join("hanzo_ed25519"), &user_pem).unwrap();
    let cert_line = crate::commands::git_ssh::tests::make_test_user_cert(
        &ca_sk,
        &user_sk.verifying_key().to_bytes(),
        crate::commands::git_ssh::SSH_CERT_TYPE_USER,
        "hanzo:hanzo/z:2d4d67ab",
        now_secs - 300,
        now_secs + 7200,
    );
    std::fs::write(ssh_dir.join("hanzo_ed25519-cert.pub"), &cert_line).unwrap();

    let mut cfg = Config::default();
    let env_addr = addr.to_string();
    let report = fabric::collect_status_with(
        &mut cfg,
        &Signer::default(),
        Some(home.path()),
        Some(&env_addr),
        Duration::from_secs(2),
        now,
        false,
    )
    .await;
    srv.await.unwrap();

    assert_eq!(report.git_zt.addr, env_addr);
    assert_eq!(report.git_zt.source, "HANZO_GIT_ZT_ADDR");
    assert!(!report.git_zt.managed);
    assert_eq!(report.git_zt.state, "healthy");
    assert!(report.git_zt.tcp_reachable);
    assert_eq!(
        report.git_zt.ssh_banner.as_deref(),
        Some("SSH-2.0-OpenSSH_9.9 HanzoZT")
    );

    assert_eq!(report.ssh_cert.state, "valid");
    assert_eq!(report.ssh_cert.remaining_secs, Some(7200));
    assert_eq!(report.ssh_cert.key_matches, Some(true));
    assert_eq!(
        report.ssh_cert.key_id.as_deref(),
        Some("hanzo:hanzo/z:2d4d67ab")
    );

    let text = fabric::render_status_text(&report);
    let json = fabric::render_status_json(&report).unwrap();
    let parsed_json: serde_json::Value = serde_json::from_str(&json).unwrap();

    assert!(text.contains("git zt proxy"), "{text}");
    assert!(text.contains("healthy (SSH-2.0-OpenSSH_9.9 HanzoZT)"), "{text}");
    assert!(text.contains("iam ssh cert"), "{text}");
    assert!(text.contains("valid (2h 0m remaining"), "{text}");
    assert_eq!(parsed_json["git_zt"]["state"], "healthy");
    assert_eq!(parsed_json["ssh_cert"]["state"], "valid");
    assert_eq!(parsed_json["ssh_cert"]["remaining_secs"], 7200);

    // Zero secret/key/cert-blob leakage in BOTH text and JSON output.
    let cert_b64 = cert_line.split_whitespace().nth(1).unwrap();
    for rendered in [&text, &json] {
        assert!(!rendered.contains("OPENSSH PRIVATE KEY"));
        assert!(!rendered.contains(&user_pem));
        assert!(!rendered.contains(cert_b64));
    }
}

#[test]
fn hanzo_link_rejects_contribute_flag_and_help_is_pure_zt_link() {
    use clap::{CommandFactory, Parser};

    // `hanzo link --contribute` and `hanzo link --stake` are strictly decoupled onto `hanzo contribute`.
    for bad in [
        ["hanzo", "link", "--contribute"].as_slice(),
        ["hanzo", "link", "--name", "dgx", "--contribute"].as_slice(),
        ["hanzo", "link", "--contribute", "--stake", "1000"].as_slice(),
        ["hanzo", "link", "--stake", "1000"].as_slice(),
    ] {
        assert!(
            crate::Cli::try_parse_from(bad).is_err(),
            "{bad:?} must be rejected on `hanzo link`"
        );
    }

    // `hanzo link --help` must not mention `--contribute` or Zen 8 Open Network.
    let root = crate::Cli::command();
    let mut link_cmd = root.find_subcommand("link").expect("link subcommand").clone();
    let help = link_cmd.render_help().to_string();
    assert!(
        !help.contains("--contribute"),
        "`hanzo link --help` must not advertise --contribute:\n{help}"
    );
    assert!(
        !help.contains("Zen 8"),
        "`hanzo link --help` must not mention Zen 8:\n{help}"
    );

    // Top-level `hanzo contribute` owns the entire opt-in and management surface.
    for good in [
        ["hanzo", "contribute"].as_slice(),
        ["hanzo", "contribute", "--consent"].as_slice(),
        ["hanzo", "contribute", "--consent", "--stake", "1000"].as_slice(),
        ["hanzo", "contribute", "--zen8-beta", "--consent", "--stake", "1000"].as_slice(),
        ["hanzo", "contribute", "status"].as_slice(),
        ["hanzo", "contribute", "enable", "--zen8-beta", "--consent"].as_slice(),
        ["hanzo", "contribute", "start", "--zen8-beta", "--consent"].as_slice(),
        ["hanzo", "contribute", "disable"].as_slice(),
        ["hanzo", "contribute", "stop"].as_slice(),
        ["hanzo", "contribute", "credits"].as_slice(),
        ["hanzo", "contribute", "mine", "--once"].as_slice(),
    ] {
        assert!(
            crate::Cli::try_parse_from(good).is_ok(),
            "{good:?} must parse cleanly as top-level `hanzo contribute`"
        );
    }
}
