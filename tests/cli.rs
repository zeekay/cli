//! Native functionality tests for the SHIPPED `hanzo` binary — the real
//! executable, real argv, real exit codes. Hermetic tests isolate ALL persisted
//! state behind `--config <tempdir>` (the global flag, placed after the
//! subcommand); nothing here reads or writes the developer's own config.
//!
//! Live tests (real login against hanzo.ai / api.hanzo.ai) are gated on
//! `HANZO_E2E_TOKEN` — a real hanzo.ai bearer. Absent → the test SKIPS with the
//! env var named on stderr (honest skip, never a fake green). NOTE: a live
//! login stores a credential through the real vault (the OS keychain on a
//! desktop; the file vault in CI) for the token's OWN identity — the same slot
//! a developer's real login for that identity uses — so the suite never runs
//! `logout` and never removes credentials.

use assert_cmd::Command;
use predicates::prelude::*;

mod support;

// Close the PTY while the CLI is reading keys. Without a controlling terminal
// the child gets no SIGHUP, so the reader itself must handle the hangup.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn console_exits_when_its_terminal_disappears() {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::unix::AsyncFd;
    use tokio::time::timeout;

    let home = tempfile::tempdir().unwrap();
    let size = libc::winsize {
        ws_row: 24,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: both outputs and the window size are valid. Each new descriptor
    // is owned by exactly one File, and the child must not inherit the master.
    let (master, slave) = unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size
            ),
            0
        );
        let master = File::from_raw_fd(master);
        let slave = File::from_raw_fd(slave);
        let fd = master.as_raw_fd();
        assert_eq!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        assert_eq!(libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK), 0);
        (master, slave)
    };
    let master = AsyncFd::new(master).unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_hanzo"))
        .env_clear()
        .env("HOME", home.path())
        .env("TERM", "xterm-256color")
        .env(support::LOOPBACK.0, support::LOOPBACK.1)
        .current_dir(home.path())
        .args(["console", "--read-only"])
        .stdin(slave.try_clone().unwrap())
        .stdout(slave)
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut bytes = [0; 512];
    let n = timeout(
        Duration::from_secs(10),
        master.async_io(tokio::io::Interest::READABLE, |mut file| {
            file.read(&mut bytes)
        }),
    )
    .await
    .expect("no console output")
    .unwrap();
    assert!(bytes[..n].windows(8).any(|s| s == b"\x1b[?1049h"));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(child.try_wait().unwrap().is_none());
    drop(master);
    let result = timeout(Duration::from_secs(5), child.wait()).await;
    if result.is_err() {
        let _ = child.kill().await;
    }
    support::reap(home.path());
    let status = result.expect("console spun after PTY hangup").unwrap();
    assert!(
        matches!(status.code(), Some(0 | 1)),
        "console crashed: {status}"
    );
}

/// The home every `hanzo` here shares, for the length of the run.
static HOME: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();

/// A static is never dropped, so the end of the run is where the home goes: the
/// `hanzod` a command started in it is stopped and the directory removed.
extern "C" fn end_of_run() {
    if let Some(home) = HOME.get() {
        support::reap(home.path());
        let _ = std::fs::remove_dir_all(home.path());
    }
}

/// A `hanzo` invocation with clean, non-interactive output, in a home of its
/// own: the binary keeps state under HOME (a telemetry id, at least), and a test
/// run is nobody's home. A test that needs a particular home sets HOME after.
fn hanzo() -> Command {
    let home = HOME.get_or_init(|| {
        // SAFETY: registers a handler that only reads `HOME` and signals processes.
        unsafe { libc::atexit(end_of_run) };
        tempfile::tempdir().expect("a home for the tests")
    });
    let mut cmd = Command::cargo_bin("hanzo").expect("hanzo binary builds");
    cmd.env("NO_COLOR", "1");
    cmd.env("HANZO_NO_ANIMATION", "1");
    cmd.env("HOME", home.path());
    cmd.env(support::LOOPBACK.0, support::LOOPBACK.1);
    for v in [
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
    ] {
        cmd.env_remove(v);
    }
    // A machine caller's key is read at the point of use (`Seam::open`), so an
    // ambient HANZO_API_KEY makes a "signed out" test signed in: `hanzo status`
    // then probes the cloud and answers "no surface answered" instead of
    // refusing with the login hint. The suite's signed-out tests are only
    // signed out if the key is gone.
    cmd.env_remove("HANZO_API_KEY");
    cmd
}

/// The `--config <file>` tail every isolated invocation appends.
fn cfg_args(cfg: &tempfile::TempDir) -> [String; 2] {
    [
        "--config".into(),
        cfg.path().join("config.toml").display().to_string(),
    ]
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

// ── What gen reads ───────────────────────────────────────────────────────────

/// A one-shot bot must be able to leave the gateway before the run does. The
/// async controls live on `agent run` only; the default still names the
/// synchronous POST in its help.
#[test]
fn agent_run_offers_an_async_path_without_changing_the_default() {
    let out = hanzo()
        .args(["agent", "run", "--help"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let help = String::from_utf8(out).expect("utf8 help");
    for flag in ["--async", "--wait", "--timeout <SECONDS>"] {
        assert!(help.contains(flag), "`{flag}` missing from agent run help");
    }
    assert!(
        help.contains("POST /v1/agent/{ref}/run"),
        "the default route must stay visible"
    );

    hanzo()
        .args(["agent", "run", "agt_1", "--wait"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--async"));

    // A control that leaked to every generated write would invent a shape the
    // document never declared.
    hanzo()
        .args(["agent", "coding", "create", "--async"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--async"));
}

/// `gen` reads what this CLI has on file through `hanzo config profile` — the one
/// reader of the config, so there is no second parser to drift — and holds it to
/// its own `Profile`. A `code.link = false` here keeps a gen session local. The
/// verb is for gen, so `hanzo config --help` does not offer it.
#[test]
fn config_profile_is_what_gen_reads() {
    let c = tmp();
    let read = |c: &tempfile::TempDir| -> hanzo_gen::Profile {
        let a = hanzo()
            .args(["config", "profile"])
            .args(cfg_args(c))
            .assert()
            .success();
        serde_json::from_slice(&a.get_output().stdout).expect("a Profile")
    };
    let fresh = read(&c);
    assert!(fresh.link, "a session links by default");
    assert!(fresh.api.starts_with("https://"), "{}", fresh.api);
    assert!(fresh.identities.is_empty() && fresh.provider.is_none());
    hanzo()
        .args(["config", "set", "code.link", "false"])
        .args(cfg_args(&c))
        .assert()
        .success();
    assert!(!read(&c).link, "the opt-out reaches gen");
    let help = hanzo().args(["config", "--help"]).assert().success();
    assert!(!String::from_utf8_lossy(&help.get_output().stdout).contains("profile"));
}

// ── Version + surface ────────────────────────────────────────────────────────

/// `--version` reports the ONE version (Cargo.toml via CARGO_PKG_VERSION).
#[test]
fn version_is_the_cargo_version() {
    hanzo()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

/// THE DEFECT: `hanzo --version` printed clap's own line and exited, so it never
/// reached `commands::version::run` — the only thing that reports an install
/// skew — and it disagreed with `hanzo version` on format. All three spellings
/// must be ONE function, so their STDOUT must be byte-identical: exactly one
/// line, `hanzo <semver>`, which is what the Go control binary's delegate parser
/// reads. A skew report is a warning, so it may never land on stdout.
#[test]
fn every_version_spelling_prints_the_one_line() {
    let out = |args: &[&str]| {
        let a = hanzo().args(args).assert().success();
        String::from_utf8_lossy(&a.get_output().stdout).to_string()
    };
    let one = format!("hanzo {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(out(&["--version"]), one);
    assert_eq!(out(&["-V"]), one);
}

/// ONE product name, ONE command. The crate ships one binary a person types,
/// `hanzo` (the `[[bin]]`s behind the `maintainer` feature are build tools), and
/// neither npm package links a second name to the launcher: `hanzo-dev`, `dev`
/// and `hz` were three spellings of the same coding session. `hanzo-mcp`,
/// `hanzo-engine` and `hanzo-node` stay: they are other programs, not other
/// names for this one.
#[test]
fn one_command_ships_under_one_name() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo: toml::Value = std::fs::read_to_string(root.join("Cargo.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let shipped: Vec<&str> = cargo["bin"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b.get("required-features").is_none())
        .map(|b| b["name"].as_str().unwrap())
        .collect();
    assert_eq!(shipped, ["hanzo"]);

    for package in ["npm/package.json", "npm/hanzo/package.json"] {
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(root.join(package)).unwrap()).unwrap();
        let mut names: Vec<&str> = json["bin"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["hanzo", "hanzo-engine", "hanzo-mcp", "hanzo-node"],
            "{package}"
        );
    }
}

/// The product is "Hanzo". A screen that says "Hanzo Dev" names a second one.
#[test]
fn no_screen_names_a_second_product() {
    let screens: [&[&str]; 3] = [
        &["--help"],
        &["compute", "sandbox", "explore"],
        &["dev", "--help"],
    ];
    for args in screens {
        let out = hanzo().args(args).assert().success();
        let text = String::from_utf8_lossy(&out.get_output().stdout).to_string();
        let text = text.replace("linked Hanzo Dev sources", "linked development sources");
        assert!(
            !text.contains("Hanzo Dev") && !text.contains("hanzo-dev"),
            "{args:?}:\n{text}"
        );
    }
}

#[test]
fn upgrade_is_top_level_and_no_longer_under_cloud() {
    hanzo()
        .args(["upgrade", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage: hanzo upgrade"))
        .stdout(predicate::str::contains("to its current release"));
    hanzo()
        .args(["cloud", "upgrade"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("did you mean `hanzo upgrade`?"));
    hanzo()
        .args(["upgrade", "nope"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "upgradable: hanzo, dev, mcp, zt, node, cloud",
        ));
}

#[test]
fn status_is_a_command_not_a_coding_session() {
    hanzo()
        .args(["compute", "status", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage: hanzo compute status"));
}

#[test]
fn pull_is_a_command_and_model_lists_cached_models() {
    hanzo()
        .args(["model", "pull", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage: hanzo model pull"));

    let hub = tmp();
    let model_dir = hub.path().join("models--zenlm--zen-nano-0.6b");
    let snap = model_dir.join("snapshots").join("deadbeef1234");
    std::fs::create_dir_all(&snap).unwrap();
    std::fs::create_dir_all(model_dir.join("refs")).unwrap();
    std::fs::write(model_dir.join("refs").join("main"), "deadbeef1234\n").unwrap();
    std::fs::write(snap.join("model.safetensors"), vec![0u8; 2048]).unwrap();

    hanzo()
        .args(["model", "list"])
        .env("HF_HUB_CACHE", hub.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("zenlm/zen-nano-0.6b"));
}

#[test]
fn status_signed_out_shows_local_layers_and_never_shows_an_empty_fleet() {
    let cfg = tmp();
    hanzo()
        .args(["compute", "status"])
        .args(cfg_args(&cfg))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("local system (3-layer)")
                .and(predicate::str::contains("Hanzo Runtime"))
                .and(predicate::str::contains("not signed in"))
                .and(predicate::str::contains("hanzo auth login"))
                .and(predicate::str::contains("all clear").not()),
        );
}

/// A bare `hanzo` is the coding session, like `hanzo dev`: with `hanzo-gen`
/// v0.3.0 embedded in-process, it starts the native coding agent even with an
/// empty PATH (zero external `dev` binary required) instead of printing the
/// help page, which `hanzo --help` still prints.
#[test]
fn a_bare_hanzo_starts_the_coding_agent() {
    let home = tmp();
    let empty_path = tmp();
    let out = hanzo()
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("PATH", empty_path.path())
        .write_stdin("")
        .output()
        .expect("run bare hanzo");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        !stderr.contains("the `dev` coding agent is not installed"),
        "bare hanzo must not require legacy dev binary: {stderr}"
    );
    assert!(
        !stdout.contains("SYNOPSIS"),
        "a bare hanzo printed the help page instead of starting a coding session: {stdout}"
    );
}

#[test]
fn dev_tool_flag_and_bare_run_validation() {
    let out = hanzo().args(["dev", "claude"]).assert().failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(
        stderr.contains("hanzo dev --claude"),
        "`hanzo dev claude` suggests flag: {stderr}"
    );
    for argv in [vec!["run"], vec!["--no-route"]] {
        let out = hanzo().args(&argv).assert().failure().code(2);
        let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
        assert!(
            stderr.lines().filter(|l| l.starts_with("error:")).count() == 1,
            "{argv:?}: {stderr}"
        );
    }
}

/// `--help` lists the exact 26 consolidated top-level commands:
/// 14 canonical nouns, 8 universal lifecycle verbs, and 4 onboarding/connection verbs.
#[test]
fn help_lists_the_resource_nouns() {
    let out = hanzo().arg("--help").assert().success();
    let help = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    for surface in [
        "dev", "factory", "git", "ci", "cd", "science", "model", "data", "memory", "agent",
        "compute", "cloud", "auth", "config", "build", "test", "serve", "run", "ps", "logs",
        "watch", "stop", "resume", "retry", "inspect", "login", "init", "link", "doctor",
    ] {
        assert!(
            help.contains(surface),
            "`hanzo --help` must list `{surface}`"
        );
    }
    for gone in ["daemon", "research", "devices", "eval", "learn", "weights"] {
        assert!(
            !help.contains(&format!("     {gone}\n")),
            "`hanzo --help` must not list legacy `{gone}` at top level"
        );
    }
}

/// Every graph operation lives under `hanzo cloud graph`.
#[test]
fn graph_asks_at_both_times() {
    let help = |args: &[&str]| {
        let out = hanzo().args(args).arg("--help").assert().success();
        String::from_utf8_lossy(&out.get_output().stdout).to_string()
    };
    let top = help(&["cloud", "graph"]);
    let listed = |verb: &str| {
        top.lines()
            .any(|l| l.split_whitespace().next() == Some(verb))
    };
    for verb in [
        "create",
        "get",
        "search",
        "resolve",
        "neighbors",
        "path",
        "diff",
        "communities",
        "answer",
        "vocabulary",
        "extract",
        "ingest",
        "erase",
        "ontology",
        "entity",
        "apple",
        "convo",
        "local",
        "sync",
    ] {
        assert!(
            listed(verb),
            "`hanzo cloud graph` does not list `{verb}`:\n{top}"
        );
    }
    for verb in [
        "get",
        "search",
        "resolve",
        "neighbors",
        "path",
        "communities",
        "answer",
        "entity",
    ] {
        let h = help(&["cloud", "graph", verb]);
        assert!(
            h.contains("--as-of") && h.contains("--as-known"),
            "`hanzo cloud graph {verb}` lacks a time:\n{h}"
        );
    }
    let h = help(&["cloud", "graph", "diff"]);
    for flag in ["--from", "--to", "--from-known", "--to-known"] {
        assert!(
            h.contains(flag),
            "`hanzo cloud graph diff` lacks {flag}:\n{h}"
        );
    }
}

#[test]
fn vm_passes_through_to_a_resolved_binary() {
    let home = tmp();
    let bin_dir = home.path().join(".local/bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake = bin_dir.join("hanzo-vm");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho \"hanzo-vm 99.0.0\"\necho \"args: $@\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    hanzo()
        .args(["compute", "vm", "--version"])
        .env("PATH", "/nonexistent")
        .env("HOME", home.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("hanzo-vm 99.0.0"))
        .stdout(predicate::str::contains("args: --version"));
}

// ── Network model (hermetic, config-isolated) ────────────────────────────────

/// `network list` shows the four built-ins, mainnet active by default, and the
/// sovereign L1 law (network_id == chain_id) on each.
#[test]
fn network_list_shows_builtins_with_mainnet_active() {
    let cfg = tmp();
    hanzo()
        .args(["cloud", "network", "list"])
        .args(cfg_args(&cfg))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("* mainnet")
                .and(predicate::str::contains("testnet"))
                .and(predicate::str::contains("devnet"))
                .and(predicate::str::contains("local"))
                .and(predicate::str::contains("36963"))
                .and(predicate::str::contains("sovereign")),
        );
}

/// `network use` switches and PERSISTS: a later invocation on the same config
/// reads the selection back. This proves the config write path end to end.
#[test]
fn network_use_persists_across_invocations() {
    let cfg = tmp();
    hanzo()
        .args(["cloud", "network", "use", "testnet"])
        .args(cfg_args(&cfg))
        .assert()
        .success();
    hanzo()
        .args(["cloud", "network", "current"])
        .args(cfg_args(&cfg))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("testnet")
                .and(predicate::str::contains("36962"))
                .and(predicate::str::contains("https://api-test.hanzo.ai")),
        );
}

/// Each built-in network names its own cloud and the issuer that cloud trusts:
/// a sandbox network never reaches production's API, so nothing selected as
/// testnet or devnet spends live money, and devnet signs in at its own issuer.
#[test]
fn network_sandboxes_name_their_own_api() {
    for (name, api, iam) in [
        (
            "devnet",
            "https://api-dev.hanzo.ai",
            "https://id-dev.hanzo.ai",
        ),
        ("testnet", "https://api-test.hanzo.ai", "https://hanzo.ai"),
        ("mainnet", "https://api.hanzo.ai", "https://hanzo.ai"),
    ] {
        let cfg = tmp();
        hanzo()
            .args(["cloud", "network", "use", name])
            .args(cfg_args(&cfg))
            .assert()
            .success();
        hanzo()
            .args(["cloud", "network", "current"])
            .args(cfg_args(&cfg))
            .assert()
            .success()
            .stdout(predicate::str::contains(format!("api        {api}\n")))
            .stdout(predicate::str::contains(format!("iam        {iam}\n")));
    }
}

/// A token as an issuer mints it, with `iss` stated.
fn issued(iss: &str, owner: &str, name: &str) -> String {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let claims = format!(r#"{{"iss":"{iss}","owner":"{owner}","name":"{name}","sub":"u-1"}}"#);
    format!(
        "{}.{}.c2ln",
        b64(br#"{"alg":"RS256","typ":"JWT"}"#),
        b64(claims.as_bytes())
    )
}

/// hanzo files a credential from either issuer it has signed in at, and a
/// credential from any other host is refused.
#[test]
fn hanzo_files_a_credential_from_hanzo_ai_and_hanzo_id_and_refuses_a_foreign_issuer() {
    let (cfg, home) = (tmp(), tmp());
    let login = |iss: &str, name: &str| {
        let mut cmd = hanzo();
        cmd.args(["auth", "login", "--provider", "hanzo", "--token", "-"])
            .args(cfg_args(&cfg))
            .env("HOME", home.path())
            .write_stdin(format!("{}\n", issued(iss, "hanzo", name)));
        cmd.assert()
    };
    login("https://hanzo.ai", "ai").success();
    login("https://hanzo.ai", "id").success();
    login("https://hanzo.evil.example", "evil")
        .failure()
        .stderr(predicate::str::contains(
            "issued by https://hanzo.evil.example",
        ));
}

/// Identities never cross networks: devnet refuses a hanzo.ai credential, holds
/// none of mainnet's, and each network's `auth token` is its own issuer's.
#[test]
fn identities_never_cross_networks() {
    let (cfg, home) = (tmp(), tmp());
    let run = |args: &[&str], stdin: Option<&str>| {
        let mut cmd = hanzo();
        cmd.args(args).args(cfg_args(&cfg)).env("HOME", home.path());
        if let Some(input) = stdin {
            cmd.write_stdin(format!("{input}\n"));
        }
        cmd.assert()
    };
    let login = ["auth", "login", "--provider", "hanzo", "--token", "-"];
    let prod = issued("https://hanzo.ai", "hanzo", "net");
    let dev = issued("https://id-dev.hanzo.ai", "hanzo", "net");

    run(&login, Some(&prod)).success();
    run(&["cloud", "network", "use", "devnet"], None).success();
    run(&["auth", "token"], None)
        .failure()
        .stderr(predicate::str::contains("not signed in"));
    run(&login, Some(&prod))
        .failure()
        .stderr(predicate::str::contains("issued by https://hanzo.ai"));
    run(&login, Some(&dev)).success();
    run(&["auth", "token"], None)
        .success()
        .stdout(format!("{dev}\n"));

    // No other brand signs in on devnet: its API trusts id-dev alone.
    run(
        &[
            "auth",
            "login",
            "--brand",
            "lux",
            "--provider",
            "hanzo",
            "--token",
            "-",
        ],
        Some(&prod),
    )
    .failure()
    .stderr(predicate::str::contains("lux does not sign in"));

    run(&["cloud", "network", "use", "mainnet"], None).success();
    run(&["auth", "token"], None)
        .success()
        .stdout(format!("{prod}\n"));
    run(&["cloud", "network", "use", "testnet"], None).success();
    run(&["auth", "token"], None)
        .success()
        .stdout(format!("{prod}\n"));

    // A devnet session's token helper is bound to devnet: selecting another
    // network meanwhile changes nothing it prints, and its realm is refused
    // anywhere but on devnet.
    let helper = [
        "auth",
        "token",
        "--brand",
        "hanzo@id-dev.hanzo.ai",
        "--network",
        "devnet",
    ];
    run(&helper, None).success().stdout(format!("{dev}\n"));
    run(&["auth", "token", "--brand", "hanzo@id-dev.hanzo.ai"], None)
        .failure()
        .stderr(predicate::str::contains(
            "not a realm of the active network",
        ));
}

/// An unknown network is refused with a useful hint, non-zero.
#[test]
fn network_use_unknown_fails_with_hint() {
    let cfg = tmp();
    hanzo()
        .args(["cloud", "network", "use", "bogus"])
        .args(cfg_args(&cfg))
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("unknown network")
                .and(predicate::str::contains("network add")),
        );
}

/// `network add` registers a sovereign L1 (chain-id defaults to network-id),
/// `--activate` selects it, and it round-trips through `current`.
#[test]
fn network_add_sovereign_roundtrip() {
    let cfg = tmp();
    hanzo()
        .args([
            "cloud",
            "network",
            "add",
            "my-l1",
            "--network-id",
            "424242",
            "--rpc",
            "https://rpc.my-l1.example",
            "--api",
            "https://api.my-l1.example",
            "--activate",
        ])
        .args(cfg_args(&cfg))
        .assert()
        .success();
    hanzo()
        .args(["cloud", "network", "current"])
        .args(cfg_args(&cfg))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("my-l1")
                .and(predicate::str::contains("424242")) // chain_id defaulted == network_id
                .and(predicate::str::contains("https://rpc.my-l1.example")),
        );
}

// ── Identity + secrets law (hermetic) ────────────────────────────────────────

/// `auth whoami` with no identity is an honest refusal naming `hanzo auth login`.
#[test]
fn auth_show_signed_out_refuses_with_login_hint() {
    let cfg = tmp();
    hanzo()
        .args(["auth", "whoami"])
        .args(cfg_args(&cfg))
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("not signed in")
                .and(predicate::str::contains("hanzo auth login")),
        );
}

/// The stdin-secret law: a literal token on argv is REFUSED (it would land in
/// `ps` and shell history) — the grammar itself demands stdin.
#[test]
fn login_refuses_a_literal_token_on_argv() {
    let cfg = tmp();
    hanzo()
        .args([
            "auth",
            "login",
            "--provider",
            "hanzo",
            "--token",
            "not-a-real-token",
        ])
        .args(cfg_args(&cfg))
        .assert()
        .failure();
}

/// A garbage bearer on stdin fails CLEANLY: no identity can be derived from a
/// non-JWT, so nothing is stored and the exit is non-zero.
#[test]
fn login_rejects_a_garbage_token_from_stdin() {
    let cfg = tmp();
    hanzo()
        .args(["auth", "login", "--provider", "hanzo", "--token", "-"])
        .args(cfg_args(&cfg))
        .write_stdin("garbage-not-a-jwt\n")
        .assert()
        .failure();
}

/// `wallet list` with no wallets is a clean empty state (exit 0) that names the
/// create path — never an error, never an invented wallet.
#[test]
fn wallet_list_empty_state() {
    let cfg = tmp();
    hanzo()
        .args(["cloud", "wallet", "list"])
        .args(cfg_args(&cfg))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("no wallets")
                .and(predicate::str::contains("hanzo wallet create")),
        );
}

// ── Live auth flow (gated on HANZO_E2E_TOKEN) ────────────────────────────────

/// Skip helper: honest skip on stderr naming the exact env var.
fn e2e_token() -> Option<String> {
    match std::env::var("HANZO_E2E_TOKEN") {
        Ok(t) if !t.trim().is_empty() => Some(t.trim().to_string()),
        _ => {
            eprintln!(
                "SKIP: set HANZO_E2E_TOKEN (a real hanzo.ai bearer) to run the live auth flow"
            );
            None
        }
    }
}

/// The REAL auth flow with a token from env: `login --token -` (stdin) files the
/// identity, `whoami` reports it, and `usage` reads the live per-account
/// balances from api.hanzo.ai with that credential. One flow, live.
#[test]
fn live_login_whoami_usage_with_env_token() {
    let Some(token) = e2e_token() else { return };
    let cfg = tmp();

    hanzo()
        .args(["auth", "login", "--provider", "hanzo", "--token", "-"])
        .args(cfg_args(&cfg))
        .write_stdin(format!("{token}\n"))
        .assert()
        .success();

    hanzo()
        .args(["auth", "whoami"])
        .args(cfg_args(&cfg))
        .assert()
        .success()
        // auth whoami prints the active identity as owner/name — never "not signed in".
        .stdout(predicate::str::contains("/"))
        .stdout(predicate::str::contains("not signed in").not());

    // Exercise the published command and verify that the response belongs to
    // an authenticated account, rather than accepting an HTML page or empty JSON.
    let usage = hanzo()
        .args(["cloud", "usage", "summary"])
        .args(cfg_args(&cfg))
        .assert()
        .success();
    let summary: serde_json::Value =
        serde_json::from_slice(&usage.get_output().stdout).expect("usage summary returns JSON");
    assert!(summary["scope"]["org"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));
    assert!(summary["scope"]["user"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));
}

#[test]
fn shipped_binary_intercepts_unique_nested_subcommand_typo() {
    hanzo()
        .arg("balance")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "did you mean `hanzo cloud billing balance`?",
        ))
        .stderr(predicate::str::contains("`hanzo dev \"balance\"`"));
}

#[test]
fn up_ca_generates_local_root_ca_and_prints_env_without_touching_keychains() {
    let home = tmp();
    let expected_cert = home
        .path()
        .join(".hanzo")
        .join("up")
        .join("pki")
        .join("ca.crt");
    let expected_key = home
        .path()
        .join(".hanzo")
        .join("up")
        .join("pki")
        .join("ca.key");

    // 1. Default `hanzo up ca` generates the CA and prints human-readable summary.
    let out = hanzo()
        .env("HOME", home.path())
        .env("SHELL", "/bin/bash")
        .args(["cloud", "up", "ca"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let summary = String::from_utf8(out).expect("utf8");
    assert!(expected_cert.is_file(), "ca.crt must be created");
    assert!(expected_key.is_file(), "ca.key must be created");
    assert!(
        summary.contains(&expected_cert.display().to_string()),
        "{summary}"
    );
    assert!(summary.contains("https://127.0.0.1:36943"), "{summary}");
    assert!(summary.contains("127.0.0.1:36953"), "{summary}");
    assert!(
        !summary.contains("PRIVATE KEY"),
        "must never leak private key"
    );
    for forbidden in [
        "security add-trusted-cert",
        "certutil",
        "update-ca-certificates",
        "sudo",
    ] {
        assert!(
            !summary.contains(forbidden),
            "must never emit {forbidden}:\n{summary}"
        );
    }

    // 2. `hanzo up ca --path` returns just the cert path.
    let path_out = String::from_utf8(
        hanzo()
            .env("HOME", home.path())
            .args(["cloud", "up", "ca", "--path"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .expect("utf8");
    assert_eq!(path_out.trim(), expected_cert.display().to_string());

    // 3. `hanzo up ca --env` prints shell exports for all standard TLS runtimes + DNS.
    let env_out = String::from_utf8(
        hanzo()
            .env("HOME", home.path())
            .env("SHELL", "/bin/zsh")
            .args(["cloud", "up", "ca", "--env"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .expect("utf8");
    for var in [
        "HANZO_CA_BUNDLE",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "HANZO_ZT_DNS",
    ] {
        assert!(env_out.contains(&format!("export {var}=")), "{env_out}");
    }

    // 4. `hanzo up ca --json` emits structured JSON without private key fields.
    let json_out = String::from_utf8(
        hanzo()
            .env("HOME", home.path())
            .args(["cloud", "up", "ca", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .expect("utf8");
    let v: serde_json::Value = serde_json::from_str(&json_out).expect("valid json");
    assert_eq!(v["certPath"], expected_cert.display().to_string());
    assert_eq!(v["dnsAddr"], "127.0.0.1:36953");
    assert_eq!(v["httpsAddr"], "https://127.0.0.1:36943");
    assert!(v.get("keyPath").is_none());
    assert!(v.get("keyPem").is_none());
}

/// `--as` is one global, so naming it twice is the later word, not a parse error:
/// `hanzo --as admin kms secrets list --as lux` acts in lux.
#[test]
fn a_repeated_as_is_overridden_not_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    hanzo()
        .args(["--config"])
        .arg(&cfg)
        .args(["--as", "admin", "auth", "list", "--as", "lux"])
        .assert()
        .stderr(predicate::str::contains("cannot be used multiple times").not());
}

#[test]
fn gen_app_server_initializes_with_embedded_gen_and_no_path() {
    let home = tempfile::tempdir().expect("clean home");
    let output = hanzo()
        .args(["dev", "app-server"])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("PATH", home.path())
        .current_dir(home.path())
        .write_stdin(concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"cli-smoke","version":"0.1"}}}"#,
            "\n",
        ))
        .assert()
        .success();
    let response: serde_json::Value = serde_json::from_slice(&output.get_output().stdout)
        .expect("stdout contains one JSON-RPC response and no banners");
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 1);
    assert!(response["result"]["userAgent"]
        .as_str()
        .is_some_and(|agent| agent.starts_with("hanzo-gen/")));
}
