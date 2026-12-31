//! `hanzo auth`, against the shipped `hanzo` binary: which identity a sign-in
//! files and activates, what `list` shows, and how `logout` ends the browser's
//! session. Config and credentials sit under a throwaway `HOME`, so nothing
//! touches the machine this suite runs on. Nothing here dials hanzo.ai except
//! the seeding logins, which give up on userinfo after its own two seconds.

#![cfg(unix)]

use std::path::Path;
use std::time::Duration;

const HANZO: &str = env!("CARGO_BIN_EXE_hanzo");

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("hanzo-auth-")
            .tempdir()
            .expect("create isolated TempDir");
        std::fs::create_dir_all(dir.path().join(".hanzo")).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

fn hanzo(home: &Home) -> assert_cmd::Command {
    let mut cmd = assert_cmd::Command::new(HANZO);
    cmd.env("HOME", home.path());
    cmd.env("HANZO_HOME", home.path().join(".hanzo"));
    cmd.env_remove("HANZO_DATA_DIR");
    cmd.env_remove("XDG_CONFIG_HOME");
    cmd.env_remove("XDG_DATA_HOME");
    cmd.env("NO_COLOR", "1");
    cmd.env("HANZO_NO_ANIMATION", "1");
    cmd.env("HANZO_HERMETIC_TEST", "1");
    cmd.env("HANZO_TELEMETRY", "0");
    cmd.env("HTTPS_PROXY", "http://127.0.0.1:1");
    cmd.env("https_proxy", "http://127.0.0.1:1");
    cmd.timeout(Duration::from_secs(20));
    cmd
}

/// A token as IAM mints it through `<owner>-cli`: `azp` names that client.
fn jwt(owner: &str, name: &str, email: Option<&str>) -> String {
    let email = email
        .map(|e| format!(r#","email":"{e}""#))
        .unwrap_or_default();
    let claims =
        format!(r#"{{"owner":"{owner}","name":"{name}","sub":"u-1","azp":"{owner}-cli"{email}}}"#);
    format!(
        "{}.{}.c2ln",
        b64url(br#"{"alg":"none","typ":"JWT"}"#),
        b64url(claims.as_bytes())
    )
}

fn b64url(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    let rest = &data[i..];
    if rest.len() == 1 {
        let n = (rest[0] as u32) << 16;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
    } else if rest.len() == 2 {
        let n = ((rest[0] as u32) << 16) | ((rest[1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn sign_in(home: &Home, token: &str) {
    hanzo(home)
        .args(["auth", "login", "--provider", "hanzo", "--token", "-"])
        .write_stdin(format!("{token}\n"))
        .assert()
        .success()
        .stdout(predicates::str::contains("Signed in"));
}

fn listed(home: &Home) -> String {
    let out = hanzo(home).args(["auth", "list"]).output().unwrap();
    assert!(
        out.status.success(),
        "auth list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// `auth list` names each identity as `login` reports it and `use` takes it,
/// with the address its token claims, and marks the active one.
#[test]
fn the_listing_names_each_identity_by_owner_name_and_address() {
    let home = Home::new();
    sign_in(&home, &jwt("hanzo", "z", Some("z@hanzo.ai")));
    sign_in(&home, &jwt("hanzo", "grundy", Some("grundy@example.com")));
    let list = listed(&home);
    assert!(
        list.contains("* hanzo/grundy  grundy@example.com"),
        "{list}"
    );
    assert!(list.contains("  hanzo/z  z@hanzo.ai"), "{list}");

    hanzo(&home)
        .args(["auth", "switch", "hanzo/z"])
        .assert()
        .success();
    let list = listed(&home);
    assert!(list.contains("* hanzo/z  z@hanzo.ai"), "{list}");
}

/// `--account` picks a Hanzo account in the browser and `--ttl` says how long that
/// sign-in lasts; a token handed over already has both, so they never combine.
#[test]
fn an_account_or_a_length_never_rides_a_handed_token() {
    let home = Home::new();
    for args in [
        vec!["auth", "login", "--token", "-", "--account", "hanzo/z"],
        vec!["auth", "login", "--token", "-", "--account", "z@hanzo.ai"],
        vec!["auth", "login", "--token", "-", "--ttl", "8h"],
    ] {
        let out = hanzo(&home)
            .args(&args)
            .write_stdin("x\n")
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?} was accepted");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("cannot be used with"),
            "{args:?}"
        );
    }
    let out = hanzo(&home)
        .args([
            "auth",
            "login",
            "--provider",
            "openai",
            "--account",
            "hanzo/z",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("picks a Hanzo account"));
    let out = hanzo(&home)
        .args(["auth", "login", "--provider", "openai", "--ttl", "8h"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("how long a Hanzo sign-in lasts"));
}

/// With no browser to open, `logout` still ends the session at the server and
/// prints the end-session link for the browser that holds hanzo.ai's cookie:
/// the CLI's own client, and no id token written into a URL.
#[test]
fn logout_without_a_browser_prints_the_end_session_link() {
    let home = Home::new();
    sign_in(&home, &jwt("hanzo", "z", Some("z@hanzo.ai")));
    let out = hanzo(&home)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .args(["auth", "logout"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Signed out of hanzo as hanzo/z"),
        "{stdout}"
    );
    assert!(
        stdout.contains("To sign out of hanzo.ai in a browser too, open:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("https://hanzo.ai/v1/iam/oauth/logout?client_id=hanzo-cli"),
        "{stdout}"
    );
    assert!(!stdout.contains("id_token_hint"), "{stdout}");
}

/// `--as admin` files the admin identity as admin's active one, beside the
/// default, which stays the default, and `--as admin` then speaks as it. A token from another org is
/// refused and filed nowhere, and `auth whoami` under an org with no identity
/// held says so instead of naming the default.
#[test]
fn as_an_org_files_its_identity_beside_the_default_and_speaks_as_it() {
    let home = Home::new();
    sign_in(&home, &jwt("hanzo", "z", Some("z@hanzo.ai")));
    let as_admin = |token: String| {
        hanzo(&home)
            .args([
                "--as",
                "admin",
                "auth",
                "login",
                "--provider",
                "hanzo",
                "--token",
                "-",
            ])
            .write_stdin(format!("{token}\n"))
            .assert()
    };

    let refused = hanzo(&home)
        .args(["--as", "admin", "auth", "whoami"])
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    assert!(err.contains("no hanzo identity in admin"), "{err}");
    assert!(err.contains("without --as you are hanzo/z"), "{err}");

    let wrong = as_admin(jwt("hanzo", "x", None)).failure();
    let err = String::from_utf8_lossy(&wrong.get_output().stderr).into_owned();
    assert!(
        err.contains("IAM returned hanzo/x, which is not in admin"),
        "{err}"
    );
    assert!(
        !listed(&home).contains("hanzo/x"),
        "a token from another org was filed"
    );

    let added = as_admin(jwt("admin", "z", Some("z@hanzo.ai"))).success();
    let out = String::from_utf8_lossy(&added.get_output().stdout).into_owned();
    assert!(out.contains("active: hanzo/z (unchanged)"), "{out}");
    assert!(
        out.contains("`hanzo --as admin …` speaks as admin/z"),
        "{out}"
    );
    let list = listed(&home);
    assert!(
        list.contains("* hanzo/z") && list.contains("+ admin/z"),
        "{list}"
    );

    // `auth whoami` reads userinfo after naming the identity; the stand-in token is
    // refused there, so only the identity line is asserted.
    let shown = hanzo(&home)
        .args(["--as", "admin", "auth", "whoami"])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&shown.stdout);
    assert!(out.contains("identity: admin/z"), "{out}");
    let shown = hanzo(&home).args(["auth", "whoami"]).output().unwrap();
    let out = String::from_utf8_lossy(&shown.stdout);
    assert!(out.contains("identity: hanzo/z"), "{out}");
}

/// Under `--as <org>`, `auth logout` and `auth token` act on the identity held
/// in that org, and refuse when there is none rather than act on the default.
#[test]
fn as_an_org_signs_out_and_hands_out_only_its_own_identity() {
    let home = Home::new();
    sign_in(&home, &jwt("hanzo", "z", Some("z@hanzo.ai")));
    let run = |args: &[&str]| hanzo(&home).args(args).output().unwrap();

    for refused in [
        run(&["--as", "admin", "auth", "logout"]),
        run(&["--as", "admin", "auth", "token"]),
    ] {
        assert!(!refused.status.success());
        assert!(
            refused.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&refused.stdout)
        );
        let err = String::from_utf8_lossy(&refused.stderr);
        assert!(err.contains("no hanzo identity in admin"), "{err}");
    }
    assert!(
        listed(&home).contains("* hanzo/z"),
        "the default was signed out"
    );

    let admin = jwt("admin", "z", None);
    hanzo(&home)
        .args([
            "--as",
            "admin",
            "auth",
            "login",
            "--provider",
            "hanzo",
            "--token",
            "-",
        ])
        .write_stdin(format!("{admin}\n"))
        .assert()
        .success();
    let token = run(&["--as", "admin", "auth", "token"]);
    assert_eq!(String::from_utf8_lossy(&token.stdout).trim(), admin);
    let out = run(&["--as", "admin", "auth", "logout"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Signed out of hanzo as admin/z"));
    let list = listed(&home);
    assert!(
        list.contains("* hanzo/z") && !list.contains("admin/z"),
        "{list}"
    );
}

/// Each org has its own active identity. `hanzo --as hanzo auth login` among
/// four hanzo identities and a default in admin made `--as hanzo` refuse ("none
/// is active"), and `auth switch admin/z` cleared hanzo's choice the same way.
#[test]
fn each_org_keeps_its_own_active_identity() {
    let home = Home::new();
    for name in ["a", "b", "c"] {
        sign_in(&home, &jwt("hanzo", name, None));
    }
    sign_in(&home, &jwt("admin", "z", None));
    let run = |args: &[&str]| hanzo(&home).args(args).output().unwrap();
    let token = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // A fresh `--as hanzo` sign-in is hanzo's active identity at once.
    let z = jwt("hanzo", "z", None);
    let added = hanzo(&home)
        .args([
            "--as",
            "hanzo",
            "auth",
            "login",
            "--provider",
            "hanzo",
            "--token",
            "-",
        ])
        .write_stdin(format!("{z}\n"))
        .assert()
        .success();
    let out = String::from_utf8_lossy(&added.get_output().stdout).into_owned();
    assert!(
        out.contains("`hanzo --as hanzo …` speaks as hanzo/z"),
        "{out}"
    );
    assert_eq!(token(&["--as", "hanzo", "auth", "token"]), z);
    assert_eq!(
        token(&["auth", "token"]),
        jwt("admin", "z", None),
        "the default stayed"
    );
    let list = listed(&home);
    assert!(
        list.contains("* admin/z") && list.contains("+ hanzo/z"),
        "{list}"
    );

    // `use` in one org moves the default and that org's choice, and no other's.
    hanzo(&home)
        .args(["auth", "switch", "hanzo/b"])
        .assert()
        .success();
    assert_eq!(token(&["auth", "token"]), jwt("hanzo", "b", None));
    hanzo(&home)
        .args(["auth", "switch", "admin/z"])
        .assert()
        .success();
    assert_eq!(token(&["auth", "token"]), jwt("admin", "z", None));
    assert_eq!(
        token(&["--as", "hanzo", "auth", "token"]),
        jwt("hanzo", "b", None),
        "hanzo kept its choice"
    );
    assert_eq!(
        token(&["--as", "admin", "auth", "token"]),
        jwt("admin", "z", None)
    );

    // Signing out hanzo's active identity leaves hanzo with none, not a survivor.
    assert!(run(&["--as", "hanzo", "auth", "logout"]).status.success());
    let refused = run(&["--as", "hanzo", "auth", "token"]);
    assert!(!refused.status.success() && refused.stdout.is_empty());
    assert_eq!(token(&["auth", "token"]), jwt("admin", "z", None));
}

#[test]
fn switch_persists_org_context_for_subsequent_commands_without_as_flag() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    let home = Home::new();
    sign_in(&home, &jwt("hanzo", "james", Some("james@hanzo.ai")));

    // Top-level `hanzo auth switch carbon-district` persists default_org in config.toml.
    let switched = hanzo(&home)
        .args(["auth", "switch", "carbon-district"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&switched.get_output().stdout).into_owned();
    assert!(
        out.contains("hanzo/james acting as org carbon-district"),
        "{out}"
    );

    let cfg_get = hanzo(&home)
        .args(["config", "get", "default_org"])
        .assert()
        .success();
    assert_eq!(
        String::from_utf8_lossy(&cfg_get.get_output().stdout).trim(),
        "carbon-district"
    );

    // `hanzo auth list` and `hanzo auth whoami` surface the saved context org.
    let list = listed(&home);
    assert!(
        list.contains("* hanzo/james")
            && list.contains(
                "context org: carbon-district (saved; `hanzo auth switch --clear-org` to reset)"
            ),
        "{list}"
    );
    let shown = hanzo(&home).args(["auth", "whoami"]).output().unwrap();
    let shown_out = String::from_utf8_lossy(&shown.stdout);
    assert!(shown_out.contains("identity: hanzo/james"), "{shown_out}");
    assert!(
        shown_out.contains(
            "context org: carbon-district (saved; `hanzo auth switch --clear-org` to reset)"
        ),
        "{shown_out}"
    );

    // Verify a subsequent Cloud API call (WITHOUT `--as`!) sends `x-org-id: carbon-district`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel::<Vec<String>>();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                headers.push(line.trim().to_ascii_lowercase());
            }
            let _ = tx.send(headers);
            let body = r#"{"balance":0}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });

    hanzo(&home)
        .args([
            "cloud",
            "network",
            "add",
            "ctx-net",
            "--network-id",
            "1337",
            "--rpc",
            "http://rpc.ctx.invalid",
            "--api",
            "http://api.ctx.invalid",
            "--iam",
            "https://hanzo.ai",
            "--activate",
        ])
        .assert()
        .success();

    hanzo(&home)
        .args(["cloud", "billing", "balance"])
        .env("HTTP_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .assert()
        .success();

    let headers = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        headers.iter().any(|h| h == "x-org-id: carbon-district"),
        "expected x-org-id: carbon-district in headers: {headers:?}"
    );

    // `hanzo auth switch hanzo/james --org acme` sets both; `hanzo auth switch hanzo/james` resets.
    hanzo(&home)
        .args(["auth", "switch", "hanzo/james", "--org", "acme"])
        .assert()
        .success();
    let cfg_get = hanzo(&home)
        .args(["config", "get", "default_org"])
        .assert()
        .success();
    assert_eq!(
        String::from_utf8_lossy(&cfg_get.get_output().stdout).trim(),
        "acme"
    );

    hanzo(&home)
        .args(["auth", "switch", "hanzo/james"])
        .assert()
        .success();
    let cleared_get = hanzo(&home)
        .args(["config", "get", "default_org"])
        .assert()
        .success();
    assert_eq!(
        String::from_utf8_lossy(&cleared_get.get_output().stdout).trim(),
        "null"
    );

    // `hanzo auth switch --org carbon-district` then `hanzo auth switch --clear-org` clears X-Org-Id.
    hanzo(&home)
        .args(["auth", "switch", "--org", "carbon-district"])
        .assert()
        .success();
    hanzo(&home)
        .args(["auth", "switch", "--clear-org"])
        .assert()
        .success();

    hanzo(&home)
        .args(["cloud", "billing", "balance"])
        .env("HTTP_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .assert()
        .success();

    let headers = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        !headers.iter().any(|h| h.starts_with("x-org-id:")),
        "expected no x-org-id after --clear-org, got: {headers:?}"
    );
}

/// Regression for #207: under `HANZO_HERMETIC_TEST=1`, `auth login --token -`,
/// `auth whoami`, and `auth logout` must never dial the network (no auto-link, no
/// userinfo fetch, no token revocation, no OIDC discovery fetch).
#[test]
fn hermetic_auth_lifecycle_opens_zero_network_connections() {
    let canary = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let canary_addr = canary.local_addr().unwrap();
    canary.set_nonblocking(true).unwrap();
    let proxy = format!("http://{canary_addr}");

    let home = Home::new();
    let tok = jwt("hanzo", "james", Some("james@hanzo.ai"));

    let login = hanzo(&home)
        .env("HTTP_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["auth", "login", "--provider", "hanzo", "--token", "-"])
        .write_stdin(format!("{tok}\n"))
        .output()
        .unwrap();
    assert!(
        login.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&login.stderr)
    );
    let login_err = String::from_utf8_lossy(&login.stderr);
    assert!(
        !login_err.contains("was not added to your devices"),
        "auto-link must not run in hermetic test mode: {login_err}"
    );

    let show = hanzo(&home)
        .env("HTTP_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["auth", "whoami"])
        .output()
        .unwrap();
    assert!(
        show.status.success(),
        "auth whoami failed: {}",
        String::from_utf8_lossy(&show.stderr)
    );

    let logout = hanzo(&home)
        .env("HTTP_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .args(["auth", "logout"])
        .output()
        .unwrap();
    assert!(
        logout.status.success(),
        "auth logout failed: {}",
        String::from_utf8_lossy(&logout.stderr)
    );

    assert!(
        matches!(canary.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "auth lifecycle dialed the network through proxy {proxy}"
    );
}

#[test]
fn git_credential_helper_filters_hosts_and_reports_unsigned_cleanly() {
    let home = Home::new();

    // Not signed in on factory.hanzo.ai -> empty stdout, exact stderr, exit 1
    let unsigned = hanzo(&home)
        .args(["auth", "git-credential", "get"])
        .write_stdin("protocol=https\nhost=factory.hanzo.ai\n\n")
        .output()
        .unwrap();
    assert!(!unsigned.status.success());
    assert!(unsigned.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unsigned.stderr)
        .contains(r#"not signed in: run "hanzo auth login""#));

    // Not signed in on unrelated host -> empty stdout, empty stderr, exit 0
    let other = hanzo(&home)
        .args(["auth", "git-credential", "get"])
        .write_stdin("protocol=https\nhost=github.com\n\n")
        .output()
        .unwrap();
    assert!(other.status.success());
    assert!(other.stdout.is_empty());
    assert!(other.stderr.is_empty());

    // Signed in -> answers factory.hanzo.ai and git.hanzo.ai, ignores others, no-ops store/erase
    let tok = jwt("hanzo", "z", Some("z@hanzo.ai"));
    sign_in(&home, &tok);

    for host in ["factory.hanzo.ai", "git.hanzo.ai"] {
        let out = hanzo(&home)
            .args(["auth", "git-credential", "get"])
            .write_stdin(format!("protocol=https\nhost={host}\n\n"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{host}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(stdout, format!("username=z\npassword={tok}\n"));
    }

    let gh = hanzo(&home)
        .args(["auth", "git-credential", "get"])
        .write_stdin("protocol=https\nhost=github.com\n\n")
        .output()
        .unwrap();
    assert!(gh.status.success());
    assert!(gh.stdout.is_empty());

    for op in ["store", "erase"] {
        let out = hanzo(&home)
            .args(["auth", "git-credential", op])
            .write_stdin("protocol=https\nhost=factory.hanzo.ai\nusername=z\npassword=secret\n\n")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(out.stdout.is_empty());
    }
}
