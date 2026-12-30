//! The names the Factory answers to, and the key it proves itself with.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

use super::{known_host_field_matches, normalize_known_host, KnownHostsDb};

/// The Factory's names on Hanzo ZT: one server, reached through the one tunnel.
pub(crate) const ZT_NAMES: [&str; 6] = [
    "git.zt",
    "factory.zt",
    "git.hanzo.zt",
    "factory.hanzo.zt",
    "git-ssh.hanzo.zt",
    "ssh.hanzo.zt",
];

/// The Factory's public SSH host key,
/// `SHA256:tYn0PSnIYuH4gUBj0RhziT0D78qPusJSg+RILFC8iQU`.
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAw9mZmfVwfUmnKg5T1Rzz8huXxbGE08wGo6+Sq3qYRk";

/// Keys this CLI pinned before [`HOST_KEY`]. A rotation moves the old one here,
/// and the next `hanzo link git` replaces it where it finds it.
const FORMER_KEYS: &[&str] = &[];

pub(super) fn is_zt_name(host: &str) -> bool {
    ZT_NAMES.contains(&host.trim().to_ascii_lowercase().as_str())
}

pub(super) fn is_factory_host(host: &str) -> bool {
    is_zt_name(host)
        || matches!(
            host.trim().to_ascii_lowercase().as_str(),
            "git.hanzo.ai" | "ssh.hanzo.ai" | "factory.hanzo.ai" | "forge.hanzo.ai" | "hanzo.codes"
        )
}

/// Record the Factory's host key for the local tunnel on `port` and its `.zt`
/// names, so a first clone does not stop at an unknown host. A key this CLI
/// pinned before is replaced; any other key is the person's and stays, so one
/// that differs still refuses.
pub(crate) fn ensure_known_host(home: &Path, port: u16) -> Result<bool> {
    record(home, port, HOST_KEY, FORMER_KEYS)
}

fn record(home: &Path, port: u16, key: &str, former: &[&str]) -> Result<bool> {
    let path = home.join(".ssh").join("known_hosts");
    let existing = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let tunnel = normalize_known_host("127.0.0.1", &port.to_string());
    let ours = |host_field: &str| {
        ZT_NAMES
            .iter()
            .copied()
            .chain([tunnel.as_str()])
            .any(|name| known_host_field_matches(host_field, name))
    };
    let mut updated: String = existing
        .split_inclusive('\n')
        .map(|line| {
            let mut words = line.split_whitespace();
            let host = words.next().unwrap_or_default();
            let held = words.take(2).collect::<Vec<_>>().join(" ");
            if !host.starts_with(['#', '@']) && former.contains(&held.as_str()) && ours(host) {
                let end = if line.ends_with('\n') { "\n" } else { "" };
                format!("{host} {key}{end}")
            } else {
                line.to_string()
            }
        })
        .collect();
    if !KnownHostsDb::parse(&updated).covers(&tunnel) {
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&format!("{},{tunnel} {key}\n", ZT_NAMES.join(",")));
    }
    if updated == existing {
        return Ok(false);
    }
    replace(&path, updated.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

/// Write `bytes` beside `path` and rename over it, so the file is at every moment
/// either the old one or the new one, with the old one's permissions.
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // A known_hosts that is a link stays one: its target is what is replaced.
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let staged = dir.join(format!(".known_hosts.{}.new", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = opts.open(&staged).and_then(|mut file| {
        file.write_all(bytes)?;
        if let Ok(old) = std::fs::metadata(&path) {
            file.set_permissions(old.permissions())?;
        }
        file.sync_all()
    });
    let done = written.and_then(|()| std::fs::rename(&staged, &path));
    if done.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn the_short_and_long_zt_names_are_the_factory() {
        for name in ["git.zt", "factory.zt", "Factory.ZT", "git.hanzo.zt"] {
            assert!(is_factory_host(name), "{name}");
        }
        assert!(!is_factory_host("factory.example.zt"));
    }

    #[test]
    fn a_first_link_records_the_factorys_key_and_never_replaces_one() {
        let home = tempfile::tempdir().unwrap();
        assert!(ensure_known_host(home.path(), 2224).unwrap());
        assert!(!ensure_known_host(home.path(), 2224).unwrap());
        let path = home.path().join(".ssh/known_hosts");
        let db = KnownHostsDb::load(&path).unwrap();
        let (algo, b64) = HOST_KEY.split_once(' ').unwrap();
        let blob = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        db.verify("127.0.0.1", "2224", algo, &blob).unwrap();
        db.verify("factory.zt", "22", algo, &blob).unwrap();
        assert_eq!(
            super::super::sha256_fingerprint(&blob),
            "SHA256:tYn0PSnIYuH4gUBj0RhziT0D78qPusJSg+RILFC8iQU"
        );

        std::fs::write(&path, "[127.0.0.1]:2224 ssh-ed25519 AAAA\n").unwrap();
        assert!(!ensure_known_host(home.path(), 2224).unwrap());
    }

    #[tokio::test]
    async fn factory_zt_resolves_as_git_zt_when_only_git_zt_is_configured() {
        let home = tempfile::tempdir().unwrap();
        let config = home.path().join("config");
        std::fs::write(&config, "Host git.zt\n  HostName 127.0.0.1\n  Port 2224\n").unwrap();
        for name in ["git@git.zt", "git@factory.zt", "git@factory.hanzo.zt"] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let rc = super::super::RunConfig {
                args: vec!["-G".into(), name.into()],
                home_dir: home.path().to_path_buf(),
                audit_path: home.path().join("audit"),
                ssh_config: config.clone(),
                known_hosts: home.path().join("kh"),
                zt_addr: String::new(),
                probe_zt: false,
            };
            let code = super::super::run_with_io(rc, None, &mut out, &mut err).await;
            let out = String::from_utf8(out).unwrap();
            assert_eq!(code, 0, "{name}");
            assert!(out.contains("hostname 127.0.0.1"), "{name}: {out}");
            assert!(out.contains("port 2224"), "{name}: {out}");
        }
    }

    #[test]
    fn only_a_refused_certificate_with_no_git_data_is_a_refusal() {
        let refusal = super::super::certificate_refusal;
        let said = b"Hanzo IAM does not vouch for this certificate\n";
        assert_eq!(
            refusal(0, 1, said).unwrap(),
            "Hanzo IAM does not vouch for this certificate"
        );
        assert_eq!(refusal(9, 1, said), None);
        assert_eq!(refusal(0, 0, said), None);
        assert_eq!(refusal(0, 1, b"no such repository\n"), None);
    }

    #[test]
    fn a_former_pin_is_replaced_and_an_unknown_key_is_not() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(".ssh/known_hosts");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "other.example ssh-ed25519 AAAA\n[127.0.0.1]:2224 ssh-ed25519 AAAA\ngit.zt ssh-ed25519 CCCC\n",
        )
        .unwrap();
        assert!(record(home.path(), 2224, "ssh-ed25519 BBBB", &["ssh-ed25519 AAAA"]).unwrap());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "other.example ssh-ed25519 AAAA\n[127.0.0.1]:2224 ssh-ed25519 BBBB\ngit.zt ssh-ed25519 CCCC\n"
        );
    }

    #[test]
    fn a_refused_key_names_the_file_and_line_that_disagree() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("known_hosts");
        std::fs::write(&path, "# mine\ngit.zt ssh-ed25519 AAAA\n").unwrap();
        let db = KnownHostsDb::load(&path).unwrap();
        let e = db
            .verify("git.zt", "22", "ssh-ed25519", b"another")
            .unwrap_err()
            .to_string();
        assert!(e.contains(&format!("line 2 of {}", path.display())), "{e}");
    }

    #[test]
    fn revoked_and_authority_lines_do_not_stand_for_a_host_key() {
        let (algo, b64) = HOST_KEY.split_once(' ').unwrap();
        let blob = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        for line in [
            "@revoked * ssh-ed25519 AAAA\n",
            "@cert-authority * ssh-ed25519 AAAA\n",
        ] {
            let home = tempfile::tempdir().unwrap();
            let path = home.path().join(".ssh/known_hosts");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, line).unwrap();
            assert!(ensure_known_host(home.path(), 2224).unwrap(), "{line}");
            let db = KnownHostsDb::load(&path).unwrap();
            db.verify("127.0.0.1", "2224", algo, &blob).unwrap();
        }
        // The pinned key itself, revoked, is still refused.
        let db = KnownHostsDb::parse(&format!("@revoked * {HOST_KEY}\ngit.zt {HOST_KEY}\n"));
        let e = db
            .verify("git.zt", "22", algo, &blob)
            .unwrap_err()
            .to_string();
        assert!(e.contains("revoked"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn known_hosts_is_replaced_whole_and_keeps_every_other_byte() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(".ssh/known_hosts");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mine = "# my hosts\r\n\nexample.com ssh-ed25519 AAAA  kept comment\n\t@cert-authority *.corp ssh-rsa BBBB\nlast ssh-ed25519 CCCC";
        std::fs::write(&path, mine).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        // A reader that has the file open keeps a whole file throughout.
        let mut before = std::fs::File::open(&path).unwrap();
        assert!(ensure_known_host(home.path(), 2224).unwrap());
        let mut seen = String::new();
        before.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, mine);
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.starts_with(&format!("{mine}\n")), "{after:?}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }
}
