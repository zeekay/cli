//! The names the Factory answers to, and the key it proves itself with.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

use super::{normalize_known_host, KnownHostsDb};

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
/// names, so a first clone does not stop at an unknown host. An entry already
/// there for the tunnel is left as it is, so a key that differs still refuses.
pub(crate) fn ensure_known_host(home: &Path, port: u16) -> Result<bool> {
    let path = home.join(".ssh").join("known_hosts");
    let existing = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let tunnel = normalize_known_host("127.0.0.1", &port.to_string());
    let covered = KnownHostsDb::parse(&existing).covers(&tunnel);
    if covered {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).context("creating ~/.ssh")?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let gap = if existing.is_empty() || existing.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let line = format!("{gap}{},{tunnel} {HOST_KEY}\n", ZT_NAMES.join(","));
    opts.open(&path)
        .and_then(|mut f| f.write_all(line.as_bytes()))
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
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
}
