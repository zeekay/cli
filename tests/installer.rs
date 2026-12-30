//! Pure-Rust integration tests for `install.sh` (ZERO Python!).
//!
//! Builds real `.tar.gz` release archives and SHA-256 checksums in Rust using
//! `flate2`, `tar`, and `sha2`, and drives `install.sh` against a minimal POSIX
//! `/bin/sh` fake `curl` helper backed by fixture files.

use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tar::{Builder, Header};

const ARCHIVE: &str = "hanzo-mcp-linux-amd64.tar.gz";

/// Minimal POSIX `/bin/sh` fake `curl` serving fixture files under `$FIXTURES` (zero Python!).
const FAKE_CURL_SH: &str = r#"#!/bin/sh
set -eu
ROOT="$FIXTURES"
OUT=""
HEAD_ONLY=0
URL=""
HEADERS=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) OUT="$2"; shift 2 ;;
    -I) HEAD_ONLY=1; shift ;;
    -H) HEADERS="${HEADERS}${2}
"; shift 2 ;;
    https://*) URL="$1"; shift ;;
    *) shift ;;
  esac
done

printf '%s\t%s\n' "$URL" "$(printf '%s' "$HEADERS" | tr '\n' ';')" >> "$ROOT/requests"

# Reject expired tokens identically to GitHub.
if printf '%s' "$HEADERS" | grep -q 'expired-token'; then
  exit 22
fi

SRC=""
case "$URL" in
  https://api.github.com/repos/hanzoai/mcp/releases/tags/*)
    [ ! -f "$ROOT/api-blocked" ] || exit 22
    TAG="${URL##*/}"
    SRC="$ROOT/api-tags/$TAG.json"
    ;;
  https://api.github.com/repos/hanzoai/mcp/releases/assets/*)
    [ ! -f "$ROOT/api-blocked" ] || exit 22
    ID="${URL##*/}"
    SRC="$ROOT/api-assets/$ID"
    ;;
  https://github.com/hanzoai/mcp.git/info/refs*)
    SRC="$ROOT/refs"
    ;;
  https://github.com/hanzoai/mcp/releases/download/*)
    REL="${URL#https://github.com/hanzoai/mcp/releases/download/}"
    SRC="$ROOT/releases/$REL"
    ;;
  *)
    exit 22
    ;;
esac

[ -f "$SRC" ] || exit 22
if [ "$HEAD_ONLY" = 1 ]; then
  exit 0
fi
if [ -n "$OUT" ]; then
  cp "$SRC" "$OUT"
else
  cat "$SRC"
fi
"#;

struct Harness {
    dir: tempfile::TempDir,
    bin_dir: PathBuf,
    prefix: PathBuf,
    archive_bytes: Vec<u8>,
    archive_sha: String,
    next_asset_id: u32,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_dir = dir.path().join("bin");
        let prefix = dir.path().join("installed");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(dir.path().join("api-tags")).unwrap();
        fs::create_dir_all(dir.path().join("api-assets")).unwrap();

        let (archive_bytes, archive_sha) = build_tgz("hanzo-mcp", b"#!/bin/sh\necho native-mcp\n");

        let h = Self {
            dir,
            bin_dir,
            prefix,
            archive_bytes,
            archive_sha,
            next_asset_id: 100,
        };
        h.executable("gh", "#!/bin/sh\nexit 1\n");
        h.executable(
            "uname",
            "#!/bin/sh\ncase \"$1\" in -s) echo Linux;; *) echo x86_64;; esac\n",
        );
        h.executable("curl", FAKE_CURL_SH);
        h
    }

    fn executable(&self, name: &str, script: &str) {
        let path = self.bin_dir.join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn tags(&self, tags: &[&str]) {
        let sha = "a".repeat(40);
        let mut out = String::new();
        out.push_str(&pkt("# service=git-upload-pack\n"));
        out.push_str("0000");
        out.push_str(&pkt(&format!(
            "{sha} HEAD\0multi_ack thin-pack side-band ofs-delta\n"
        )));
        out.push_str(&pkt(&format!("{sha} refs/heads/main\n")));
        for tag in tags {
            out.push_str(&pkt(&format!("{sha} refs/tags/{tag}\n")));
            out.push_str(&pkt(&format!("{sha} refs/tags/{tag}^{{}}\n")));
        }
        out.push_str("0000");
        fs::write(self.dir.path().join("refs"), out).unwrap();
    }

    fn release(&mut self, tag: &str, targets: &[&str], checksum: bool) {
        let rel_dir = self.dir.path().join("releases").join(tag);
        fs::create_dir_all(&rel_dir).unwrap();
        let mut assets = Vec::new();
        for target in targets {
            let name = format!("hanzo-mcp-{target}.tar.gz");
            let file_path = rel_dir.join(&name);
            fs::write(&file_path, &self.archive_bytes).unwrap();
            let id = self.next_asset_id;
            self.next_asset_id += 1;
            fs::write(
                self.dir.path().join("api-assets").join(id.to_string()),
                &self.archive_bytes,
            )
            .unwrap();
            assets.push(serde_json::json!({ "id": id, "name": name }));

            if checksum {
                let sum_name = format!("{name}.sha256");
                let sum_text = format!("{}  {}\n", self.archive_sha, name);
                fs::write(rel_dir.join(&sum_name), &sum_text).unwrap();
                let sid = self.next_asset_id;
                self.next_asset_id += 1;
                fs::write(
                    self.dir.path().join("api-assets").join(sid.to_string()),
                    &sum_text,
                )
                .unwrap();
                assets.push(serde_json::json!({ "id": sid, "name": sum_name }));
            }
        }
        let release_json = serde_json::to_string_pretty(&serde_json::json!({
            "tag_name": tag,
            "assets": assets,
        }))
        .unwrap();
        fs::write(
            self.dir.path().join("api-tags").join(format!("{tag}.json")),
            release_json,
        )
        .unwrap();
    }

    fn requests(&self) -> Vec<(String, String)> {
        let path = self.dir.path().join("requests");
        let Ok(text) = fs::read_to_string(path) else {
            return Vec::new();
        };
        text.lines()
            .filter_map(|l| l.split_once('\t'))
            .map(|(u, h)| (u.to_string(), h.to_string()))
            .collect()
    }

    fn run_install(&self, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
        let installer = Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh");
        let path_env = format!(
            "{}:{}",
            self.bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new("sh");
        cmd.arg(&installer).args(args);
        cmd.env("PATH", path_env)
            .env("FIXTURES", self.dir.path())
            .env("HANZO_INSTALL_REPO", "hanzoai/mcp")
            .env("HANZO_INSTALL_BIN", "hanzo-mcp")
            .env("HANZO_INSTALL_ALIAS", "mcp")
            .env("HANZO_INSTALL_PREFIX", &self.prefix)
            .env("HANZO_VERSION", "")
            .env("HANZO_INSTALL_TOKEN", "")
            .env("GH_TOKEN", "")
            .env("GITHUB_TOKEN", "");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("running install.sh")
    }
}

fn pkt(line: &str) -> String {
    format!("{:04x}{line}", line.len() + 4)
}

fn build_tgz(bin_name: &str, contents: &[u8]) -> (Vec<u8>, String) {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = Builder::new(&mut enc);
        let mut header = Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, bin_name, contents).unwrap();
        tar.finish().unwrap();
    }
    let bytes = enc.finish().unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha = format!("{:x}", hasher.finalize());
    (bytes, sha)
}

#[test]
fn exhausted_api_limit_does_not_stop_anonymous_install() {
    let mut h = Harness::new();
    fs::write(h.dir.path().join("api-blocked"), b"").unwrap();
    h.tags(&["v1.0.0"]);
    h.release("v1.0.0", &["linux-amd64"], true);

    let out = h.run_install(&[], &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("v1.0.0 linux-amd64"), "stdout: {stdout}");
    assert!(
        h.requests()
            .iter()
            .all(|(u, _)| !u.contains("api.github.com")),
        "anonymous install must not hit api.github.com"
    );
}

#[test]
fn semver_beats_tag_order_and_installs_delegate_alias() {
    let mut h = Harness::new();
    h.tags(&[
        "rust-v1.9.9",
        "v8.0.0",
        "rust-v1.10.2",
        "rust-v2.0.0",
        "v9.0.0-beta.1",
    ]);
    h.release("rust-v1.9.9", &["linux-amd64"], true);
    h.release("rust-v1.10.2", &["linux-amd64"], true);

    let out = h.run_install(&[], &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("rust-v1.10.2 linux-amd64"));

    let run = Command::new(h.prefix.join("mcp")).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "native-mcp\n");
}

#[test]
fn skips_release_missing_platform_or_checksum() {
    let mut h = Harness::new();
    h.tags(&["v3.0.0", "v2.0.0", "v1.0.0"]);
    h.release("v3.0.0", &["darwin-arm64", "linux-arm64"], true);
    h.release("v2.0.0", &["linux-amd64"], false);
    h.release("v1.0.0", &["linux-amd64"], true);

    let out = h.run_install(&[], &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("v1.0.0 linux-amd64"));
}

#[test]
fn token_reads_private_repo_via_api() {
    let mut h = Harness::new();
    h.tags(&["v2.0.0", "v1.0.0"]);
    h.release("v2.0.0", &["darwin-arm64"], true);
    h.release("v1.0.0", &["linux-amd64"], true);

    let out = h.run_install(&[("GH_TOKEN", "ghp_fixture")], &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("v1.0.0 linux-amd64"));
    let reqs = h.requests();
    assert!(
        reqs.iter().any(|(u, hdr)| u.contains("/info/refs")
            && hdr.contains("Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2hwX2ZpeHR1cmU=")),
        "expected Basic auth on git info/refs: {reqs:?}"
    );
    assert!(
        reqs.iter()
            .all(|(u, _)| !u.starts_with("https://github.com/hanzoai/mcp/releases/download/")),
        "private repo token path must use API asset download, not browser URL"
    );
}

#[test]
fn explicit_version_pin_skips_ref_discovery() {
    let mut h = Harness::new();
    h.release("rust-v1.0.0", &["linux-amd64"], true);

    let out = h.run_install(&[("HANZO_VERSION", "rust-v1.0.0")], &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        h.requests().iter().all(|(u, _)| !u.contains("/info/refs")),
        "pinned version must skip git info/refs"
    );
}

#[test]
fn refuses_checksum_mismatch_before_installing() {
    let mut h = Harness::new();
    h.tags(&["v1.0.0"]);
    h.release("v1.0.0", &["linux-amd64"], true);
    fs::write(
        h.dir
            .path()
            .join("releases/v1.0.0")
            .join(format!("{ARCHIVE}.sha256")),
        format!("{}  {}\n", "0".repeat(64), ARCHIVE),
    )
    .unwrap();

    let out = h.run_install(&[], &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("checksum MISMATCH"));
    assert!(!h.prefix.exists());
}

#[test]
fn print_systemd_unit_is_hardened_and_rejects_home_paths() {
    let h = Harness::new();
    let ok = h.run_install(
        &[("HANZO_INSTALL_PREFIX", "/usr/local/bin")],
        &["--print-systemd-unit"],
    );
    assert!(ok.status.success());
    let unit = String::from_utf8_lossy(&ok.stdout);
    assert!(unit.contains("ProtectHome=true"));
    assert!(unit.contains("NoNewPrivileges=true"));
    assert!(unit.contains("ExecStart=/usr/local/bin/hanzod"));

    let bad = h.run_install(
        &[("HANZO_INSTALL_PREFIX", "/home/z/.local/bin")],
        &["--print-systemd-unit"],
    );
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("refusing to generate hardened system unit"));
}
