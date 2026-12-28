//! `hanzo cloud network-reconcile [--file <path>] [--json]` — trigger
//! Zero-Trust network registry reconciliation (`POST /v1/admin/network/registry/reconcile`).

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::Value;

use crate::commands::product::Seam;
use crate::config::Config;
use crate::iam::paths::DEFAULT_BRAND;

#[derive(Args, Debug, Clone)]
pub struct NetworkReconcileArgs {
    /// Optional JSON or YAML registry manifest file to POST for reconciliation
    #[arg(short, long, value_name = "PATH")]
    pub file: Option<PathBuf>,

    /// Emit raw JSON response
    #[arg(long)]
    pub json: bool,
}

fn load_manifest_file(path: &PathBuf) -> Result<Value> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading registry manifest {}", path.display()))?;
    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
        return Ok(v);
    }
    serde_norway::from_str::<Value>(&raw)
        .with_context(|| format!("parsing registry manifest {} as JSON or YAML", path.display()))
}

pub(crate) async fn run_with_seam(seam: &Seam, args: &NetworkReconcileArgs) -> Result<Value> {
    let manifest = match &args.file {
        Some(path) => Some(load_manifest_file(path)?),
        None => None,
    };
    let base = seam.http_base_url();
    let token_str = seam.current_token()?;
    let token = (!token_str.trim().is_empty()).then_some(token_str.as_str());
    let org = seam.org.as_deref();

    hanzo_client::reconcile_zt_registry(&base, token, org, manifest)
        .await
        .map_err(|err| match err {
            hanzo_client::Error::Api { status: 401, .. } => anyhow::anyhow!(
                "reconcile ZT registry failed (HTTP 401) — run `hanzo login` or set HANZO_API_KEY"
            ),
            hanzo_client::Error::Api { status: 403, body } => anyhow::anyhow!(
                "reconcile ZT registry requires admin permission (HTTP 403): {body}"
            ),
            other => anyhow::anyhow!("reconcile ZT registry failed: {other}"),
        })
}

pub async fn run(cfg: &mut Config, args: NetworkReconcileArgs) -> Result<()> {
    let seam = Seam::open_with_token_fallback(cfg, DEFAULT_BRAND).await?;
    let val = run_with_seam(&seam, &args).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }
    if let Some(obj) = val.as_object() {
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or(if obj.get("ok").and_then(Value::as_bool) == Some(false) {
                "failed"
            } else {
                "reconciled"
            });
        let count = obj
            .get("reconciled")
            .or_else(|| obj.get("updated"))
            .or_else(|| obj.get("count"))
            .and_then(Value::as_u64);
        match count {
            Some(n) => println!("ZT network registry {status} ({n} entries)"),
            None => println!("{}", serde_json::to_string_pretty(&val)?),
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&val)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_reconcile_mock(
        status: u16,
        reply_body: &'static str,
    ) -> (String, tokio::task::JoinHandle<(String, String)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let body_start = loop {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..body_start]).to_string();
            let clen: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            while raw.len() < body_start + clen {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let body =
                String::from_utf8_lossy(&raw[body_start..body_start + clen]).to_string();
            let resp = format!(
                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                reply_body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            (head, body)
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    }

    #[test]
    fn parses_cloud_network_reconcile_subcommand() {
        for argv in [
            &["hanzo", "cloud", "network-reconcile"][..],
            &["hanzo", "cloud", "network-reconcile", "--json"][..],
            &[
                "hanzo",
                "cloud",
                "network-reconcile",
                "--file",
                "registry.yaml",
                "--json",
            ][..],
        ] {
            crate::Cli::try_parse_from(argv)
                .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn network_reconcile_posts_empty_and_yaml_manifest_to_canonical_route() {
        let (base, srv) = spawn_reconcile_mock(200, r#"{"ok":true,"reconciled":3}"#).await;
        let seam = Seam::for_http_test(&base, "tok-super", Some("hanzo".into()));
        let res = run_with_seam(
            &seam,
            &NetworkReconcileArgs {
                file: None,
                json: true,
            },
        )
        .await
        .unwrap();
        let (head, body) = srv.await.unwrap();
        assert!(head.starts_with("POST /v1/admin/network/registry/reconcile "));
        assert!(head.to_ascii_lowercase().contains("authorization: bearer tok-super"));
        assert!(head.to_ascii_lowercase().contains("x-org-id: hanzo"));
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({}));
        assert_eq!(res["reconciled"], json!(3));

        // YAML manifest file support
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("zt.yaml");
        std::fs::write(&manifest_path, "domain: hanzo.zt\nservices:\n  - git\n").unwrap();

        let (base2, srv2) = spawn_reconcile_mock(200, r#"{"ok":true,"reconciled":1}"#).await;
        let seam2 = Seam::for_http_test(&base2, "tok-super", Some("hanzo".into()));
        let res2 = run_with_seam(
            &seam2,
            &NetworkReconcileArgs {
                file: Some(manifest_path),
                json: false,
            },
        )
        .await
        .unwrap();
        let (_, body2) = srv2.await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&body2).unwrap(),
            json!({"domain": "hanzo.zt", "services": ["git"]})
        );
        assert_eq!(res2["reconciled"], json!(1));
    }

    #[tokio::test]
    async fn network_reconcile_surfaces_403_cleanly() {
        let (base, srv) = spawn_reconcile_mock(403, r#"{"error":"admin only"}"#).await;
        let seam = Seam::for_http_test(&base, "tok-user", None);
        let err = run_with_seam(
            &seam,
            &NetworkReconcileArgs {
                file: None,
                json: false,
            },
        )
        .await
        .unwrap_err();
        srv.await.unwrap();
        assert!(err.to_string().contains("403"), "{err}");
    }
}
