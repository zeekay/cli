//! `hanzo ssh-key` — manage SSH public keys through Hanzo IAM and `api.hanzo.ai/v1/git/keys`.
//!
//! Mirrors `gh ssh-key` (`list`, `add`, `delete`) against the unified
//! `/v1/git/keys` endpoint on Hanzo Cloud using the active Hanzo IAM Bearer session
//! (or `HANZO_API_TOKEN`). Nothing calls `git.hanzo.ai` API endpoints.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT,
};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::iam::{context_switch, store};
use crate::SshKeyCommands;

pub(crate) const DEFAULT_API_URL: &str = "https://api.hanzo.ai";

const ALLOWED_KEY_PREFIXES: &[&str] = &[
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
    "sk-ssh-ed25519@openssh.com ",
    "sk-ecdsa-sha2-nistp256@openssh.com ",
];

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyView {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub creator: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct KeyListEnvelope {
    #[serde(default)]
    data: Vec<KeyView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateKeyRequest<'a> {
    title: &'a str,
    key: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    repo: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    read_only: bool,
}

pub(crate) async fn run(cfg: &mut Config, brand: &str, command: SshKeyCommands) -> Result<()> {
    match command {
        SshKeyCommands::List {
            api,
            repo,
            json,
            ..
        } => {
            let (token, org) = resolve_api_auth(cfg, brand).await?;
            let client = CloudGitClient::new(&api, token, org)?;
            let keys = client.list_keys(repo.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&keys)?);
            } else if keys.is_empty() {
                println!("No SSH keys registered on {}.", client.base_url);
            } else {
                println!(
                    "{:<16} {:<8} {:<24} {:<48} {:<16} CREATED",
                    "ID", "KIND", "TITLE", "FINGERPRINT", "REPO"
                );
                for k in &keys {
                    let repo_col = if k.repo.is_empty() { "-" } else { &k.repo };
                    println!(
                        "{:<16} {:<8} {:<24} {:<48} {:<16} {}",
                        k.id, k.kind, k.title, k.fingerprint, repo_col, k.created_at
                    );
                }
            }
            Ok(())
        }
        SshKeyCommands::Add {
            key_file,
            title,
            repo,
            read_only,
            api,
            json,
            ..
        } => {
            let (raw_key, source_hint) = read_key_input(key_file.as_deref())?;
            let cleaned_key = validate_public_key(&raw_key)
                .with_context(|| format!("invalid SSH public key from {source_hint}"))?;
            let key_title = derive_title(title.as_deref(), &cleaned_key);

            let (token, org) = resolve_api_auth(cfg, brand).await?;
            let client = CloudGitClient::new(&api, token, org)?;
            let created = client
                .add_key(
                    &key_title,
                    &cleaned_key,
                    repo.as_deref().unwrap_or(""),
                    read_only,
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&created)?);
            } else {
                println!(
                    "Added SSH key {} ({}, {}, {}) via {}/v1/git/keys",
                    created.id, created.kind, created.title, created.fingerprint, client.base_url
                );
            }
            Ok(())
        }
        SshKeyCommands::Delete { id, api, json, .. } => {
            let trimmed_id = id.trim();
            if trimmed_id.is_empty() {
                bail!("SSH key ID cannot be empty");
            }
            let (token, org) = resolve_api_auth(cfg, brand).await?;
            let client = CloudGitClient::new(&api, token, org)?;
            client.delete_key(trimmed_id).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "deleted": true,
                        "id": trimmed_id,
                        "api": client.base_url,
                    }))?
                );
            } else {
                println!(
                    "Deleted SSH key {trimmed_id} via {}/v1/git/keys",
                    client.base_url
                );
            }
            Ok(())
        }
    }
}

fn read_key_input(key_file: Option<&Path>) -> Result<(String, String)> {
    match key_file {
        Some(p) if p.as_os_str() == "-" => {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .context("reading SSH public key from stdin")?;
            Ok((buf, "stdin".into()))
        }
        Some(p) => {
            let raw = std::fs::read_to_string(p)
                .with_context(|| format!("reading SSH public key from {}", p.display()))?;
            Ok((raw, p.display().to_string()))
        }
        None => {
            let home =
                dirs::home_dir().ok_or_else(|| anyhow!("cannot determine home directory"))?;
            let path: PathBuf = home.join(".ssh").join("id_ed25519.pub");
            if !path.is_file() {
                bail!(
                    "default public key {} not found — pass a key file path or `-` for stdin",
                    path.display()
                );
            }
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading SSH public key from {}", path.display()))?;
            Ok((raw, path.display().to_string()))
        }
    }
}

pub(crate) fn validate_public_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("SSH public key is empty");
    }
    if trimmed.contains("PRIVATE KEY") {
        bail!("refusing to upload a private key; pass the `.pub` public key file instead");
    }
    if trimmed.lines().filter(|l| !l.trim().is_empty()).count() > 1 {
        bail!("SSH public key must be a single authorized_keys line");
    }
    let line = trimmed
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .ok_or_else(|| anyhow!("SSH public key is empty"))?;
    if !ALLOWED_KEY_PREFIXES
        .iter()
        .any(|prefix| line.starts_with(prefix))
    {
        bail!(
            "unrecognized SSH public key type (expected ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp*, or sk-ssh-*)"
        );
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 || parts[1].len() < 16 {
        bail!("SSH public key is missing key material");
    }
    Ok(line.to_string())
}

pub(crate) fn derive_title(explicit: Option<&str>, key: &str) -> String {
    if let Some(t) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return t.to_string();
    }
    let parts: Vec<&str> = key.split_whitespace().collect();
    if parts.len() >= 3 {
        let comment = parts[2..].join(" ");
        if !comment.is_empty() {
            return comment;
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "hanzo-cli".to_string())
}

async fn resolve_api_auth(cfg: &mut Config, brand: &str) -> Result<(String, Option<String>)> {
    let org = cfg
        .default_org
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Ok(tok) = std::env::var("HANZO_API_TOKEN") {
        let tok = tok.trim();
        if !tok.is_empty() {
            return Ok((tok.to_string(), org));
        }
    }
    store::pin(cfg, brand)?;
    if !context_switch::is_saved_org_override(cfg, brand) {
        store::within(cfg, brand)?;
    }
    let (id, tok) = store::active_token(cfg, brand)
        .await?
        .ok_or_else(|| anyhow!("not signed in — run `hanzo auth login`"))?;
    if store::spent(&tok.access_token) {
        bail!("{}", store::expired_token_message(cfg, brand, &id, &tok));
    }
    let effective_org = org.or_else(|| {
        let o = id.owner.trim();
        if o.is_empty() {
            None
        } else {
            Some(o.to_string())
        }
    });
    Ok((tok.access_token, effective_org))
}

pub(crate) struct CloudGitClient {
    base_url: String,
    token: String,
    org: Option<String>,
    http: reqwest::Client,
}

impl CloudGitClient {
    pub(crate) fn new(base_url: &str, token: String, org: Option<String>) -> Result<Self> {
        let trimmed = base_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            bail!("API URL cannot be empty");
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .context("building HTTP client for Hanzo Cloud API")?;
        Ok(Self {
            base_url: trimmed.to_string(),
            token,
            org,
            http,
        })
    }

    fn common_headers(&self) -> Result<HeaderMap> {
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", self.token))
                .context("invalid bearer token header")?,
        );
        h.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let ua = format!("hanzo-cli/{}", env!("CARGO_PKG_VERSION"));
        h.insert(
            USER_AGENT,
            HeaderValue::from_str(&ua).context("invalid user-agent header")?,
        );
        if let Some(ref org) = self.org {
            if !org.trim().is_empty() {
                h.insert(
                    HeaderName::from_static("x-org-id"),
                    HeaderValue::from_str(org.trim()).context("invalid X-Org-Id header")?,
                );
            }
        }
        Ok(h)
    }

    fn keys_url(&self) -> String {
        format!("{}/v1/git/keys", self.base_url)
    }

    pub(crate) async fn list_keys(&self, repo: Option<&str>) -> Result<Vec<KeyView>> {
        let mut url = reqwest::Url::parse(&self.keys_url())
            .with_context(|| format!("invalid API URL {}", self.base_url))?;
        if let Some(r) = repo.map(str::trim).filter(|s| !s.is_empty()) {
            url.query_pairs_mut().append_pair("repo", r);
        }
        let resp = self
            .http
            .get(url.clone())
            .headers(self.common_headers()?)
            .send()
            .await
            .with_context(|| format!("requesting GET {url}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format_api_error(
                "GET",
                url.as_str(),
                status.as_u16(),
                &body,
            ));
        }
        let env: KeyListEnvelope = serde_json::from_str(&body)
            .with_context(|| format!("decoding SSH keys response from {url}"))?;
        Ok(env.data)
    }

    pub(crate) async fn add_key(
        &self,
        title: &str,
        key: &str,
        repo: &str,
        read_only: bool,
    ) -> Result<KeyView> {
        let url = self.keys_url();
        let payload = CreateKeyRequest {
            title,
            key,
            repo: repo.trim(),
            read_only,
        };
        let resp = self
            .http
            .post(&url)
            .headers(self.common_headers()?)
            .header(CONTENT_TYPE, "application/json")
            .json(&payload)
            .send()
            .await
            .with_context(|| format!("requesting POST {url}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format_api_error("POST", &url, status.as_u16(), &body));
        }
        serde_json::from_str(&body)
            .with_context(|| format!("decoding created SSH key response from {url}"))
    }

    pub(crate) async fn delete_key(&self, id: &str) -> Result<()> {
        let mut url = reqwest::Url::parse(&self.keys_url())
            .with_context(|| format!("invalid API URL {}", self.base_url))?;
        url.path_segments_mut()
            .map_err(|_| anyhow!("API URL {} cannot be a base", self.base_url))?
            .push(id);
        let resp = self
            .http
            .delete(url.clone())
            .headers(self.common_headers()?)
            .send()
            .await
            .with_context(|| format!("requesting DELETE {url}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format_api_error(
                "DELETE",
                url.as_str(),
                status.as_u16(),
                &body,
            ));
        }
        Ok(())
    }
}

fn format_api_error(method: &str, url: &str, status: u16, body: &str) -> anyhow::Error {
    let detail = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("error"))
                .and_then(|s| s.as_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| body.trim().to_string());
    if status == 401 || status == 403 {
        anyhow!(
            "Hanzo API {method} {url} failed (HTTP {status}: {detail}); try `hanzo auth login` or set HANZO_API_TOKEN"
        )
    } else {
        anyhow!("Hanzo API {method} {url} failed (HTTP {status}: {detail})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn validate_public_key_accepts_and_refuses() {
        let ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj dgx@hanzo\n";
        assert_eq!(
            validate_public_key(ed).unwrap(),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj dgx@hanzo"
        );

        let priv_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----";
        let err = validate_public_key(priv_key).unwrap_err();
        assert!(err.to_string().contains("private key"), "got: {err}");

        let multi = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj a\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj b";
        assert!(validate_public_key(multi).is_err());

        assert!(validate_public_key("").is_err());
        assert!(validate_public_key("not-a-valid-key abcdef").is_err());
    }

    #[test]
    fn derive_title_prefers_explicit_then_comment() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmdC2czs0LozkJqC0hik+PBx6KU/zCbywU/079XbcOj dgx-lab-20261215";
        assert_eq!(derive_title(Some("custom-title"), key), "custom-title");
        assert_eq!(derive_title(None, key), "dgx-lab-20261215");
        assert_eq!(derive_title(Some("   "), key), "dgx-lab-20261215");
    }

    async fn spawn_mock_server(
        expected_method: &'static str,
        expected_path: &'static str,
        status_line: &'static str,
        response_body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("");
            assert!(
                first.starts_with(&format!("{expected_method} {expected_path} ")),
                "unexpected request line: {first}"
            );
            let lower = req.to_ascii_lowercase();
            assert!(
                lower.contains("authorization: bearer test-jwt-123"),
                "missing bearer auth: {req}"
            );
            assert!(
                lower.contains("x-org-id: hanzo"),
                "missing x-org-id header: {req}"
            );
            assert!(
                lower.contains("user-agent: hanzo-cli/"),
                "missing hanzo-cli user-agent: {req}"
            );
            let reply = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            sock.write_all(reply.as_bytes()).await.unwrap();
            req
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn cloud_git_client_list_add_delete() {
        let list_body = r#"{"data":[{"id":"key_7c2e","title":"dgx","kind":"user","repo":"","readOnly":false,"fingerprint":"SHA256:abc","creator":"z","createdAt":"2026-12-15T00:00:00Z"}]}"#;
        let (base, srv) = spawn_mock_server("GET", "/v1/git/keys", "200 OK", list_body).await;
        let client =
            CloudGitClient::new(&base, "test-jwt-123".into(), Some("hanzo".into())).unwrap();
        let keys = client.list_keys(None).await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].id, "key_7c2e");
        assert_eq!(keys[0].kind, "user");
        srv.await.unwrap();

        let created_body = r#"{"id":"key_9f1a","title":"dgx-lab","kind":"user","repo":"","readOnly":false,"fingerprint":"SHA256:xyz","creator":"z","createdAt":"2026-12-15T00:00:01Z"}"#;
        let (base, srv) =
            spawn_mock_server("POST", "/v1/git/keys", "201 Created", created_body).await;
        let client =
            CloudGitClient::new(&base, "test-jwt-123".into(), Some("hanzo".into())).unwrap();
        let created = client
            .add_key(
                "dgx-lab",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFmd",
                "",
                false,
            )
            .await
            .unwrap();
        assert_eq!(created.id, "key_9f1a");
        let raw_req = srv.await.unwrap();
        assert!(raw_req.contains(r#""title":"dgx-lab""#), "{raw_req}");

        let (base, srv) =
            spawn_mock_server("DELETE", "/v1/git/keys/key_9f1a", "204 No Content", "").await;
        let client =
            CloudGitClient::new(&base, "test-jwt-123".into(), Some("hanzo".into())).unwrap();
        client.delete_key("key_9f1a").await.unwrap();
        srv.await.unwrap();
    }
}
