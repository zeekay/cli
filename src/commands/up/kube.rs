//! Native Rust Kubernetes API client over `~/.hanzo/kube.yml` mTLS (or bearer
//! token for native Linux k3s), keeping k3s warm across `hanzo down` / `hanzo up`
//! cycles and driving multi-project namespace/deployment/service reconciliation.

use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;
use std::time::Duration;

pub(crate) struct KubeAuth {
    pub(crate) server: String,
    pub(crate) ca_pem: Option<Vec<u8>>,
    pub(crate) client_pem: Option<Vec<u8>>,
    pub(crate) bearer_token: Option<String>,
}

fn is_loopback_http(server: &str) -> bool {
    let Some(rest) = server.strip_prefix("http://") else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

#[derive(Clone)]
pub(crate) struct KubeClient {
    pub(crate) server: String,
    http: reqwest::Client,
    bearer_token: Option<String>,
}

impl KubeClient {
    pub(crate) fn list_kubeconfig_contexts(yaml: &str) -> Vec<String> {
        let Ok(doc) = serde_norway::from_str::<serde_norway::Value>(yaml) else {
            return Vec::new();
        };
        doc.get("contexts")
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|c| c.get("name").and_then(|n| n.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn parse_kubeconfig_context(
        yaml: &str,
        requested_context: Option<&str>,
    ) -> Result<(KubeAuth, String, Option<String>)> {
        let doc: serde_norway::Value =
            serde_norway::from_str(yaml).context("parsing kubeconfig YAML")?;

        let ctx_name = requested_context
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                doc.get("current-context")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });

        let selected_ctx = ctx_name.as_deref().and_then(|want| {
            doc.get("contexts")
                .and_then(|v| v.as_sequence())
                .and_then(|seq| {
                    seq.iter()
                        .find(|c| c.get("name").and_then(|n| n.as_str()) == Some(want))
                })
        });

        if requested_context.is_some() && selected_ctx.is_none() {
            bail!(
                "context {:?} not found in kubeconfig",
                requested_context.unwrap_or_default()
            );
        }

        let target_cluster_name = selected_ctx
            .and_then(|c| c.get("context"))
            .and_then(|c| c.get("cluster"))
            .and_then(|v| v.as_str());
        let target_user_name = selected_ctx
            .and_then(|c| c.get("context"))
            .and_then(|c| c.get("user"))
            .and_then(|v| v.as_str());
        let default_ns = selected_ctx
            .and_then(|c| c.get("context"))
            .and_then(|c| c.get("namespace"))
            .and_then(|v| v.as_str())
            .map(String::from);

        let cluster = doc
            .get("clusters")
            .and_then(|v| v.as_sequence())
            .and_then(|s| {
                target_cluster_name
                    .and_then(|want| {
                        s.iter()
                            .find(|c| c.get("name").and_then(|n| n.as_str()) == Some(want))
                    })
                    .or_else(|| s.first())
            })
            .and_then(|c| c.get("cluster"))
            .ok_or_else(|| anyhow!("kubeconfig missing cluster entry"))?;
        let server = cluster
            .get("server")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("kubeconfig missing cluster.server"))?
            .trim_end_matches('/')
            .to_string();
        let insecure_skip_tls = cluster
            .get("insecure-skip-tls-verify")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if insecure_skip_tls && !is_loopback_http(&server) {
            bail!(
                "refusing insecure-skip-tls-verify for kubeconfig server {server}; supply certificate-authority-data or certificate-authority"
            );
        }

        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;

        let ca_pem = match cluster
            .get("certificate-authority-data")
            .and_then(|v| v.as_str())
        {
            Some(ca_b64) => Some(
                b64.decode(ca_b64.trim())
                    .context("decoding kubeconfig CA cert")?,
            ),
            None => match cluster
                .get("certificate-authority")
                .and_then(|v| v.as_str())
            {
                Some(path) => Some(
                    std::fs::read(path)
                        .with_context(|| format!("reading kubeconfig CA file {path}"))?,
                ),
                None if is_loopback_http(&server) => None,
                None => bail!("kubeconfig missing certificate-authority-data"),
            },
        };

        let user = doc
            .get("users")
            .and_then(|v| v.as_sequence())
            .and_then(|s| {
                target_user_name
                    .and_then(|want| {
                        s.iter()
                            .find(|u| u.get("name").and_then(|n| n.as_str()) == Some(want))
                    })
                    .or_else(|| s.first())
            })
            .and_then(|u| u.get("user"))
            .ok_or_else(|| anyhow!("kubeconfig missing user entry"))?;

        let bearer_token = user
            .get("token")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let cert_b64 = user.get("client-certificate-data").and_then(|v| v.as_str());
        let key_b64 = user.get("client-key-data").and_then(|v| v.as_str());

        let client_pem = match (cert_b64, key_b64) {
            (Some(c), Some(k)) => {
                let mut pem = b64
                    .decode(c.trim())
                    .context("decoding kubeconfig client cert")?;
                if !pem.ends_with(b"\n") {
                    pem.push(b'\n');
                }
                let key_pem = b64
                    .decode(k.trim())
                    .context("decoding kubeconfig client key")?;
                pem.extend_from_slice(&key_pem);
                Some(pem)
            }
            _ => match (
                user.get("client-certificate").and_then(|v| v.as_str()),
                user.get("client-key").and_then(|v| v.as_str()),
            ) {
                (Some(cp), Some(kp)) => {
                    let mut pem =
                        std::fs::read(cp).with_context(|| format!("reading client cert {cp}"))?;
                    if !pem.ends_with(b"\n") {
                        pem.push(b'\n');
                    }
                    let key_pem =
                        std::fs::read(kp).with_context(|| format!("reading client key {kp}"))?;
                    pem.extend_from_slice(&key_pem);
                    Some(pem)
                }
                _ if bearer_token.is_some() => None,
                _ => bail!("kubeconfig missing client-certificate-data / token"),
            },
        };

        let resolved_ctx = ctx_name
            .or_else(|| target_cluster_name.map(String::from))
            .unwrap_or_else(|| "default".to_string());

        Ok((
            KubeAuth {
                server,
                ca_pem,
                client_pem,
                bearer_token,
            },
            resolved_ctx,
            default_ns,
        ))
    }

    #[allow(dead_code)]
    pub(crate) fn parse_kubeconfig(yaml: &str) -> Result<KubeAuth> {
        let (auth, _, _) = Self::parse_kubeconfig_context(yaml, None)?;
        Ok(auth)
    }

    pub(crate) fn wrap_kubeconfig_error(path: &Path, err: anyhow::Error) -> anyhow::Error {
        let msg = format!("{err:#}");
        if msg.contains("hanzo start") || msg.contains("hanzo reset") {
            return err;
        }
        anyhow!(
            "{msg}\n\
             Remove the stale/corrupt kubeconfig and recreate it with:\n  \
               rm -f {} && hanzo start   # or `hanzo reset` for a clean environment",
            path.display()
        )
    }

    pub(crate) fn from_kubeconfig_context(
        path: &Path,
        context_name: Option<&str>,
    ) -> Result<(Self, String, Option<String>)> {
        let yaml = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))
            .map_err(|e| Self::wrap_kubeconfig_error(path, e))?;
        let (auth, resolved_ctx, default_ns) = Self::parse_kubeconfig_context(&yaml, context_name)
            .map_err(|e| Self::wrap_kubeconfig_error(path, e))?;
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .pool_idle_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(8));
        if let Some(ca_bytes) = &auth.ca_pem {
            let ca = reqwest::Certificate::from_pem(ca_bytes)
                .context("loading kubeconfig CA certificate")
                .map_err(|e| Self::wrap_kubeconfig_error(path, e))?;
            builder = builder.add_root_certificate(ca);
        }
        if let Some(client_bytes) = &auth.client_pem {
            let identity = reqwest::Identity::from_pem(client_bytes)
                .context("loading kubeconfig client identity")
                .map_err(|e| Self::wrap_kubeconfig_error(path, e))?;
            builder = builder.identity(identity);
        }
        let http = builder.build().context("building k3s API client")?;
        Ok((
            Self {
                server: auth.server,
                http,
                bearer_token: auth.bearer_token,
            },
            resolved_ctx,
            default_ns,
        ))
    }

    pub(crate) fn from_kubeconfig(path: &Path) -> Result<Self> {
        let (client, _, _) = Self::from_kubeconfig_context(path, None)?;
        Ok(client)
    }

    /// Single bounded GET for interactive console ticks (never tight-retries).
    pub(crate) async fn get_json_once(&self, path: &str) -> Result<serde_json::Value> {
        let url = format!("{}{path}", self.server);
        let resp = self
            .auth_req(self.http.get(&url))
            .send()
            .await
            .with_context(|| format!("GET {path}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "HTTP {} on {}: {}",
                status.as_u16(),
                path,
                body.chars().take(240).collect::<String>()
            );
        }
        resp.json()
            .await
            .with_context(|| format!("parsing JSON from {path}"))
    }

    /// Bounded pod log fetch supporting current (`previous=false`) and previous (`previous=true`) container logs.
    pub(crate) async fn pod_logs_opts(
        &self,
        namespace: &str,
        pod: &str,
        container: Option<&str>,
        previous: bool,
        tail_lines: usize,
    ) -> Result<String> {
        let mut path = format!(
            "/api/v1/namespaces/{namespace}/pods/{pod}/log?tailLines={tail_lines}&timestamps=true"
        );
        if let Some(c) = container.filter(|s| !s.is_empty()) {
            path.push_str(&format!("&container={c}"));
        }
        if previous {
            path.push_str("&previous=true");
        }
        let url = format!("{}{path}", self.server);
        let resp = self
            .auth_req(self.http.get(&url))
            .send()
            .await
            .with_context(|| format!("fetching logs for {namespace}/{pod}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "HTTP {} fetching logs: {}",
                status.as_u16(),
                text.chars().take(240).collect::<String>()
            );
        }
        Ok(text)
    }

    pub(crate) async fn delete_path(&self, path: &str) -> Result<()> {
        let url = format!("{}{path}", self.server);
        let resp = self
            .auth_req(self.http.delete(&url))
            .send()
            .await
            .with_context(|| format!("DELETE {path}"))?;
        let status = resp.status();
        if !status.is_success() && status.as_u16() != 404 {
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "HTTP {} deleting {}: {}",
                status.as_u16(),
                path,
                body.chars().take(240).collect::<String>()
            );
        }
        Ok(())
    }

    pub(crate) async fn patch_merge(&self, path: &str, body: &serde_json::Value) -> Result<()> {
        let url = format!("{}{path}", self.server);
        let resp = self
            .auth_req(
                self.http
                    .patch(&url)
                    .header("Content-Type", "application/strategic-merge-patch+json")
                    .json(body),
            )
            .send()
            .await
            .with_context(|| format!("PATCH {path}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!(
                "HTTP {} patching {}: {}",
                status.as_u16(),
                path,
                text.chars().take(240).collect::<String>()
            );
        }
        Ok(())
    }

    fn auth_req(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.bearer_token {
            Some(tok) => req.bearer_auth(tok),
            None => req,
        }
    }

    /// Send a Kubernetes API request with bounded retry on transient transport
    /// drops (`tls handshake eof`, `connection reset`, `Connect`, timeout) and
    /// apiserver warm-up `429`/`502`/`503`/`504` responses (~20s total backoff).
    async fn send_resilient(
        &self,
        mut build: impl FnMut(&Self) -> reqwest::RequestBuilder,
        what: &str,
    ) -> Result<reqwest::Response> {
        const DELAYS_MS: [u64; 10] = [150, 300, 500, 1000, 1500, 2000, 2500, 3000, 4000, 5000];
        let mut last_err: Option<anyhow::Error> = None;
        for (attempt, delay_ms) in DELAYS_MS.into_iter().enumerate() {
            match self.auth_req(build(self)).send().await {
                Ok(resp)
                    if is_transient_apiserver_status(resp.status())
                        && attempt + 1 < DELAYS_MS.len() =>
                {
                    last_err = Some(anyhow!(
                        "k3s returned transient {} while {what}",
                        resp.status()
                    ));
                }
                Ok(resp) => return Ok(resp),
                Err(e) if is_transient_kube_error(&e) && attempt + 1 < DELAYS_MS.len() => {
                    last_err = Some(anyhow::Error::new(e).context(what.to_string()));
                }
                Err(e) => return Err(anyhow::Error::new(e).context(what.to_string())),
            }
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        Err(last_err.unwrap_or_else(|| anyhow!("failed {what}")))
    }

    pub(crate) async fn deployment_replicas(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<u32>> {
        let url = format!(
            "{}/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale",
            self.server
        );
        let resp = self
            .send_resilient(
                |c| c.http.get(&url),
                &format!("reading {namespace}/{name} scale"),
            )
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("k3s GET scale returned {status}: {}", body.trim());
        }
        let v: serde_json::Value = resp.json().await.context("decoding deployment scale")?;
        Ok(Some(scale_replicas(&v)))
    }

    /// The image the Cloud Deployment names, or `None` when there is no Deployment.
    pub(crate) async fn cloud_image(&self) -> Result<Option<String>> {
        Ok(self
            .get("/apis/apps/v1/namespaces/hanzo/deployments/cloud")
            .await?
            .and_then(|d| {
                d.pointer("/spec/template/spec/containers/0/image")
                    .and_then(|i| i.as_str())
                    .map(str::to_string)
            }))
    }

    pub(crate) async fn cloud_replicas(&self) -> Result<Option<u32>> {
        self.deployment_replicas("hanzo", "cloud").await
    }

    pub(crate) async fn scale_deployment(
        &self,
        namespace: &str,
        name: &str,
        replicas: u32,
    ) -> Result<()> {
        let url = format!(
            "{}/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale",
            self.server
        );
        let patch = serde_json::json!({ "spec": { "replicas": replicas } });
        let resp = self
            .send_resilient(
                |c| {
                    c.http
                        .patch(&url)
                        .header("Content-Type", "application/merge-patch+json")
                        .json(&patch)
                },
                &format!("scaling {namespace}/{name} deployment"),
            )
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("k3s PATCH scale returned {status}: {}", body.trim());
        }
        Ok(())
    }

    pub(crate) async fn scale_cloud(&self, replicas: u32) -> Result<()> {
        self.scale_deployment("hanzo", "cloud", replicas).await
    }

    pub(crate) async fn ensure_namespace(&self, namespace: &str) -> Result<()> {
        let get_url = format!("{}/api/v1/namespaces/{namespace}", self.server);
        let resp = self
            .send_resilient(
                |c| c.http.get(&get_url),
                &format!("checking namespace {namespace}"),
            )
            .await?;
        if resp.status().is_success() {
            return Ok(());
        }
        let create_url = format!("{}/api/v1/namespaces", self.server);
        let body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": namespace }
        });
        let create = self
            .send_resilient(
                |c| c.http.post(&create_url).json(&body),
                &format!("creating namespace {namespace}"),
            )
            .await?;
        if !create.status().is_success() && create.status() != reqwest::StatusCode::CONFLICT {
            let status = create.status();
            let body = create.text().await.unwrap_or_default();
            bail!(
                "k3s POST namespace {namespace} returned {status}: {}",
                body.trim()
            );
        }
        Ok(())
    }

    pub(crate) async fn apply_deployment_doc(
        &self,
        namespace: &str,
        name: &str,
        deploy_yaml: &str,
    ) -> Result<()> {
        let url = format!(
            "{}/apis/apps/v1/namespaces/{namespace}/deployments/{name}?fieldManager=hanzo-cli&force=true",
            self.server
        );
        let resp = self
            .send_resilient(
                |c| {
                    c.http
                        .patch(&url)
                        .header("Content-Type", "application/apply-patch+yaml")
                        .body(deploy_yaml.to_string())
                },
                &format!("applying deployment {namespace}/{name}"),
            )
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let create_url = format!(
                "{}/apis/apps/v1/namespaces/{namespace}/deployments",
                self.server
            );
            let doc: serde_json::Value = serde_norway::from_str(deploy_yaml)
                .context("converting deployment YAML to JSON")?;
            let create = self
                .send_resilient(
                    |c| c.http.post(&create_url).json(&doc),
                    &format!("creating deployment {namespace}/{name}"),
                )
                .await?;
            if !create.status().is_success() {
                let status = create.status();
                let body = create.text().await.unwrap_or_default();
                bail!("k3s POST deployment returned {status}: {}", body.trim());
            }
            return Ok(());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("k3s PATCH deployment returned {status}: {}", body.trim());
        }
        Ok(())
    }

    pub(crate) async fn apply_service_doc(
        &self,
        namespace: &str,
        name: &str,
        svc_yaml: &str,
    ) -> Result<()> {
        let url = format!(
            "{}/api/v1/namespaces/{namespace}/services/{name}?fieldManager=hanzo-cli&force=true",
            self.server
        );
        let resp = self
            .send_resilient(
                |c| {
                    c.http
                        .patch(&url)
                        .header("Content-Type", "application/apply-patch+yaml")
                        .body(svc_yaml.to_string())
                },
                &format!("applying service {namespace}/{name}"),
            )
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let create_url = format!("{}/api/v1/namespaces/{namespace}/services", self.server);
            let doc: serde_json::Value =
                serde_norway::from_str(svc_yaml).context("converting service YAML to JSON")?;
            let create = self
                .send_resilient(
                    |c| c.http.post(&create_url).json(&doc),
                    &format!("creating service {namespace}/{name}"),
                )
                .await?;
            if !create.status().is_success() {
                let status = create.status();
                let body = create.text().await.unwrap_or_default();
                bail!("k3s POST service returned {status}: {}", body.trim());
            }
            return Ok(());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("k3s PATCH service returned {status}: {}", body.trim());
        }
        Ok(())
    }

    /// Put Cloud on the cluster: the ground it stands on, then the workload.
    ///
    /// The Deployment is REPLACED, not merged. A merge keeps every field some
    /// earlier writer set and this one no longer states — an `emptyDir` beside the
    /// volume claim that replaced it, which the API server refuses — so what runs
    /// would depend on what ran before. Replaced, it is the manifest.
    pub(crate) async fn apply_workload(
        &self,
        ground_yaml: &str,
        workload_yaml: &str,
    ) -> Result<()> {
        self.apply_docs(ground_yaml).await?;
        let deploy_yaml = extract_deployment_yaml(workload_yaml)?;
        self.replace_deployment("hanzo", "cloud", deploy_yaml)
            .await?;
        if let Ok(svc_yaml) = extract_service_yaml(workload_yaml) {
            self.apply_service_doc("hanzo", "cloud", svc_yaml).await?;
        }
        Ok(())
    }

    /// Apply each document of a manifest by its own kind. A volume claim is made
    /// once and then left: its size is not something a later run may restate.
    pub(crate) async fn apply_docs(&self, yaml: &str) -> Result<()> {
        for raw in yaml.split("\n---\n") {
            let doc = raw.trim();
            if doc.is_empty() {
                continue;
            }
            let v: serde_json::Value =
                serde_norway::from_str(doc).context("parsing a manifest document")?;
            let s = |ptr: &str| v.pointer(ptr).and_then(|x| x.as_str()).unwrap_or("");
            let (api, kind, name, ns) = (
                s("/apiVersion"),
                s("/kind"),
                s("/metadata/name"),
                s("/metadata/namespace"),
            );
            if kind == "Namespace" {
                self.ensure_namespace(name).await?;
                continue;
            }
            let url = resource_url(&self.server, api, kind, ns, name)?;
            if kind == "PersistentVolumeClaim" {
                let have = self
                    .send_resilient(|c| c.http.get(&url), &format!("reading {kind} {ns}/{name}"))
                    .await?;
                if have.status().is_success() {
                    continue;
                }
            }
            let patch_url = format!("{url}?fieldManager=hanzo-cli&force=true");
            let resp = self
                .send_resilient(
                    |c| {
                        c.http
                            .patch(&patch_url)
                            .header("Content-Type", "application/apply-patch+yaml")
                            .body(doc.to_string())
                    },
                    &format!("applying {kind} {ns}/{name}"),
                )
                .await?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                bail!("applying {kind} {name}: {status}: {}", body.trim());
            }
        }
        Ok(())
    }

    /// Make the Deployment exactly `deploy_yaml`: created when absent, replaced
    /// when present. A replace that races another writer is tried once more.
    pub(crate) async fn replace_deployment(
        &self,
        namespace: &str,
        name: &str,
        deploy_yaml: &str,
    ) -> Result<()> {
        let mut doc: serde_json::Value =
            serde_norway::from_str(deploy_yaml).context("converting deployment YAML to JSON")?;
        let all = format!(
            "{}/apis/apps/v1/namespaces/{namespace}/deployments",
            self.server
        );
        let one = format!("{all}/{name}");
        for attempt in 0..2 {
            let have = self
                .send_resilient(
                    |c| c.http.get(&one),
                    &format!("reading deployment {namespace}/{name}"),
                )
                .await?;
            let resp = if have.status() == reqwest::StatusCode::NOT_FOUND {
                self.send_resilient(
                    |c| c.http.post(&all).json(&doc),
                    &format!("writing deployment {namespace}/{name}"),
                )
                .await?
            } else if have.status().is_success() {
                let live: serde_json::Value =
                    have.json().await.context("decoding the live deployment")?;
                let version = live
                    .pointer("/metadata/resourceVersion")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                doc["metadata"]["resourceVersion"] = version;
                self.send_resilient(
                    |c| c.http.put(&one).json(&doc),
                    &format!("writing deployment {namespace}/{name}"),
                )
                .await?
            } else {
                bail!("k3s GET deployment returned {}", have.status());
            };
            if resp.status().is_success() {
                return Ok(());
            }
            let status = resp.status();
            if status == reqwest::StatusCode::CONFLICT && attempt == 0 {
                continue;
            }
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "writing deployment {namespace}/{name}: {status}: {}",
                body.trim()
            );
        }
        Ok(())
    }

    /// One object, or `None` when the cluster has none by that name.
    pub(crate) async fn get(&self, path: &str) -> Result<Option<serde_json::Value>> {
        let url = format!("{}{path}", self.server);
        let resp = self
            .send_resilient(|c| c.http.get(&url), &format!("reading {path}"))
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            bail!("k3s GET {path} returned {}", resp.status());
        }
        Ok(Some(
            resp.json()
                .await
                .with_context(|| format!("decoding {path}"))?,
        ))
    }

    /// Wait until the Deployment runs what it was last told to: its newest
    /// generation observed, every replica updated, ready, and available. A wait
    /// that runs out says what the pod is doing instead, because "not ready" is
    /// not a reason.
    pub(crate) async fn rollout(
        &self,
        namespace: &str,
        name: &str,
        patience: Duration,
    ) -> Result<()> {
        use std::io::{IsTerminal, Write};

        const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let started = std::time::Instant::now();
        let deadline = started + patience;
        let path = format!("/apis/apps/v1/namespaces/{namespace}/deployments/{name}");
        let selector = format!("app={name}");
        let is_tty = std::io::stderr().is_terminal();
        let mut frame_idx: usize = 0;
        let mut last_probe = started;
        let mut last_log_at = started - Duration::from_secs(30);
        let mut last_logged = String::new();
        let mut detail = String::from("scheduling pod");
        let mut drew_line = false;

        let clear_spinner = |drew: bool| {
            if is_tty && drew {
                let _ = write!(std::io::stderr(), "\r\x1b[2K");
                let _ = std::io::stderr().flush();
            }
        };

        loop {
            let last_err = match self.get(&path).await {
                Ok(Some(d)) if cloud_deployment_ready(&d) => {
                    clear_spinner(drew_line);
                    return Ok(());
                }
                Ok(_) => None,
                Err(e) => Some(e),
            };
            let now = std::time::Instant::now();
            if now >= deadline {
                clear_spinner(drew_line);
                if let Some(e) = last_err {
                    bail!(
                        "{namespace}/{name} is not ready after {}s — last API error: {e:#}",
                        patience.as_secs()
                    );
                }
                bail!(
                    "{namespace}/{name} is not ready after {}s — {}",
                    patience.as_secs(),
                    self.pod_trouble(namespace, &selector).await
                );
            }
            if last_err.is_none() && now.duration_since(last_probe) >= Duration::from_secs(2) {
                last_probe = now;
                if let Some(live) = self.pod_progress(namespace, &selector).await {
                    detail = live;
                }
            }
            let elapsed = now.duration_since(started).as_secs();
            if is_tty {
                let spinner = FRAMES[frame_idx % FRAMES.len()];
                frame_idx = frame_idx.wrapping_add(1);
                let _ = write!(
                    std::io::stderr(),
                    "\r\x1b[2K  {spinner} {name} — {detail} ({elapsed}s)"
                );
                let _ = std::io::stderr().flush();
                drew_line = true;
            } else if detail != last_logged
                || now.duration_since(last_log_at) >= Duration::from_secs(15)
            {
                let _ = writeln!(std::io::stderr(), "  … {name} — {detail} ({elapsed}s)");
                last_logged = detail.clone();
                last_log_at = now;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn pod_progress(&self, namespace: &str, selector: &str) -> Option<String> {
        let pods_path = format!("/api/v1/namespaces/{namespace}/pods?labelSelector={selector}");
        let list = self.get(&pods_path).await.ok()??;
        let pod = list
            .pointer("/items")
            .and_then(|i| i.as_array())?
            .iter()
            .max_by_key(|p| {
                p.pointer("/metadata/creationTimestamp")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            })?;
        let pod_name = pod
            .pointer("/metadata/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let latest_event = if !pod_name.is_empty() {
            let ev_path = format!(
                "/api/v1/namespaces/{namespace}/events?fieldSelector=involvedObject.name={pod_name}"
            );
            self.get(&ev_path)
                .await
                .ok()
                .flatten()
                .and_then(|ev| latest_event_summary(&ev))
        } else {
            None
        };
        Some(format_pod_progress(pod, latest_event.as_deref()))
    }

    /// Plant or refresh the `registry-pull` dockerconfigjson Secret in `hanzo`
    /// and attach it to `ServiceAccount/cloud` over the Kubernetes API.
    pub(crate) async fn ensure_local_ca_secret(&self, cert_pem: &str, key_pem: &str) -> Result<()> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let secret = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": super::LOCAL_CA_SECRET, "namespace": "hanzo" },
            "type": "Opaque",
            "data": {
                "ca.crt": b64.encode(cert_pem.as_bytes()),
                "ca.key": b64.encode(key_pem.as_bytes()),
            }
        });
        let secrets = format!("{}/api/v1/namespaces/hanzo/secrets", self.server);
        let one = format!("{secrets}/{}", super::LOCAL_CA_SECRET);
        let have = self
            .send_resilient(|c| c.http.get(&one), "reading cloud-local-ca secret")
            .await?;
        let resp = if have.status() == reqwest::StatusCode::NOT_FOUND {
            self.send_resilient(
                |c| c.http.post(&secrets).json(&secret),
                "writing cloud-local-ca secret",
            )
            .await?
        } else if have.status().is_success() {
            let live: serde_json::Value = have
                .json()
                .await
                .context("decoding cloud-local-ca secret")?;
            let mut updated = secret;
            updated["metadata"]["resourceVersion"] = live
                .pointer("/metadata/resourceVersion")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            self.send_resilient(
                |c| c.http.put(&one).json(&updated),
                "writing cloud-local-ca secret",
            )
            .await?
        } else {
            bail!("k3s GET cloud-local-ca secret returned {}", have.status());
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("writing cloud-local-ca secret: {status}: {}", body.trim());
        }
        Ok(())
    }

    pub(crate) async fn ensure_pull_secret(&self, dockerconfigjson: &str) -> Result<()> {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(dockerconfigjson);
        let secret = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": super::PULL_SECRET, "namespace": "hanzo" },
            "type": "kubernetes.io/dockerconfigjson",
            "data": { ".dockerconfigjson": encoded }
        });
        let secrets = format!("{}/api/v1/namespaces/hanzo/secrets", self.server);
        let one = format!("{secrets}/{}", super::PULL_SECRET);
        let have = self
            .send_resilient(|c| c.http.get(&one), "reading registry-pull secret")
            .await?;
        let resp = if have.status() == reqwest::StatusCode::NOT_FOUND {
            self.send_resilient(
                |c| c.http.post(&secrets).json(&secret),
                "writing registry-pull secret",
            )
            .await?
        } else if have.status().is_success() {
            let live: serde_json::Value =
                have.json().await.context("decoding registry-pull secret")?;
            let mut updated = secret;
            updated["metadata"]["resourceVersion"] = live
                .pointer("/metadata/resourceVersion")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            self.send_resilient(
                |c| c.http.put(&one).json(&updated),
                "writing registry-pull secret",
            )
            .await?
        } else {
            bail!("k3s GET registry-pull secret returned {}", have.status());
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("writing registry-pull secret: {status}: {}", body.trim());
        }

        let sa_url = format!(
            "{}/api/v1/namespaces/hanzo/serviceaccounts/{}",
            self.server,
            super::manifest::ACCOUNT
        );
        let patch = serde_json::json!({
            "imagePullSecrets": [{ "name": super::PULL_SECRET }]
        });
        let sa = self
            .send_resilient(
                |c| {
                    c.http
                        .patch(&sa_url)
                        .header("Content-Type", "application/strategic-merge-patch+json")
                        .json(&patch)
                },
                "attaching registry-pull secret to cloud serviceaccount",
            )
            .await?;
        if !sa.status().is_success() {
            let status = sa.status();
            let body = sa.text().await.unwrap_or_default();
            bail!(
                "patching cloud serviceaccount pull secret: {status}: {}",
                body.trim()
            );
        }
        Ok(())
    }

    /// Why the pods behind a selector are not running, in the kubelet's own words.
    pub(crate) async fn pod_trouble(&self, namespace: &str, selector: &str) -> String {
        let path = format!("/api/v1/namespaces/{namespace}/pods?labelSelector={selector}");
        let Ok(Some(list)) = self.get(&path).await else {
            return "its pods could not be read".into();
        };
        let mut said = Vec::new();
        for pod in list
            .pointer("/items")
            .and_then(|i| i.as_array())
            .into_iter()
            .flatten()
        {
            let name = pod
                .pointer("/metadata/name")
                .and_then(|x| x.as_str())
                .unwrap_or("?");
            let phase = pod
                .pointer("/status/phase")
                .and_then(|x| x.as_str())
                .unwrap_or("?");
            let mut why = String::new();
            for c in pod
                .pointer("/status/containerStatuses")
                .and_then(|x| x.as_array())
                .into_iter()
                .flatten()
            {
                for state in ["waiting", "terminated"] {
                    if let Some(st) = c.pointer(&format!("/state/{state}")) {
                        let g = |k: &str| st.get(k).and_then(|x| x.as_str()).unwrap_or("");
                        why = format!(" {} {}", g("reason"), g("message"));
                    }
                }
            }
            if why.is_empty() {
                for c in pod
                    .pointer("/status/conditions")
                    .and_then(|x| x.as_array())
                    .into_iter()
                    .flatten()
                {
                    if c.get("status").and_then(|x| x.as_str()) == Some("False") {
                        let g = |k: &str| c.get(k).and_then(|x| x.as_str()).unwrap_or("");
                        why = format!(" {} {}", g("reason"), g("message"));
                        break;
                    }
                }
            }
            said.push(format!("pod {name} is {phase}:{}", why.trim_end()));
        }
        if said.is_empty() {
            "it has no pod".into()
        } else {
            said.join("; ")
        }
    }

    /// Whether `user` may do this, asked of the API server itself
    /// (a SubjectAccessReview), so a grant is checked the way it is enforced.
    pub(crate) async fn allowed(
        &self,
        user: &str,
        verb: &str,
        group: &str,
        resource: &str,
        namespace: &str,
    ) -> Result<bool> {
        let body = serde_json::json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": {
                "user": user,
                "resourceAttributes": {
                    "verb": verb, "group": group, "resource": resource, "namespace": namespace
                }
            }
        });
        let sar_url = format!(
            "{}/apis/authorization.k8s.io/v1/subjectaccessreviews",
            self.server
        );
        let resp = self
            .send_resilient(
                |c| c.http.post(&sar_url).json(&body),
                "asking the API server about a grant",
            )
            .await?;
        if !resp.status().is_success() {
            bail!("k3s POST subjectaccessreviews returned {}", resp.status());
        }
        let v: serde_json::Value = resp.json().await.context("decoding the review")?;
        Ok(v.pointer("/status/allowed")
            .and_then(|x| x.as_bool())
            .unwrap_or(false))
    }

    /// Whether the currently authenticated kubeconfig caller may perform an action
    /// (`SelfSubjectAccessReview`), without requiring a hardcoded username.
    pub(crate) async fn self_allowed(
        &self,
        verb: &str,
        group: &str,
        resource: &str,
        namespace: &str,
    ) -> Result<bool> {
        let mut attrs = serde_json::json!({
            "verb": verb,
            "group": group,
            "resource": resource,
        });
        if !namespace.is_empty() {
            attrs["namespace"] = serde_json::Value::String(namespace.to_string());
        }
        let body = serde_json::json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectAccessReview",
            "spec": { "resourceAttributes": attrs }
        });
        let sar_url = format!(
            "{}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            self.server
        );
        let resp = self
            .send_resilient(
                |c| c.http.post(&sar_url).json(&body),
                "asking the API server about caller RBAC",
            )
            .await?;
        if !resp.status().is_success() {
            bail!(
                "k3s POST selfsubjectaccessreviews returned {}",
                resp.status()
            );
        }
        let v: serde_json::Value = resp.json().await.context("decoding self access review")?;
        Ok(v.pointer("/status/allowed")
            .and_then(|x| x.as_bool())
            .unwrap_or(false))
    }

    /// Apply a multi-document YAML bundle (`Namespace`, `Deployment`, `Service`)
    /// for an isolated application namespace (`hanzo-app-<slug>`) or platform service.
    pub(crate) async fn apply_manifest_bundle(&self, namespace: &str, yaml: &str) -> Result<()> {
        self.ensure_namespace(namespace).await?;
        for raw_doc in yaml.split("\n---\n") {
            let trimmed = raw_doc.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: serde_json::Value =
                serde_norway::from_str(trimmed).context("parsing manifest document")?;
            let kind = parsed.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let name = parsed
                .pointer("/metadata/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let doc_ns = parsed
                .pointer("/metadata/namespace")
                .and_then(|v| v.as_str())
                .unwrap_or(namespace);
            match kind {
                "Namespace" if !name.is_empty() => {
                    self.ensure_namespace(name).await?;
                }
                "Deployment" if !name.is_empty() => {
                    self.apply_deployment_doc(doc_ns, name, trimmed).await?;
                }
                "Service" if !name.is_empty() => {
                    self.apply_service_doc(doc_ns, name, trimmed).await?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Read recent pod logs for `label_selector` (e.g. `app=solar-crm`) in `namespace`.
    pub(crate) async fn pod_logs(
        &self,
        namespace: &str,
        label_selector: &str,
        tail_lines: u32,
    ) -> Result<String> {
        let pods_url = format!(
            "{}/api/v1/namespaces/{namespace}/pods?labelSelector={label_selector}",
            self.server
        );
        let resp = self
            .send_resilient(
                |c| c.http.get(&pods_url),
                &format!("listing pods in {namespace}"),
            )
            .await?;
        if !resp.status().is_success() {
            bail!("k3s GET pods returned {}", resp.status());
        }
        let v: serde_json::Value = resp.json().await.context("decoding pod list")?;
        let pod_name = v
            .pointer("/items/0/metadata/name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                anyhow!("no pods found in namespace `{namespace}` matching `{label_selector}`")
            })?;
        let log_url = format!(
            "{}/api/v1/namespaces/{namespace}/pods/{pod_name}/log?tailLines={tail_lines}",
            self.server
        );
        let log_resp = self
            .send_resilient(
                |c| c.http.get(&log_url),
                &format!("reading pod logs for {namespace}/{pod_name}"),
            )
            .await?;
        if !log_resp.status().is_success() {
            bail!("k3s GET pod log returned {}", log_resp.status());
        }
        Ok(log_resp.text().await.unwrap_or_default())
    }
}

pub(crate) fn extract_deployment_yaml(workload_yaml: &str) -> Result<&str> {
    workload_yaml
        .split("\n---\n")
        .find(|doc| doc.contains("kind: Deployment"))
        .map(str::trim)
        .filter(|doc| !doc.is_empty())
        .ok_or_else(|| anyhow!("workload manifest missing Deployment document"))
}

pub(crate) fn extract_service_yaml(workload_yaml: &str) -> Result<&str> {
    workload_yaml
        .split("\n---\n")
        .find(|doc| doc.contains("kind: Service"))
        .map(str::trim)
        .filter(|doc| !doc.is_empty())
        .ok_or_else(|| anyhow!("workload manifest missing Service document"))
}

/// The API path of one object, from what its own manifest says it is. The kinds are
/// the ones this CLI writes; anything else is a manifest it has no business applying.
pub(crate) fn resource_url(
    server: &str,
    api_version: &str,
    kind: &str,
    namespace: &str,
    name: &str,
) -> Result<String> {
    let (plural, namespaced) = match kind {
        "ServiceAccount" => ("serviceaccounts", true),
        "Service" => ("services", true),
        "PersistentVolumeClaim" => ("persistentvolumeclaims", true),
        "Deployment" => ("deployments", true),
        "Role" => ("roles", true),
        "RoleBinding" => ("rolebindings", true),
        "ClusterRole" => ("clusterroles", false),
        "ClusterRoleBinding" => ("clusterrolebindings", false),
        other => bail!("no API path for a {other}"),
    };
    if name.is_empty() {
        bail!("a {kind} with no name");
    }
    let root = if api_version.contains('/') {
        format!("{server}/apis/{api_version}")
    } else {
        format!("{server}/api/{api_version}")
    };
    Ok(match (namespaced, namespace) {
        (true, "") => bail!("{kind} {name} names no namespace"),
        (true, ns) => format!("{root}/namespaces/{ns}/{plural}/{name}"),
        (false, _) => format!("{root}/{plural}/{name}"),
    })
}

/// The replicas a Scale object states. Kubernetes leaves `spec.replicas` OUT of the
/// document when it is zero, so an absent field is a Deployment scaled to nothing
/// and not the absence of a Deployment — that is a 404, and the caller's `None`.
/// Read the other way, `hanzo up` after `hanzo down` found "no Deployment" and
/// deployed its default image over whatever the stopped one named.
pub(crate) fn scale_replicas(scale: &serde_json::Value) -> u32 {
    scale
        .pointer("/spec/replicas")
        .and_then(|r| r.as_u64())
        .unwrap_or(0) as u32
}

pub(crate) fn is_transient_apiserver_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::GATEWAY_TIMEOUT
    )
}

pub(crate) fn is_transient_kube_error_msg(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    [
        "tls handshake eof",
        "unexpected eof",
        "connection reset",
        "connection refused",
        "broken pipe",
        "connection closed before message completed",
        "incomplete message",
        "pool is closed",
        "timed out",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_transient_kube_error(err: &reqwest::Error) -> bool {
    err.is_connect() || err.is_timeout() || is_transient_kube_error_msg(&format!("{err:#}"))
}

/// Whether a Deployment's current generation is observed and all desired
/// replicas are updated, ready, and available with no stale terminating pods.
pub(crate) fn cloud_deployment_ready(d: &serde_json::Value) -> bool {
    let n = |ptr: &str| d.pointer(ptr).and_then(|x| x.as_i64()).unwrap_or(0);
    let generation = n("/metadata/generation");
    let want = n("/spec/replicas");
    generation > 0
        && want > 0
        && n("/status/observedGeneration") >= generation
        && n("/status/updatedReplicas") == want
        && n("/status/readyReplicas") == want
        && n("/status/availableReplicas") == want
        && n("/status/replicas") == want
}

pub(crate) fn latest_event_summary(events: &serde_json::Value) -> Option<String> {
    let items = events.pointer("/items").and_then(|i| i.as_array())?;
    let latest = items.iter().max_by_key(|e| {
        e.get("lastTimestamp")
            .or_else(|| e.get("eventTime"))
            .or_else(|| e.pointer("/metadata/creationTimestamp"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
    })?;
    let reason = latest.get("reason").and_then(|v| v.as_str()).unwrap_or("");
    let message = latest.get("message").and_then(|v| v.as_str()).unwrap_or("");
    match reason {
        "Pulling" => {
            let img = message
                .split('"')
                .nth(1)
                .map(|s| s.split('@').next().unwrap_or(s))
                .unwrap_or("image");
            Some(format!("pulling {img}"))
        }
        "Pulled" => Some("image pulled, creating container".into()),
        "Created" | "Started" => Some("container started, waiting for /readyz".into()),
        "Failed" | "BackOff" | "FailedScheduling" => {
            let trimmed = message.trim();
            let short: String = trimmed.chars().take(90).collect();
            Some(format!("{reason}: {short}"))
        }
        _ => None,
    }
}

pub(crate) fn format_pod_progress(pod: &serde_json::Value, latest_event: Option<&str>) -> String {
    if let Some(statuses) = pod
        .pointer("/status/containerStatuses")
        .and_then(|v| v.as_array())
    {
        for c in statuses {
            if let Some(w) = c.pointer("/state/waiting") {
                let reason = w.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                let msg = w
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if reason == "ContainerCreating" {
                    if let Some(ev) = latest_event {
                        return ev.to_string();
                    }
                    return "creating container (pulling image if uncached)".into();
                }
                if !reason.is_empty() {
                    if msg.is_empty() {
                        return reason.to_string();
                    }
                    let short: String = msg.chars().take(80).collect();
                    return format!("{reason}: {short}");
                }
            }
            if c.pointer("/state/running").is_some() {
                let ready = c.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
                if ready {
                    return "ready".into();
                }
                return "running, waiting for /readyz".into();
            }
        }
    }
    if let Some(ev) = latest_event {
        return ev.to_string();
    }
    let phase = pod
        .pointer("/status/phase")
        .and_then(|v| v.as_str())
        .unwrap_or("Pending");
    format!("pod {phase}")
}
