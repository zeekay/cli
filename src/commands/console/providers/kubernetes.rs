//! Native Kubernetes provider for `hanzo console` (K9s-equivalent resource browser).
//! Reuses `crate::commands::up::kube::KubeClient`.

use crate::commands::up::kube::KubeClient;
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ResourceKind {
    Pods,
    Nodes,
    Deployments,
    StatefulSets,
    DaemonSets,
    ReplicaSets,
    Services,
    Ingresses,
    Jobs,
    CronJobs,
    Namespaces,
    PersistentVolumes,
    PersistentVolumeClaims,
    ConfigMaps,
    Secrets,
    Events,
    Crds,
    HelmReleases,
    Rbac,
}

impl ResourceKind {
    pub const ALL: [ResourceKind; 19] = [
        Self::Pods,
        Self::Nodes,
        Self::Deployments,
        Self::StatefulSets,
        Self::DaemonSets,
        Self::ReplicaSets,
        Self::Services,
        Self::Ingresses,
        Self::Jobs,
        Self::CronJobs,
        Self::Namespaces,
        Self::PersistentVolumes,
        Self::PersistentVolumeClaims,
        Self::ConfigMaps,
        Self::Secrets,
        Self::Events,
        Self::Crds,
        Self::HelmReleases,
        Self::Rbac,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Pods => "pods",
            Self::Nodes => "nodes",
            Self::Deployments => "deployments",
            Self::StatefulSets => "statefulsets",
            Self::DaemonSets => "daemonsets",
            Self::ReplicaSets => "replicasets",
            Self::Services => "services",
            Self::Ingresses => "ingresses",
            Self::Jobs => "jobs",
            Self::CronJobs => "cronjobs",
            Self::Namespaces => "namespaces",
            Self::PersistentVolumes => "pv",
            Self::PersistentVolumeClaims => "pvc",
            Self::ConfigMaps => "configmaps",
            Self::Secrets => "secrets",
            Self::Events => "events",
            Self::Crds => "crds",
            Self::HelmReleases => "helm",
            Self::Rbac => "rbac",
        }
    }

    pub fn from_alias(alias: &str) -> Option<Self> {
        match alias.trim().to_ascii_lowercase().as_str() {
            "po" | "pod" | "pods" => Some(Self::Pods),
            "no" | "node" | "nodes" => Some(Self::Nodes),
            "dp" | "dep" | "deploy" | "deployment" | "deployments" => Some(Self::Deployments),
            "sts" | "statefulset" | "statefulsets" => Some(Self::StatefulSets),
            "ds" | "daemonset" | "daemonsets" => Some(Self::DaemonSets),
            "rs" | "replicaset" | "replicasets" => Some(Self::ReplicaSets),
            "svc" | "service" | "services" => Some(Self::Services),
            "ing" | "ingress" | "ingresses" => Some(Self::Ingresses),
            "job" | "jobs" => Some(Self::Jobs),
            "cj" | "cronjob" | "cronjobs" => Some(Self::CronJobs),
            "ns" | "namespace" | "namespaces" => Some(Self::Namespaces),
            "pv" | "persistentvolume" | "persistentvolumes" => Some(Self::PersistentVolumes),
            "pvc" | "persistentvolumeclaim" | "persistentvolumeclaims" => {
                Some(Self::PersistentVolumeClaims)
            }
            "cm" | "configmap" | "configmaps" => Some(Self::ConfigMaps),
            "sec" | "secret" | "secrets" => Some(Self::Secrets),
            "ev" | "event" | "events" => Some(Self::Events),
            "crd" | "crds" | "customresourcedefinitions" => Some(Self::Crds),
            "helm" | "hm" | "releases" => Some(Self::HelmReleases),
            "rbac" | "roles" | "clusterroles" => Some(Self::Rbac),
            _ => None,
        }
    }

    /// Whether the console deletes one of this kind. A namespace takes everything
    /// in it, a node, a volume or a CRD takes what depends on it: those are done
    /// with `kubectl` on purpose, not from a list.
    pub fn deletable(self) -> bool {
        !matches!(
            self,
            Self::Namespaces | Self::Nodes | Self::PersistentVolumes | Self::Crds
        )
    }

    pub fn is_cluster_scoped(self) -> bool {
        matches!(
            self,
            Self::Nodes | Self::Namespaces | Self::PersistentVolumes | Self::Crds | Self::Rbac
        )
    }

    pub fn list_path(self, namespace: Option<&str>) -> String {
        let ns_prefix = |base: &str, res: &str| match namespace {
            Some(ns) if !ns.is_empty() && ns != "all" => format!("{base}/namespaces/{ns}/{res}"),
            _ => format!("{base}/{res}"),
        };
        match self {
            Self::Pods => ns_prefix("/api/v1", "pods"),
            Self::Nodes => "/api/v1/nodes".to_string(),
            Self::Deployments => ns_prefix("/apis/apps/v1", "deployments"),
            Self::StatefulSets => ns_prefix("/apis/apps/v1", "statefulsets"),
            Self::DaemonSets => ns_prefix("/apis/apps/v1", "daemonsets"),
            Self::ReplicaSets => ns_prefix("/apis/apps/v1", "replicasets"),
            Self::Services => ns_prefix("/api/v1", "services"),
            Self::Ingresses => ns_prefix("/apis/networking.k8s.io/v1", "ingresses"),
            Self::Jobs => ns_prefix("/apis/batch/v1", "jobs"),
            Self::CronJobs => ns_prefix("/apis/batch/v1", "cronjobs"),
            Self::Namespaces => "/api/v1/namespaces".to_string(),
            Self::PersistentVolumes => "/api/v1/persistentvolumes".to_string(),
            Self::PersistentVolumeClaims => ns_prefix("/api/v1", "persistentvolumeclaims"),
            Self::ConfigMaps => ns_prefix("/api/v1", "configmaps"),
            Self::Secrets => ns_prefix("/api/v1", "secrets"),
            Self::Events => ns_prefix("/api/v1", "events"),
            Self::Crds => "/apis/apiextensions.k8s.io/v1/customresourcedefinitions".to_string(),
            Self::HelmReleases => {
                let p = ns_prefix("/api/v1", "secrets");
                format!("{p}?labelSelector=owner%3Dhelm")
            }
            Self::Rbac => "/apis/rbac.authorization.k8s.io/v1/clusterroles".to_string(),
        }
    }

    pub fn item_path(self, namespace: &str, name: &str) -> String {
        match self {
            Self::Pods => format!("/api/v1/namespaces/{namespace}/pods/{name}"),
            Self::Nodes => format!("/api/v1/nodes/{name}"),
            Self::Deployments => format!("/apis/apps/v1/namespaces/{namespace}/deployments/{name}"),
            Self::StatefulSets => {
                format!("/apis/apps/v1/namespaces/{namespace}/statefulsets/{name}")
            }
            Self::DaemonSets => format!("/apis/apps/v1/namespaces/{namespace}/daemonsets/{name}"),
            Self::ReplicaSets => {
                format!("/apis/apps/v1/namespaces/{namespace}/replicasets/{name}")
            }
            Self::Services => format!("/api/v1/namespaces/{namespace}/services/{name}"),
            Self::Ingresses => {
                format!("/apis/networking.k8s.io/v1/namespaces/{namespace}/ingresses/{name}")
            }
            Self::Jobs => format!("/apis/batch/v1/namespaces/{namespace}/jobs/{name}"),
            Self::CronJobs => format!("/apis/batch/v1/namespaces/{namespace}/cronjobs/{name}"),
            Self::Namespaces => format!("/api/v1/namespaces/{name}"),
            Self::PersistentVolumes => format!("/api/v1/persistentvolumes/{name}"),
            Self::PersistentVolumeClaims => {
                format!("/api/v1/namespaces/{namespace}/persistentvolumeclaims/{name}")
            }
            Self::ConfigMaps => format!("/api/v1/namespaces/{namespace}/configmaps/{name}"),
            Self::Secrets | Self::HelmReleases => {
                format!("/api/v1/namespaces/{namespace}/secrets/{name}")
            }
            Self::Events => format!("/api/v1/namespaces/{namespace}/events/{name}"),
            Self::Crds => {
                format!("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}")
            }
            Self::Rbac => format!("/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceRow {
    pub kind: ResourceKind,
    pub namespace: String,
    pub name: String,
    pub ready: String,
    pub status: String,
    pub restarts: u64,
    pub node: String,
    pub age: String,
    pub detail: String,
    pub unhealthy: bool,
    pub owner: String,
    /// `metadata.uid`: what a cgroup names a Pod by.
    #[serde(skip)]
    pub uid: String,
    /// Runtime ids of a Pod's containers: what a cgroup names a container by.
    #[serde(skip)]
    pub containers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredApi {
    pub group_version: String,
    pub resource: String,
    pub kind: String,
    pub namespaced: bool,
}

#[derive(Debug, Clone, Serialize)]
pub enum ClusterHealth {
    Connected,
    Degraded(String),
    Unauthorized(String),
    Offline(String),
}

#[derive(Clone)]
pub struct KubeProvider {
    pub kubeconfig_path: Option<PathBuf>,
    pub context_name: String,
    pub available_contexts: Vec<String>,
    pub server: String,
    client: Option<KubeClient>,
    pub health: ClusterHealth,
}

impl KubeProvider {
    pub fn connect(requested_context: Option<&str>) -> Self {
        let env_kc = std::env::var("KUBECONFIG").ok();
        let home = dirs::home_dir();

        // Where the cluster comes from never depends on what answers right now: the
        // `KUBECONFIG` files, then Hanzo's canonical `~/.hanzo/kube.yml`, then
        // legacy `~/.kube/hanzo.yaml`, `~/.kube/hanzo-aws.yaml`, and kubectl's
        // `~/.kube/config`; the first one that reads names the current context.
        let mut candidates: Vec<PathBuf> = env_kc
            .iter()
            .flat_map(|v| v.split(':'))
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .collect();
        if let Some(h) = &home {
            for rel in [
                ".hanzo/kube.yml",
                ".kube/hanzo.yaml",
                ".kube/hanzo-aws.yaml",
                ".kube/config",
            ] {
                candidates.push(h.join(rel));
            }
        }
        let mut seen = std::collections::HashSet::new();
        candidates.retain(|p| p.is_file() && seen.insert(p.clone()));

        for path in candidates {
            let yaml = match std::fs::read_to_string(&path) {
                Ok(y) => y,
                Err(_) => continue,
            };
            let contexts = KubeClient::list_kubeconfig_contexts(&yaml);
            if let Some(want) = requested_context {
                if !contexts.iter().any(|c| c == want) {
                    continue;
                }
            }
            match KubeClient::from_kubeconfig_context(&path, requested_context) {
                Ok((client, ctx, _ns)) => {
                    let server = client.server.clone();
                    return Self {
                        kubeconfig_path: Some(path),
                        context_name: ctx,
                        available_contexts: contexts,
                        server,
                        client: Some(client),
                        health: ClusterHealth::Connected,
                    };
                }
                Err(e) => {
                    let mut down =
                        Self::offline(requested_context.unwrap_or("default"), &format!("{e:#}"));
                    down.kubeconfig_path = Some(path);
                    down.available_contexts = contexts;
                    return down;
                }
            }
        }

        Self::offline(
            requested_context.unwrap_or("none"),
            "no readable kubeconfig found",
        )
    }

    /// A provider with no cluster behind it: every read fails and the health says why.
    pub fn offline(context: &str, why: &str) -> Self {
        Self {
            kubeconfig_path: None,
            context_name: context.to_string(),
            available_contexts: Vec::new(),
            server: String::new(),
            client: None,
            health: ClusterHealth::Offline(why.to_string()),
        }
    }

    pub fn client(&self) -> Result<&KubeClient> {
        self.client
            .as_ref()
            .ok_or_else(|| anyhow!("kubernetes client unavailable"))
    }

    pub async fn list(
        &mut self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> Result<Vec<ResourceRow>> {
        let direct_err = match self.client() {
            Ok(client) => {
                let path = kind.list_path(namespace);
                match client.get_json_once(&path).await {
                    Ok(val) => {
                        self.health = ClusterHealth::Connected;
                        let items = val
                            .get("items")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let mut rows: Vec<ResourceRow> =
                            items.iter().map(|item| parse_row(kind, item)).collect();
                        rows.sort_by(|a, b| {
                            b.unhealthy
                                .cmp(&a.unhealthy)
                                .then_with(|| a.namespace.cmp(&b.namespace))
                                .then_with(|| a.name.cmp(&b.name))
                        });
                        return Ok(rows);
                    }
                    Err(e) => e,
                }
            }
            Err(e) => e,
        };

        // Fallback to local hanzod ZAP `/v1/cluster/workloads` when direct k8s API is unreachable.
        if let Ok(rows) = hanzod_rows(kind, namespace).await {
            if !rows.is_empty() || matches!(kind, ResourceKind::Pods | ResourceKind::Nodes) {
                self.health = ClusterHealth::Connected;
                return Ok(rows);
            }
        }

        let msg = format!("{direct_err:#}");
        if msg.contains("HTTP 401") || msg.contains("HTTP 403") {
            self.health = ClusterHealth::Unauthorized(msg.clone());
        } else {
            self.health = ClusterHealth::Degraded(msg.clone());
        }
        Err(direct_err)
    }

    /// Pods for a census: the cluster's own answer, else the one hanzod serves at
    /// `/v1/cluster/workloads` to a machine that holds no credentials for the API.
    pub async fn census_pods(&mut self, namespace: Option<&str>) -> Vec<ResourceRow> {
        self.list(ResourceKind::Pods, namespace)
            .await
            .unwrap_or_default()
    }

    /// Dynamic API discovery across `/api/v1` and `/apis` (including CRDs).
    pub async fn discover_apis(&self) -> Result<Vec<DiscoveredApi>> {
        let client = self.client()?;
        let mut out = Vec::new();
        if let Ok(core) = client.get_json_once("/api/v1").await {
            if let Some(arr) = core.get("resources").and_then(|v| v.as_array()) {
                for r in arr {
                    let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if name.is_empty() || name.contains('/') {
                        continue;
                    }
                    out.push(DiscoveredApi {
                        group_version: "v1".to_string(),
                        resource: name.to_string(),
                        kind: r
                            .get("kind")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        namespaced: r
                            .get("namespaced")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true),
                    });
                }
            }
        }
        if let Ok(groups) = client.get_json_once("/apis").await {
            if let Some(arr) = groups.get("groups").and_then(|v| v.as_array()) {
                for g in arr.iter().take(16) {
                    if let Some(gv) = g
                        .get("preferredVersion")
                        .and_then(|p| p.get("groupVersion"))
                        .and_then(|v| v.as_str())
                    {
                        if let Ok(list) = client.get_json_once(&format!("/apis/{gv}")).await {
                            if let Some(res) = list.get("resources").and_then(|v| v.as_array()) {
                                for r in res {
                                    let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                    if name.is_empty() || name.contains('/') {
                                        continue;
                                    }
                                    out.push(DiscoveredApi {
                                        group_version: gv.to_string(),
                                        resource: name.to_string(),
                                        kind: r
                                            .get("kind")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string(),
                                        namespaced: r
                                            .get("namespaced")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(true),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Fetch YAML representation of a resource, ALWAYS redacting Secret `.data` and `.stringData`.
    pub async fn get_yaml(
        &self,
        kind: ResourceKind,
        namespace: &str,
        name: &str,
    ) -> Result<String> {
        let client = self.client()?;
        let mut val = client
            .get_json_once(&kind.item_path(namespace, name))
            .await?;
        redact_secrets(&mut val);
        Ok(serde_norway::to_string(&val)?)
    }

    pub async fn describe(
        &self,
        kind: ResourceKind,
        namespace: &str,
        name: &str,
    ) -> Result<String> {
        let client = self.client()?;
        let mut val = client
            .get_json_once(&kind.item_path(namespace, name))
            .await?;
        redact_secrets(&mut val);
        let mut lines = Vec::new();
        let meta = val.get("metadata").cloned().unwrap_or(Value::Null);
        lines.push(format!("Kind:       {}", kind.title()));
        lines.push(format!(
            "Name:       {}",
            meta.get("name").and_then(|v| v.as_str()).unwrap_or(name)
        ));
        if !namespace.is_empty() {
            lines.push(format!("Namespace:  {namespace}"));
        }
        if let Some(uid) = meta.get("uid").and_then(|v| v.as_str()) {
            lines.push(format!("UID:        {uid}"));
        }
        if let Some(ts) = meta.get("creationTimestamp").and_then(|v| v.as_str()) {
            lines.push(format!("Created:    {ts} ({})", format_age(ts)));
        }
        if let Some(owners) = meta.get("ownerReferences").and_then(|v| v.as_array()) {
            let joined: Vec<String> = owners
                .iter()
                .map(|o| {
                    format!(
                        "{}/{}",
                        o.get("kind").and_then(|v| v.as_str()).unwrap_or("?"),
                        o.get("name").and_then(|v| v.as_str()).unwrap_or("?")
                    )
                })
                .collect();
            if !joined.is_empty() {
                lines.push(format!("Owners:     {}", joined.join(", ")));
            }
        }
        if let Some(spec) = val.get("spec") {
            if let Some(node) = spec.get("nodeName").and_then(|v| v.as_str()) {
                lines.push(format!("Node:       {node}"));
            }
            if let Some(cs) = spec.get("containers").and_then(|v| v.as_array()) {
                lines.push("Containers:".to_string());
                for c in cs {
                    lines.push(format!(
                        "  - {} ({})",
                        c.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                        c.get("image").and_then(|v| v.as_str()).unwrap_or("?")
                    ));
                }
            }
        }
        if let Some(status) = val.get("status") {
            if let Some(phase) = status.get("phase").and_then(|v| v.as_str()) {
                lines.push(format!("Phase:      {phase}"));
            }
            if let Some(conds) = status.get("conditions").and_then(|v| v.as_array()) {
                lines.push("Conditions:".to_string());
                for c in conds {
                    let t = c.get("type").and_then(|v| v.as_str()).unwrap_or("?");
                    let s = c.get("status").and_then(|v| v.as_str()).unwrap_or("?");
                    let m = c.get("message").and_then(|v| v.as_str()).unwrap_or("");
                    if m.is_empty() {
                        lines.push(format!("  {t:<20} {s}"));
                    } else {
                        lines.push(format!("  {t:<20} {s}  ({m})"));
                    }
                }
            }
        }
        // Attach related recent events for this object.
        if !namespace.is_empty() {
            let ev_path = format!(
                "/api/v1/namespaces/{namespace}/events?fieldSelector=involvedObject.name%3D{name}"
            );
            if let Ok(evs) = client.get_json_once(&ev_path).await {
                if let Some(arr) = evs.get("items").and_then(|v| v.as_array()) {
                    if !arr.is_empty() {
                        lines.push("\nEvents:".to_string());
                        for e in arr.iter().rev().take(12) {
                            let etype = e.get("type").and_then(|v| v.as_str()).unwrap_or("Normal");
                            let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                            let msg = e.get("message").and_then(|v| v.as_str()).unwrap_or("");
                            lines.push(format!("  [{etype}] {reason}: {msg}"));
                        }
                    }
                }
            }
        }
        Ok(lines.join("\n"))
    }

    pub async fn logs(
        &self,
        namespace: &str,
        pod: &str,
        container: Option<&str>,
        previous: bool,
        tail_lines: usize,
    ) -> Result<String> {
        let client = self.client()?;
        client
            .pod_logs_opts(namespace, pod, container, previous, tail_lines)
            .await
    }

    pub async fn restart_workload(
        &self,
        kind: ResourceKind,
        namespace: &str,
        name: &str,
        read_only: bool,
    ) -> Result<String> {
        if read_only {
            bail!("read-only mode is active; pass --allow-mutations to restart workloads");
        }
        if !matches!(
            kind,
            ResourceKind::Deployments | ResourceKind::StatefulSets | ResourceKind::DaemonSets
        ) {
            bail!("restart is only supported for deployments, statefulsets, and daemonsets");
        }
        let client = self.client()?;
        let allowed = client
            .self_allowed("patch", "apps", kind.title(), namespace)
            .await
            .unwrap_or(false);
        if !allowed {
            bail!(
                "RBAC denied: cannot patch {} in namespace {namespace}",
                kind.title()
            );
        }
        let ts = Utc::now().to_rfc3339();
        let body = serde_json::json!({
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": ts
                        }
                    }
                }
            }
        });
        client
            .patch_merge(&kind.item_path(namespace, name), &body)
            .await?;
        Ok(format!("restarted {}/{name} in {namespace}", kind.title()))
    }

    pub async fn delete_resource(
        &self,
        kind: ResourceKind,
        namespace: &str,
        name: &str,
        read_only: bool,
    ) -> Result<String> {
        if read_only {
            bail!("read-only mode is active; pass --allow-mutations to delete resources");
        }
        if !kind.deletable() {
            bail!("the console does not delete {}; use kubectl", kind.title());
        }
        let client = self.client()?;
        let group = match kind {
            ResourceKind::Deployments
            | ResourceKind::StatefulSets
            | ResourceKind::DaemonSets
            | ResourceKind::ReplicaSets => "apps",
            ResourceKind::Ingresses => "networking.k8s.io",
            ResourceKind::Jobs | ResourceKind::CronJobs => "batch",
            _ => "",
        };
        let allowed = client
            .self_allowed("delete", group, kind.title(), namespace)
            .await
            .unwrap_or(false);
        if !allowed {
            bail!(
                "RBAC denied: cannot delete {} in namespace {namespace}",
                kind.title()
            );
        }
        client.delete_path(&kind.item_path(namespace, name)).await?;
        Ok(format!("deleted {}/{name} in {namespace}", kind.title()))
    }
}

/// Redact `.data` and `.stringData` values from Secret objects so `hanzo console`
/// never leaks raw secret payloads into YAML views or logs.
pub fn redact_secrets(val: &mut Value) {
    let is_secret = val
        .get("kind")
        .and_then(|v| v.as_str())
        .is_some_and(|k| k.eq_ignore_ascii_case("Secret"));
    if is_secret {
        for field in ["data", "stringData"] {
            if let Some(obj) = val.get_mut(field).and_then(|v| v.as_object_mut()) {
                for (_, v) in obj.iter_mut() {
                    *v = Value::String("<redacted>".to_string());
                }
            }
        }
        if let Some(ann) = val
            .get_mut("metadata")
            .and_then(|m| m.get_mut("annotations"))
            .and_then(|a| a.as_object_mut())
        {
            ann.remove("kubectl.kubernetes.io/last-applied-configuration");
        }
    }
}

/// Kubernetes resource rows from `GET /v1/cluster/workloads` on the local hanzod, over its socket.
/// Never starts a daemon: no socket, no rows.
#[cfg(unix)]
async fn hanzod_rows(kind: ResourceKind, namespace: Option<&str>) -> Result<Vec<ResourceRow>> {
    let sock = crate::commands::host::zap_socket()?;
    if std::fs::symlink_metadata(&sock).is_err() {
        bail!("no hanzod socket at {}", sock.display());
    }
    let mut cfg = crate::config::Config::load(None)?;
    let token = crate::commands::daemon::bearer(&mut cfg).await?;
    let reply = crate::zap::send(
        &sock,
        &hanzo_client::Method::GET,
        "/v1/cluster/workloads",
        &token,
        None,
    )
    .await?;
    if !(200..300).contains(&reply.status) {
        bail!("hanzod /v1/cluster/workloads answered {}", reply.status);
    }
    Ok(hanzod_rows_from_body(&reply.body, kind, namespace))
}

#[cfg(not(unix))]
async fn hanzod_rows(_kind: ResourceKind, _namespace: Option<&str>) -> Result<Vec<ResourceRow>> {
    bail!("hanzod serves its cluster over a unix socket")
}

#[cfg(any(unix, test))]
fn k8s_kind_name(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Pods => "Pod",
        ResourceKind::Nodes => "Node",
        ResourceKind::Deployments => "Deployment",
        ResourceKind::StatefulSets => "StatefulSet",
        ResourceKind::DaemonSets => "DaemonSet",
        ResourceKind::ReplicaSets => "ReplicaSet",
        ResourceKind::Services => "Service",
        ResourceKind::Ingresses => "Ingress",
        ResourceKind::Jobs => "Job",
        ResourceKind::CronJobs => "CronJob",
        ResourceKind::Namespaces => "Namespace",
        ResourceKind::PersistentVolumes => "PersistentVolume",
        ResourceKind::PersistentVolumeClaims => "PersistentVolumeClaim",
        ResourceKind::ConfigMaps => "ConfigMap",
        ResourceKind::Secrets => "Secret",
        ResourceKind::Events => "Event",
        ResourceKind::Crds => "CustomResourceDefinition",
        ResourceKind::HelmReleases => "HelmChart",
        ResourceKind::Rbac => "ClusterRole",
    }
}

/// Extract rows for `kind` from a `{"workloads": {"items": [...]}}` hanzod answer.
/// For `Nodes`, synthesizes node summaries from pod `spec.nodeName` when explicit
/// `Node` objects are not included in `/v1/cluster/workloads`.
#[cfg(any(unix, test))]
fn hanzod_rows_from_body(
    body: &Value,
    kind: ResourceKind,
    namespace: Option<&str>,
) -> Vec<ResourceRow> {
    let want_kind = k8s_kind_name(kind);
    let items = body
        .pointer("/workloads/items")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten();

    let mut rows: Vec<ResourceRow> = items
        .clone()
        .filter(|item| item.get("kind").and_then(|k| k.as_str()) == Some(want_kind))
        .map(|item| parse_row(kind, item))
        .filter(|r| kind.is_cluster_scoped() || namespace.is_none_or(|ns| r.namespace == ns))
        .collect();

    if rows.is_empty() && kind == ResourceKind::Nodes {
        let mut by_node: std::collections::BTreeMap<String, (usize, usize)> =
            std::collections::BTreeMap::new();
        for item in items.filter(|i| i.get("kind").and_then(|k| k.as_str()) == Some("Pod")) {
            let node = item
                .pointer("/spec/nodeName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if node.is_empty() {
                continue;
            }
            let entry = by_node.entry(node.to_string()).or_insert((0, 0));
            entry.0 += 1;
            let phase = item
                .pointer("/status/phase")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if phase == "Running" {
                entry.1 += 1;
            }
        }
        rows = by_node
            .into_iter()
            .map(|(node, (total, running))| ResourceRow {
                kind: ResourceKind::Nodes,
                namespace: String::new(),
                name: node.clone(),
                status: "Ready (hanzod)".to_string(),
                ready: format!("{running}/{total} pods"),
                restarts: 0,
                age: "-".to_string(),
                node,
                detail: "via hanzod /v1/cluster/workloads".to_string(),
                unhealthy: running == 0 && total > 0,
                owner: String::new(),
                uid: String::new(),
                containers: Vec::new(),
            })
            .collect();
    }

    rows.sort_by(|a, b| {
        b.unhealthy
            .cmp(&a.unhealthy)
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });
    rows
}

/// The Pod rows of a `{"workloads": {"items": [...]}}` answer, in `namespace` (all
/// when `None`), sorted as `KubeProvider::list` sorts them.
#[cfg(test)]
fn pod_rows(body: &Value, namespace: Option<&str>) -> Vec<ResourceRow> {
    hanzod_rows_from_body(body, ResourceKind::Pods, namespace)
}

/// The runtime ids (`containerd://<id>` without its scheme) of every container a Pod
/// status lists: init, app and ephemeral.
fn container_ids(status: &Value) -> Vec<String> {
    [
        "initContainerStatuses",
        "containerStatuses",
        "ephemeralContainerStatuses",
    ]
    .iter()
    .filter_map(|k| status.get(*k).and_then(|v| v.as_array()))
    .flatten()
    .filter_map(|c| c.get("containerID").and_then(|v| v.as_str()))
    .filter_map(|id| id.split_once("://").map(|(_, id)| id.to_string()))
    .collect()
}

fn parse_row(kind: ResourceKind, item: &Value) -> ResourceRow {
    let meta = item.get("metadata").unwrap_or(&Value::Null);
    let namespace = meta
        .get("namespace")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let name = meta
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .to_string();
    let age = meta
        .get("creationTimestamp")
        .and_then(|v| v.as_str())
        .map(format_age)
        .unwrap_or_else(|| "-".to_string());
    let owner = meta
        .get("ownerReferences")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .map(|o| {
            format!(
                "{}/{}",
                o.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
                o.get("name").and_then(|v| v.as_str()).unwrap_or("")
            )
        })
        .unwrap_or_default();

    let status = item.get("status").unwrap_or(&Value::Null);
    let spec = item.get("spec").unwrap_or(&Value::Null);

    match kind {
        ResourceKind::Pods => {
            let node = spec
                .get("nodeName")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_string();
            let cs = status
                .get("containerStatuses")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let total = cs.len().max(
                spec.get("containers")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0),
            );
            let ready_count = cs
                .iter()
                .filter(|c| c.get("ready").and_then(|v| v.as_bool()).unwrap_or(false))
                .count();
            let restarts: u64 = cs
                .iter()
                .filter_map(|c| c.get("restartCount").and_then(|v| v.as_u64()))
                .sum();
            let mut phase = status
                .get("phase")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_string();
            if meta.get("deletionTimestamp").is_some() {
                phase = "Terminating".to_string();
            } else {
                for c in &cs {
                    if let Some(reason) = c
                        .get("state")
                        .and_then(|s| s.get("waiting"))
                        .and_then(|w| w.get("reason"))
                        .and_then(|r| r.as_str())
                    {
                        phase = reason.to_string();
                        break;
                    }
                    if let Some(reason) = c
                        .get("state")
                        .and_then(|s| s.get("terminated"))
                        .and_then(|t| t.get("reason"))
                        .and_then(|r| r.as_str())
                    {
                        if phase != "Running" {
                            phase = reason.to_string();
                        }
                    }
                }
            }
            let unhealthy = phase != "Succeeded"
                && phase != "Completed"
                && (phase != "Running" || ready_count < total);
            let ip = status.get("podIP").and_then(|v| v.as_str()).unwrap_or("-");
            ResourceRow {
                kind,
                namespace,
                name,
                ready: format!("{ready_count}/{total}"),
                status: phase,
                restarts,
                node,
                age,
                detail: ip.to_string(),
                unhealthy,
                owner,
                uid: meta
                    .get("uid")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                containers: container_ids(status),
            }
        }
        ResourceKind::Nodes => {
            let conds = status
                .get("conditions")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let is_ready = conds.iter().any(|c| {
                c.get("type").and_then(|v| v.as_str()) == Some("Ready")
                    && c.get("status").and_then(|v| v.as_str()) == Some("True")
            });
            let pressure = conds.iter().any(|c| {
                matches!(
                    c.get("type").and_then(|v| v.as_str()),
                    Some("DiskPressure" | "MemoryPressure" | "PIDPressure")
                ) && c.get("status").and_then(|v| v.as_str()) == Some("True")
            });
            let ver = status
                .get("nodeInfo")
                .and_then(|n| n.get("kubeletVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let arch = status
                .get("nodeInfo")
                .and_then(|n| n.get("architecture"))
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            ResourceRow {
                kind,
                namespace,
                name,
                ready: if is_ready { "1/1" } else { "0/1" }.to_string(),
                status: if !is_ready {
                    "NotReady"
                } else if pressure {
                    "Pressure"
                } else {
                    "Ready"
                }
                .to_string(),
                restarts: 0,
                node: arch.to_string(),
                age,
                detail: ver.to_string(),
                unhealthy: !is_ready || pressure,
                owner,
                uid: String::new(),
                containers: Vec::new(),
            }
        }
        ResourceKind::Deployments | ResourceKind::StatefulSets => {
            let desired = spec.get("replicas").and_then(|v| v.as_u64()).unwrap_or(1);
            let ready = status
                .get("readyReplicas")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            ResourceRow {
                kind,
                namespace,
                name,
                ready: format!("{ready}/{desired}"),
                status: if ready >= desired {
                    "Available"
                } else {
                    "Progressing"
                }
                .to_string(),
                restarts: 0,
                node: "-".to_string(),
                age,
                detail: String::new(),
                unhealthy: ready < desired,
                owner,
                uid: String::new(),
                containers: Vec::new(),
            }
        }
        ResourceKind::DaemonSets => {
            let desired = status
                .get("desiredNumberScheduled")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let ready = status
                .get("numberReady")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            ResourceRow {
                kind,
                namespace,
                name,
                ready: format!("{ready}/{desired}"),
                status: if ready >= desired {
                    "Ready"
                } else {
                    "Degraded"
                }
                .to_string(),
                restarts: 0,
                node: "-".to_string(),
                age,
                detail: String::new(),
                unhealthy: ready < desired,
                owner,
                uid: String::new(),
                containers: Vec::new(),
            }
        }
        ResourceKind::Services => {
            let stype = spec
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("ClusterIP");
            let ip = spec
                .get("clusterIP")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let ports: Vec<String> = spec
                .get("ports")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| {
                            p.get("port")
                                .and_then(|x| x.as_u64())
                                .map(|n| n.to_string())
                        })
                        .collect()
                })
                .unwrap_or_default();
            ResourceRow {
                kind,
                namespace,
                name,
                ready: stype.to_string(),
                status: "Active".to_string(),
                restarts: 0,
                node: ip.to_string(),
                age,
                detail: ports.join(","),
                unhealthy: false,
                owner,
                uid: String::new(),
                containers: Vec::new(),
            }
        }
        ResourceKind::Secrets | ResourceKind::HelmReleases => {
            let keys = item
                .get("data")
                .and_then(|v| v.as_object())
                .map(|m| m.len())
                .unwrap_or(0);
            let stype = item
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("Opaque");
            ResourceRow {
                kind,
                namespace,
                name,
                ready: format!("{keys} keys"),
                status: stype.to_string(),
                restarts: 0,
                node: "-".to_string(),
                age,
                detail: "<metadata-only>".to_string(),
                unhealthy: false,
                owner,
                uid: String::new(),
                containers: Vec::new(),
            }
        }
        ResourceKind::Events => {
            let etype = item
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("Normal");
            let reason = item.get("reason").and_then(|v| v.as_str()).unwrap_or("-");
            let msg = item.get("message").and_then(|v| v.as_str()).unwrap_or("");
            let obj = item
                .get("involvedObject")
                .and_then(|o| o.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let count = item.get("count").and_then(|v| v.as_u64()).unwrap_or(1);
            let node = item
                .pointer("/source/host")
                .and_then(|v| v.as_str())
                .filter(|h| !h.is_empty())
                .unwrap_or("-");
            ResourceRow {
                kind,
                namespace,
                name: obj.to_string(),
                ready: format!("x{count}"),
                status: format!("{etype}/{reason}"),
                restarts: count,
                node: node.to_string(),
                age,
                detail: msg.chars().take(120).collect(),
                unhealthy: etype.eq_ignore_ascii_case("Warning"),
                owner,
                uid: String::new(),
                containers: Vec::new(),
            }
        }
        _ => {
            let phase = status
                .get("phase")
                .and_then(|v| v.as_str())
                .unwrap_or("Active");
            ResourceRow {
                kind,
                namespace,
                name,
                ready: "-".to_string(),
                status: phase.to_string(),
                restarts: 0,
                node: "-".to_string(),
                age,
                detail: String::new(),
                unhealthy: matches!(phase, "Failed" | "Lost" | "Terminating"),
                owner,
                uid: String::new(),
                containers: Vec::new(),
            }
        }
    }
}

pub fn format_age(ts: &str) -> String {
    let Ok(dt) = DateTime::parse_from_rfc3339(ts) else {
        return "-".to_string();
    };
    let secs = (Utc::now() - dt.with_timezone(&Utc)).num_seconds().max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_aliases_resolve_k9s_shortcuts() {
        assert_eq!(ResourceKind::from_alias("po"), Some(ResourceKind::Pods));
        assert_eq!(ResourceKind::from_alias("pods"), Some(ResourceKind::Pods));
        assert_eq!(
            ResourceKind::from_alias("deploy"),
            Some(ResourceKind::Deployments)
        );
        assert_eq!(
            ResourceKind::from_alias("sts"),
            Some(ResourceKind::StatefulSets)
        );
        assert_eq!(
            ResourceKind::from_alias("svc"),
            Some(ResourceKind::Services)
        );
        assert_eq!(ResourceKind::from_alias("crds"), Some(ResourceKind::Crds));
        assert_eq!(
            ResourceKind::from_alias("helm"),
            Some(ResourceKind::HelmReleases)
        );
    }

    #[test]
    fn secret_yaml_redacts_data_and_last_applied() {
        let mut secret = serde_json::json!({
            "kind": "Secret",
            "metadata": {
                "name": "cloud-env",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "super-secret"
                }
            },
            "data": {
                "KRAKEN_API_KEY": "c2VjcmV0"
            }
        });
        redact_secrets(&mut secret);
        assert_eq!(secret["data"]["KRAKEN_API_KEY"], "<redacted>");
        assert!(secret["metadata"]["annotations"]
            .get("kubectl.kubernetes.io/last-applied-configuration")
            .is_none());
    }

    #[test]
    fn what_takes_other_things_with_it_is_not_deleted_from_a_list() {
        for kind in [
            ResourceKind::Namespaces,
            ResourceKind::Nodes,
            ResourceKind::PersistentVolumes,
            ResourceKind::Crds,
        ] {
            assert!(!kind.deletable(), "{}", kind.title());
        }
        for kind in [
            ResourceKind::Pods,
            ResourceKind::Deployments,
            ResourceKind::Jobs,
            ResourceKind::ConfigMaps,
            ResourceKind::PersistentVolumeClaims,
        ] {
            assert!(kind.deletable(), "{}", kind.title());
        }
    }
    #[test]
    fn hanzod_workloads_give_pod_rows_that_a_cgroup_can_name() {
        let answer = serde_json::json!({
            "ready": true,
            "workloads": {"items": [
                {"kind": "Pod",
                 "metadata": {"name": "hanzo-cloud-0", "namespace": "hanzo",
                              "uid": "cc6e6e95-b47a-436e-b16c-0d0a4579ecb3"},
                 "spec": {"nodeName": "dgx", "containers": [{}, {}]},
                 "status": {"phase": "Running",
                            "initContainerStatuses": [{"containerID": "containerd://aa11"}],
                            "containerStatuses": [
                                {"ready": true, "containerID": "containerd://bb22"},
                                {"ready": true, "containerID": "containerd://cc33"}]}},
                {"kind": "Pod",
                 "metadata": {"name": "other", "namespace": "lux", "uid": "u2"},
                 "status": {"phase": "Running"}},
                {"kind": "Service", "metadata": {"name": "cloud", "namespace": "hanzo"}}
            ]}
        });
        let all = pod_rows(&answer, None);
        assert_eq!(all.len(), 2, "services are not pods");
        let hanzo = pod_rows(&answer, Some("hanzo"));
        assert_eq!(hanzo.len(), 1);
        assert_eq!(hanzo[0].uid, "cc6e6e95-b47a-436e-b16c-0d0a4579ecb3");
        assert_eq!(hanzo[0].containers, ["aa11", "bb22", "cc33"]);
        assert_eq!(hanzo[0].node, "dgx");
        assert!(pod_rows(&serde_json::json!({"error": "x"}), None).is_empty());

        let nodes = hanzod_rows_from_body(&answer, ResourceKind::Nodes, None);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "dgx");
        assert_eq!(nodes[0].ready, "1/1 pods");

        let svcs = hanzod_rows_from_body(&answer, ResourceKind::Services, Some("hanzo"));
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].name, "cloud");
    }
}
