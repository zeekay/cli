//! Unified Workload Census & Correlated Incident Diagnostics.
//! Unifies Kubernetes pods, embedded Cloud plugins (sharing the Cloud PID without
//! double-counting), external plugin processes, systemd units, native processes,
//! VMs and local inference workers into one model.
//!
//! Every process is placed by its cgroup first (`providers::cgroup`): one in a
//! kubelet cgroup is the Pod's, counted on the Pod's row, whatever its name — the
//! in-cluster `cloud` is not a host process and a pod's `engine` is not a host
//! inference worker. Only host processes are classified by name.

use crate::commands::console::providers::cgroup::{self, Place};
use crate::commands::console::providers::kubernetes::ResourceRow;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum WorkloadRuntime {
    Pod,
    #[allow(dead_code)] // named by the runtime column; no provider reports one yet
    EmbeddedPlugin,
    ExternalPlugin,
    Systemd,
    Inference,
    Database,
    Vm,
    Process,
}

impl WorkloadRuntime {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pod => "Pod",
            Self::EmbeddedPlugin => "Embedded",
            Self::ExternalPlugin => "ExtPlugin",
            Self::Systemd => "Systemd",
            Self::Inference => "Inference",
            Self::Database => "Database",
            Self::Vm => "VM",
            Self::Process => "Process",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UnifiedWorkload {
    pub name: String,
    pub runtime: WorkloadRuntime,
    pub host: String,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub status: String,
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub detail: String,
    pub unhealthy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub severity: &'static str,
    pub code: &'static str,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CensusSnapshot {
    pub hostname: String,
    pub workloads: Vec<UnifiedWorkload>,
    pub embedded_plugins: Vec<String>,
    pub standalone_legacy_plugins: Vec<String>,
    pub postgres_backends: usize,
    pub quasar_port_2380_open: bool,
    pub cloud_version: Option<String>,
    pub cloud_revision: Option<String>,
    pub anomalies: Vec<Anomaly>,
}

const EMBEDDED_IN_CLOUD_V851501: &[&str] = &["commerce", "dns", "skills"];

/// A process as `ps` lists it, with the place its cgroup puts it in.
struct Proc {
    pid: Option<u32>,
    ppid: Option<u32>,
    cpu: f32,
    mem: f32,
    comm: String,
    args: String,
    place: Place,
}

/// What a Pod's processes add up to on the host.
#[derive(Default)]
struct PodUse {
    procs: usize,
    cpu: f32,
    mem: f32,
}

/// The host's processes, each placed by `<proc_root>/<pid>/cgroup`.
fn read_processes(proc_root: &Path) -> Vec<Proc> {
    let Ok(out) = Command::new("ps")
        .args(["-eo", "pid,ppid,pcpu,pmem,comm,args"])
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                return None;
            }
            let pid = parts[0].parse::<u32>().ok();
            Some(Proc {
                pid,
                ppid: parts[1].parse::<u32>().ok(),
                cpu: parts[2].parse::<f32>().unwrap_or(0.0),
                mem: parts[3].parse::<f32>().unwrap_or(0.0),
                comm: parts[4].to_string(),
                args: if parts.len() > 5 {
                    parts[5..].join(" ")
                } else {
                    parts[4].to_string()
                },
                place: pid.map_or(Place::Host, |p| cgroup::place_of(proc_root, p)),
            })
        })
        .collect()
}

/// Which row of `pods` a cgroup place names: by container id first, else by the
/// Pod's uid (the pause container and the Pod's own cgroup carry only the uid).
struct PodIndex<'a> {
    by_container: HashMap<&'a str, usize>,
    by_uid: HashMap<&'a str, usize>,
}

impl<'a> PodIndex<'a> {
    fn new(pods: &'a [ResourceRow]) -> Self {
        let mut by_container = HashMap::new();
        let mut by_uid = HashMap::new();
        for (i, pod) in pods.iter().enumerate() {
            if !pod.uid.is_empty() {
                by_uid.insert(pod.uid.as_str(), i);
            }
            for id in &pod.containers {
                by_container.insert(id.as_str(), i);
            }
        }
        Self {
            by_container,
            by_uid,
        }
    }

    fn resolve(&self, uid: Option<&str>, container: Option<&str>) -> Option<usize> {
        container
            .and_then(|id| self.by_container.get(id))
            .or_else(|| uid.and_then(|u| self.by_uid.get(u)))
            .copied()
    }
}

/// VM monitors: a process of one of these on the host is a VM.
fn is_vm_monitor(comm: &str) -> bool {
    comm.starts_with("qemu-system")
        || matches!(
            comm,
            "cloud-hypervisor" | "firecracker" | "vfkit" | "krunkit"
        )
}

/// What the host processes add up to.
#[derive(Default)]
struct Tally {
    workloads: Vec<UnifiedWorkload>,
    standalone_legacy_plugins: Vec<String>,
    postgres_backends: usize,
    cloud_pids: Vec<(u32, String)>,
    /// By row of `pods`.
    pods: BTreeMap<usize, PodUse>,
    /// Pods no row names, by container id (or uid): the cluster could not be read.
    unresolved: BTreeMap<String, PodUse>,
}

fn tally_processes(hostname: &str, procs: &[Proc], pods: &[ResourceRow]) -> Tally {
    let index = PodIndex::new(pods);
    let mut t = Tally::default();
    for p in procs {
        if let Place::Pod { uid, container } = &p.place {
            let used = match index.resolve(uid.as_deref(), container.as_deref()) {
                Some(i) => t.pods.entry(i).or_default(),
                // With pods listed, an unnamed one is outside the listing's scope.
                None if !pods.is_empty() => continue,
                None => {
                    let id = container.as_deref().or(uid.as_deref()).unwrap_or("?");
                    t.unresolved
                        .entry(id.chars().take(12).collect())
                        .or_default()
                }
            };
            used.procs += 1;
            used.cpu += p.cpu;
            used.mem += p.mem;
            continue;
        }
        let (pid, ppid, cpu, mem) = (p.pid, p.ppid, p.cpu, p.mem);
        let (comm, args) = (p.comm.as_str(), p.args.as_str());

        if comm == "postgres" || comm == "sqld" {
            t.postgres_backends += 1;
            continue;
        }

        if comm == "cloud" || args.starts_with("/cloud ") || args == "/cloud" {
            if let Some(p) = pid {
                t.cloud_pids.push((p, comm.to_string()));
            }
            t.workloads.push(UnifiedWorkload {
                name: "cloud".to_string(),
                runtime: WorkloadRuntime::Process,
                host: hostname.to_string(),
                pid,
                ppid,
                status: "Running".to_string(),
                cpu_pct: cpu,
                mem_pct: mem,
                detail: format!("process={comm}"),
                unhealthy: false,
            });
            continue;
        }

        // Detect external plugin child processes (comm == "3" in bwrap or matching plugin binary)
        if comm == "3" || EMBEDDED_IN_CLOUD_V851501.contains(&comm) {
            let plugin_name = if comm == "3" {
                args.split_whitespace().next().unwrap_or("plugin")
            } else {
                comm
            };
            let legacy = EMBEDDED_IN_CLOUD_V851501.contains(&plugin_name);
            if legacy {
                t.standalone_legacy_plugins
                    .push(format!("{plugin_name}(pid={})", pid.unwrap_or(0)));
            }
            t.workloads.push(UnifiedWorkload {
                name: plugin_name.to_string(),
                runtime: WorkloadRuntime::ExternalPlugin,
                host: hostname.to_string(),
                pid,
                ppid,
                status: if legacy { "LegacyExternal" } else { "Running" }.to_string(),
                cpu_pct: cpu,
                mem_pct: mem,
                detail: format!("ppid={}", ppid.unwrap_or(0)),
                unhealthy: legacy,
            });
            continue;
        }

        if matches!(comm, "hanzod" | "k3s-server" | "k3s" | "hanzo-ha-proxy") {
            t.workloads.push(UnifiedWorkload {
                name: comm.to_string(),
                runtime: WorkloadRuntime::Systemd,
                host: hostname.to_string(),
                pid,
                ppid,
                status: "Running".to_string(),
                cpu_pct: cpu,
                mem_pct: mem,
                detail: format!("process={comm}"),
                unhealthy: cpu > 250.0,
            });
            continue;
        }

        if is_vm_monitor(comm) {
            t.workloads.push(UnifiedWorkload {
                name: comm.to_string(),
                runtime: WorkloadRuntime::Vm,
                host: hostname.to_string(),
                pid,
                ppid,
                status: "Running".to_string(),
                cpu_pct: cpu,
                mem_pct: mem,
                detail: format!("process={comm}"),
                unhealthy: false,
            });
            continue;
        }

        let bin_name = args
            .split_whitespace()
            .next()
            .and_then(|bin| std::path::Path::new(bin).file_name())
            .and_then(|n| n.to_str());
        let is_hanzo_engine = comm.starts_with("hanzo-engine")
            || bin_name.is_some_and(|n| n.starts_with("hanzo-engine"));

        if is_hanzo_engine
            || comm.contains("llama")
            || comm.contains("mlx")
            || comm.contains("omlx")
            || comm.contains("vllm")
            || comm.contains("sglang")
            || comm == "engine"
            || args.contains("mlx_lm.server")
        {
            let display_name = if is_hanzo_engine {
                bin_name.unwrap_or(comm).to_string()
            } else {
                comm.to_string()
            };
            let detail = if is_hanzo_engine && !args.is_empty() {
                let mut parts = vec![format!("process={display_name}")];
                let tokens: Vec<&str> = args.split_whitespace().collect();
                for w in tokens.windows(2) {
                    if matches!(w[0], "--file" | "--served-model-name" | "--port" | "-m") {
                        parts.push(format!("{}={}", w[0].trim_start_matches('-'), w[1]));
                    }
                }
                parts.join(" ")
            } else {
                format!("process={comm}")
            };
            t.workloads.push(UnifiedWorkload {
                name: display_name,
                runtime: WorkloadRuntime::Inference,
                host: hostname.to_string(),
                pid,
                ppid,
                status: "Process present; serving unverified".to_string(),
                cpu_pct: cpu,
                mem_pct: mem,
                detail,
                unhealthy: false,
            });
        }
    }
    t
}

pub fn collect_census(k8s_pods: &[ResourceRow]) -> CensusSnapshot {
    let hostname = hostname_local();
    let Tally {
        mut workloads,
        standalone_legacy_plugins,
        postgres_backends,
        cloud_pids,
        pods: pod_use,
        unresolved,
    } = tally_processes(&hostname, &read_processes(Path::new("/proc")), k8s_pods);

    // 2. Summarize Hanzo SQL / Postgres backends as one Database workload entry (not 200 rows)
    if postgres_backends > 0 {
        workloads.push(UnifiedWorkload {
            name: "hanzo-sql (pg18)".to_string(),
            runtime: WorkloadRuntime::Database,
            host: hostname.clone(),
            pid: None,
            ppid: None,
            status: format!("{postgres_backends} backends"),
            cpu_pct: 0.0,
            mem_pct: 0.0,
            detail: if postgres_backends > 50 {
                "high process count; inspect actual connection ownership".to_string()
            } else {
                "process count only; pool health not measured".to_string()
            },
            unhealthy: postgres_backends > 50,
        });
    }

    // Health version alone cannot establish placement: external overrides are
    // supported, and the health endpoint may be forwarded from another host.
    // Until the authenticated runtime census is wired, placement is unverified.
    let (cloud_version, cloud_revision) = probe_local_cloud_health();
    let embedded_plugins: Vec<String> = Vec::new();

    // 4. Add Kubernetes Pods into unified workload census, each with the host
    // processes its cgroup holds.
    for (i, pod) in k8s_pods.iter().enumerate() {
        let used = pod_use.get(&i);
        workloads.push(UnifiedWorkload {
            name: format!("{}/{}", pod.namespace, pod.name),
            runtime: WorkloadRuntime::Pod,
            host: pod.node.clone(),
            pid: None,
            ppid: None,
            status: format!("{} ({})", pod.status, pod.ready),
            cpu_pct: used.map_or(0.0, |u| u.cpu),
            mem_pct: used.map_or(0.0, |u| u.mem),
            detail: match used {
                Some(u) => format!(
                    "restarts={} age={} procs={}",
                    pod.restarts, pod.age, u.procs
                ),
                None => format!("restarts={} age={}", pod.restarts, pod.age),
            },
            unhealthy: pod.unhealthy,
        });
    }
    // Pods the cluster could not name: still pods, never host processes.
    for (id, used) in unresolved {
        workloads.push(UnifiedWorkload {
            name: format!("pod/{id}"),
            runtime: WorkloadRuntime::Pod,
            host: hostname.clone(),
            pid: None,
            ppid: None,
            status: "Running (by cgroup)".to_string(),
            cpu_pct: used.cpu,
            mem_pct: used.mem,
            detail: format!("procs={} cluster unread", used.procs),
            unhealthy: false,
        });
    }

    let quasar_port_2380_open = tcp_open(2380);

    // 5. Correlated Incident & Anomaly Detection
    let mut anomalies = Vec::new();
    if cloud_version.is_some() || !cloud_pids.is_empty() {
        anomalies.push(Anomaly {
            severity: "INFO",
            code: "PLUGIN_CENSUS_UNVERIFIED",
            title: "Embedded plugin placement has not been verified".to_string(),
            evidence: "Cloud health version and process names do not establish runtime placement"
                .to_string(),
            remediation: "Read the authenticated runtime plugin census for each Cloud replica"
                .to_string(),
        });
    }
    if !standalone_legacy_plugins.is_empty() {
        anomalies.push(Anomaly {
            severity: "WARN",
            code: "LEGACY_EXTERNAL_PLUGIN",
            title: format!(
                "{} legacy standalone plugin(s) running outside /cloud",
                standalone_legacy_plugins.len()
            ),
            evidence: standalone_legacy_plugins.join(", "),
            remediation:
                "Roll Cloud >= v8.5.1501 in k3s (commerce/dns/skills embedded) and disable legacy hanzo-local-cloud.service"
                    .to_string(),
        });
    }
    if cloud_pids.len() > 1 {
        anomalies.push(Anomaly {
            severity: "WARN",
            code: "DUPLICATE_CLOUD_RUNTIME",
            title: format!("{} Cloud processes detected on {hostname}", cloud_pids.len()),
            evidence: cloud_pids
                .iter()
                .map(|(p, a)| format!("pid={p} ({})", a.chars().take(40).collect::<String>()))
                .collect::<Vec<_>>()
                .join("; "),
            remediation:
                "Identify runtime roles, listeners and authoritative data; drain only verified redundant instances after cutover".to_string(),
        });
    }
    if postgres_backends > 50 {
        anomalies.push(Anomaly {
            severity: "WARN",
            code: "EXCESS_SQL_POOLS",
            title: format!("{postgres_backends} Postgres/hanzo-sql backend processes on {hostname}"),
            evidence: "Process-name count only; verify actual pool owners and states with pg_stat_activity"
                .to_string(),
            remediation:
                "Consolidate control-plane plugins in-process (hanzo-inc/cloud#1220) and pool via hanzo-sql in k3s"
                    .to_string(),
        });
    }
    if !quasar_port_2380_open && !cloud_pids.is_empty() {
        anomalies.push(Anomaly {
            severity: "CRIT",
            code: "QUASAR_PEER_PORT_DOWN",
            title: "Quasar consensus peer port (:2380) is closed".to_string(),
            evidence: format!("{hostname}:2380 unreachable — risk of quorum loss"),
            remediation:
                "Inspect hanzod :2380 ownership, verify 2/3 Quasar quorum, and ensure hanzoai/node#39 async close fix is deployed"
                    .to_string(),
        });
    }
    for pod in k8s_pods.iter().filter(|p| p.unhealthy) {
        anomalies.push(Anomaly {
            severity: if pod.status.contains("CrashLoop") {
                "CRIT"
            } else {
                "WARN"
            },
            code: "UNHEALTHY_POD",
            title: format!(
                "Pod {}/{} is {} ({})",
                pod.namespace, pod.name, pod.status, pod.ready
            ),
            evidence: format!(
                "node={} restarts={} age={}",
                pod.node, pod.restarts, pod.age
            ),
            remediation: format!(
                "Run `hanzo console logs {} -n {} --previous` or press `L`/`d` in Workloads view",
                pod.name, pod.namespace
            ),
        });
    }

    CensusSnapshot {
        hostname,
        workloads,
        embedded_plugins,
        standalone_legacy_plugins,
        postgres_backends,
        quasar_port_2380_open,
        cloud_version,
        cloud_revision,
        anomalies,
    }
}

fn hostname_local() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_else(|| "localhost".to_string())
}

fn tcp_open(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::time::Duration::from_millis(120),
    )
    .is_ok()
}

fn probe_local_cloud_health() -> (Option<String>, Option<String>) {
    for port in [8000u16, 8010u16] {
        if !tcp_open(port) {
            continue;
        }
        if let Ok(out) = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "1",
                &format!("http://127.0.0.1:{port}/v1/health"),
            ])
            .output()
        {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                let ver = v.get("version").and_then(|x| x.as_str()).map(String::from);
                let rev = v.get("revision").and_then(|x| x.as_str()).map(String::from);
                if ver.is_some() || rev.is_some() {
                    return (ver, rev);
                }
            }
        }
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::console::providers::kubernetes::ResourceKind;

    const CLOUD_UID: &str = "cc6e6e95-b47a-436e-b16c-0d0a4579ecb3";
    const CLOUD_ID: &str = "5b9761a946f6d757e1143b369c52975966e398e10fa69b7990a1cca290c0d9ec";
    const ENGINE_UID: &str = "6182b552-c4d4-4911-939e-a005eed2a876";
    const ENGINE_ID: &str = "aab1dce7caca54c5bdf2b47afe45e2bf1d8a36b2f50f2a2397540e946b2fc206";

    fn pod(namespace: &str, name: &str, uid: &str, container: &str) -> ResourceRow {
        ResourceRow {
            kind: ResourceKind::Pods,
            namespace: namespace.into(),
            name: name.into(),
            ready: "1/1".into(),
            status: "Running".into(),
            restarts: 0,
            node: "dgx".into(),
            age: "1d".into(),
            detail: "10.42.0.1".into(),
            unhealthy: false,
            owner: String::new(),
            uid: uid.into(),
            containers: vec![container.into()],
        }
    }

    fn pods() -> Vec<ResourceRow> {
        vec![
            pod("hanzo", "hanzo-cloud-0", CLOUD_UID, CLOUD_ID),
            pod("hanzo", "hanzo-zen-0", ENGINE_UID, ENGINE_ID),
        ]
    }

    /// A `/proc` of fixture cgroup files, and the processes it places.
    fn host() -> (tempfile::TempDir, Vec<Proc>) {
        let kubelet = |uid: &str, id: &str| {
            let uid = uid.replace('-', "_");
            format!("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{uid}.slice/cri-containerd-{id}.scope\n")
        };
        let rows = [
            (
                1,
                0,
                "hanzod",
                "/home/z/.local/bin/hanzod",
                0.5,
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hanzo.service\n"
                    .to_string(),
            ),
            (
                2,
                0,
                "k3s-server",
                "/usr/local/bin/k3s server",
                5.0,
                "0::/system.slice/k3s.service\n".to_string(),
            ),
            (
                10,
                9,
                "cloud",
                "/cloud -listen 0.0.0.0:8000",
                2.0,
                kubelet(CLOUD_UID, CLOUD_ID),
            ),
            (
                11,
                10,
                "engine",
                "engine",
                1.0,
                kubelet(CLOUD_UID, CLOUD_ID),
            ),
            (
                20,
                9,
                "engine",
                "/usr/bin/engine",
                40.0,
                kubelet(ENGINE_UID, ENGINE_ID),
            ),
            (21, 9, "sqld", "sqld", 0.1, kubelet(CLOUD_UID, CLOUD_ID)),
            (
                30,
                1,
                "engine",
                "engine --serve",
                90.0,
                "0::/system.slice/hanzo-engine.service\n".to_string(),
            ),
            (
                31,
                1,
                "sqld",
                "sqld",
                0.1,
                "0::/system.slice/sql.service\n".to_string(),
            ),
            (
                32,
                1,
                "cloud-hypervisor",
                "cloud-hypervisor --api-socket x",
                3.0,
                "0::/user.slice/vm.slice\n".to_string(),
            ),
            (
                40,
                9,
                "engine",
                "engine",
                1.0,
                kubelet("11111111-2222-3333-4444-555555555555", &"f".repeat(64)),
            ),
        ];
        let root = tempfile::tempdir().unwrap();
        let mut procs = Vec::new();
        for (pid, ppid, comm, args, cpu, cgroup) in rows {
            let dir = root.path().join(pid.to_string());
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("cgroup"), cgroup).unwrap();
            procs.push(Proc {
                pid: Some(pid),
                ppid: Some(ppid),
                cpu,
                mem: 0.1,
                comm: comm.into(),
                args: args.into(),
                place: cgroup::place_of(root.path(), pid),
            });
        }
        (root, procs)
    }

    fn named<'a>(t: &'a Tally, name: &str) -> Vec<&'a UnifiedWorkload> {
        t.workloads.iter().filter(|w| w.name == name).collect()
    }

    #[test]
    fn the_in_cluster_cloud_is_the_pods_not_a_host_process() {
        let (_root, procs) = host();
        let t = tally_processes("dgx", &procs, &pods());
        assert!(named(&t, "cloud").is_empty(), "no host `cloud` row");
        assert!(t.cloud_pids.is_empty(), "no duplicate-cloud evidence");
        let cloud = &t.pods[&0];
        assert_eq!(
            (cloud.procs, cloud.cpu),
            (3, 3.1),
            "cloud, its engine child and sqld"
        );
    }

    #[test]
    fn an_engine_in_a_pod_is_not_an_inference_worker() {
        let (_root, procs) = host();
        let t = tally_processes("dgx", &procs, &pods());
        let engines: Vec<_> = t
            .workloads
            .iter()
            .filter(|w| w.runtime == WorkloadRuntime::Inference)
            .collect();
        assert_eq!(engines.len(), 1, "only the host engine");
        assert_eq!(engines[0].pid, Some(30));
        assert_eq!(engines[0].status, "Process present; serving unverified");
        assert_eq!(t.pods[&1].procs, 1, "the zen pod's engine is the pod's");
    }

    #[test]
    fn a_pod_outside_the_listing_is_dropped_and_a_host_database_is_counted() {
        let (_root, procs) = host();
        let t = tally_processes("dgx", &procs, &pods());
        assert!(t.unresolved.is_empty());
        assert_eq!(t.pods.len(), 2, "pid 40 names no listed pod");
        assert_eq!(t.postgres_backends, 1, "pod sqld is not a host backend");
    }

    #[test]
    fn host_has_hanzod_k3s_and_the_vm() {
        let (_root, procs) = host();
        let t = tally_processes("dgx", &procs, &pods());
        let host: Vec<_> = t
            .workloads
            .iter()
            .map(|w| (w.name.as_str(), w.runtime))
            .collect();
        assert_eq!(
            host,
            vec![
                ("hanzod", WorkloadRuntime::Systemd),
                ("k3s-server", WorkloadRuntime::Systemd),
                ("engine", WorkloadRuntime::Inference),
                ("cloud-hypervisor", WorkloadRuntime::Vm),
            ]
        );
    }

    #[test]
    fn with_no_pods_listed_a_pod_process_is_still_a_pod() {
        let (_root, procs) = host();
        let t = tally_processes("dgx", &procs, &[]);
        assert!(named(&t, "cloud").is_empty());
        assert_eq!(
            t.unresolved.len(),
            3,
            "by container: cloud, zen, the unknown"
        );
        assert!(t
            .workloads
            .iter()
            .all(|w| w.runtime != WorkloadRuntime::Pod));
    }

    #[test]
    fn a_pod_is_found_by_uid_when_its_container_is_not_listed() {
        // The pause container carries the pod's uid but is in no containerStatuses.
        let mut p = pod("hanzo", "hanzo-cloud-0", CLOUD_UID, CLOUD_ID);
        p.containers.clear();
        let (_root, procs) = host();
        let t = tally_processes("dgx", &procs, &[p]);
        assert_eq!(t.pods[&0].procs, 3);
    }

    #[test]
    fn truncated_hanzo_engine_comm_is_detected_as_inference() {
        let procs = vec![Proc {
            pid: Some(920867),
            ppid: Some(1),
            comm: "hanzo-engine-1.".to_string(),
            args: "/home/z/.local/bin/hanzo-engine-1.7.122-e23afe035-rocm from-config --file /home/z/.config/hanzo/zen7-4model-evo.toml".to_string(),
            cpu: 12.5,
            mem: 1.3,
            place: Place::Host,
        }];
        let t = tally_processes("evo", &procs, &[]);
        let inf: Vec<_> = t
            .workloads
            .iter()
            .filter(|w| w.runtime == WorkloadRuntime::Inference)
            .collect();
        assert_eq!(inf.len(), 1);
        assert_eq!(inf[0].name, "hanzo-engine-1.7.122-e23afe035-rocm");
        assert!(inf[0].detail.contains("file=/home/z/.config/hanzo/zen7-4model-evo.toml"));
    }
}
