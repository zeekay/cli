//! `hanzo up` — a local Kubernetes running the cloud, in a Hanzo microVM (or
//! native Linux k3s only after explicit opt-in).
//!
//! Bare `hanzo up` boots k3s inside a `hanzo-vm` microVM, deploys and
//! serves the Hanzo Cloud on `http://127.0.0.1:36930`
//! (and `http://127.0.0.1:3690` via `hanzod`), headless by default, and hands
//! back `~/.hanzo/kube.yml`.

use anyhow::{anyhow, bail, Context, Result};
use colored::*;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::commands::host;
#[cfg(test)]
use crate::commands::host::key;
use crate::commands::lifecycle;
use crate::commands::link;
use crate::commands::vm::{self, alive};
use crate::config::Config;
use crate::image;

pub(crate) mod budget;
pub mod compute;
#[cfg(unix)]
pub(crate) mod control;
pub mod diagnose;
pub(crate) mod dns;
pub(crate) mod kube;
#[cfg(unix)]
pub(crate) mod load;
#[cfg(unix)]
pub(crate) mod local;
pub(crate) mod manifest;
pub(crate) mod persist;
pub(crate) mod pki;
pub mod savings;
pub(crate) mod supervisor;
pub mod tui;

pub(crate) use kube::KubeClient;
pub use manifest::discover_app_manifest;
use manifest::install_cmd;
pub use supervisor::{attest, supervise};
#[cfg(test)]
pub(crate) use supervisor::{
    deployed, measured, node_ready, read_guest_kubeconfig_with, record, run_args, run_args_in,
    server_argv, server_loop_script, GuestRead,
};
pub(crate) use supervisor::{rewrite_server, write_kubeconfig};

#[cfg(test)]
mod tests;

/// The VM's shape and what it runs — one value through every layer, so the
/// supervisor boots exactly what the caller asked for.
#[derive(Clone, Debug)]
pub struct Boot {
    pub cpus: u32,
    pub memory_mb: u64,
    pub disk_mb: u64,
    pub cloud: String,
    pub staged: Option<String>,
    pub iam_issuer: Option<String>,
    pub ai_base_url: Option<String>,
    pub strict_registry: bool,
    /// The OCI image layout `cloud` was loaded from, when it names an image this
    /// machine built (`hanzo up --local`). Such an image is in the runtime's own
    /// store or nowhere: it is never resolved against a registry and never pulled.
    pub local: Option<String>,
}

pub(crate) const K3S_PORT: u16 = 6443;
pub(crate) const CLOUD_PORT: u16 = 8080;
pub(crate) const CLOUD_NODE_PORT: u16 = 30080;
pub(crate) const LOCAL_PORT: u16 = 36930;
pub(crate) const CLOUD_EDGE_HTTP_PORT: u16 = 8081;
pub(crate) const CLOUD_HTTPS_PORT: u16 = 8443;
pub(crate) const CLOUD_HTTPS_NODE_PORT: u16 = 30443;
pub(crate) const LOCAL_HTTPS_PORT: u16 = 36943;
pub(crate) const LOCAL_DNS_PORT: u16 = 36953;

/// Default OSS Cloud image (`git@git.hanzo.zt:hanzoai/cloud.git`).
pub const CLOUD: &str = "ghcr.io/hanzoai/cloud:latest";
/// Canonical Hanzo-owned OCI registry image (`cli#57`).
pub const CLOUD_OCI: &str = "oci.hanzo.ai/hanzoai/cloud:latest";

pub(crate) const DATA: &str = "/var/lib/hanzo";
pub(crate) const KUBECONFIG: &str = "/etc/hanzo/kubeconfig";
pub(crate) const KUBECONFIG_FALLBACK: &str = "/etc/rancher/k3s/k3s.yaml";
pub(crate) const GROUND: &str = "/var/lib/hanzo/server/manifests/cloud-ns.yaml";
/// Outside k3s's manifests directory on purpose: the supervisor applies it, once
/// the pod's credentials exist (`supervisor::apply_workload`).
pub(crate) const WORKLOAD: &str = "/var/lib/hanzo/workload/cloud.yaml";
pub(crate) const KEYFILE: &str = "/dev/shm/.hanzo-cloud-master";
pub(crate) const KEYFILE_FALLBACK: &str = "/run/.hanzo-cloud-master";
pub(crate) const PULLFILE: &str = "/dev/shm/.hanzo-registry-pull";
pub(crate) const PULLFILE_FALLBACK: &str = "/run/.hanzo-registry-pull";
pub(crate) const CA_CERT_FILE: &str = "/dev/shm/.hanzo-local-ca.crt";
pub(crate) const CA_CERT_FILE_FALLBACK: &str = "/run/.hanzo-local-ca.crt";
pub(crate) const CA_KEY_FILE: &str = "/dev/shm/.hanzo-local-ca.key";
pub(crate) const CA_KEY_FILE_FALLBACK: &str = "/run/.hanzo-local-ca.key";
pub(crate) const LOCAL_CA_SECRET: &str = "cloud-local-ca";
pub(crate) const LOCAL_CA_MOUNT: &str = "/var/run/hanzo-ca";
const PULL_SECRET: &str = "registry-pull";

pub(crate) fn checkpoint() -> String {
    format!("k3s-{}-airgap", vm::VM_VERSION)
}

const READY_TIMEOUT: Duration = Duration::from_secs(180);
const UP_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) const SUPERVISOR: &str = "supervisor";
pub(crate) const VM: &str = "vm";

pub(crate) fn home_root() -> Option<PathBuf> {
    if crate::commands::lifecycle::client::hermetic_test_mode() {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return Some(PathBuf::from(home));
        }
    }
    dirs::home_dir()
}

pub(crate) fn up_dir() -> Result<PathBuf> {
    let d = home_root()
        .ok_or_else(|| anyhow!("no home directory"))?
        .join(".hanzo")
        .join("up");
    std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    Ok(d)
}

pub(crate) fn kubeconfig_path() -> Result<PathBuf> {
    Ok(home_root()
        .ok_or_else(|| anyhow!("no home directory"))?
        .join(".hanzo")
        .join("kube.yml"))
}

pub(crate) fn legacy_kubeconfig_path() -> Option<PathBuf> {
    home_root().map(|h| h.join(".kube").join("hanzo.yaml"))
}

/// Discover an existing local Hanzo kubeconfig under `home`:
/// canonical `~/.hanzo/kube.yml` first, falling back to legacy
/// `~/.kube/hanzo.yaml` when a host has not rotated yet.
pub(crate) fn existing_local_kubeconfig_in(home: &Path) -> Option<PathBuf> {
    let canonical = home.join(".hanzo").join("kube.yml");
    if canonical.is_file() {
        return Some(canonical);
    }
    let legacy = home.join(".kube").join("hanzo.yaml");
    if legacy.is_file() {
        return Some(legacy);
    }
    None
}

/// Discover an existing local Hanzo kubeconfig for read-only callers:
/// canonical `~/.hanzo/kube.yml` first, falling back to legacy
/// `~/.kube/hanzo.yaml` when a host has not rotated yet.
pub(crate) fn existing_local_kubeconfig_path() -> Option<PathBuf> {
    home_root().and_then(|home| existing_local_kubeconfig_in(&home))
}

/// Existing local Hanzo kubeconfig (`~/.hanzo/kube.yml` -> legacy
/// `~/.kube/hanzo.yaml`), or the canonical write path `~/.hanzo/kube.yml`
/// when neither file exists yet.
pub(crate) fn existing_or_canonical_kubeconfig_path() -> Result<PathBuf> {
    if let Some(p) = existing_local_kubeconfig_path() {
        return Ok(p);
    }
    kubeconfig_path()
}

pub(crate) fn measure_path(dir: &Path) -> PathBuf {
    dir.join("measure.json")
}

pub(crate) fn write_pid(dir: &Path, who: &str, pid: u32) -> Result<()> {
    let f = dir.join(format!("{who}.pid"));
    std::fs::write(&f, pid.to_string()).with_context(|| format!("writing {}", f.display()))
}

pub(crate) fn read_pid(dir: &Path, who: &str) -> Option<i32> {
    std::fs::read_to_string(dir.join(format!("{who}.pid")))
        .ok()?
        .trim()
        .parse()
        .ok()
}

pub(crate) fn clear_pid(dir: &Path, who: &str) {
    let _ = std::fs::remove_file(dir.join(format!("{who}.pid")));
}

pub(crate) fn running(dir: &Path, who: &str) -> Option<i32> {
    read_pid(dir, who).filter(|p| alive(*p))
}

#[cfg(unix)]
pub(crate) fn stop(pid: i32, grace: Duration) -> bool {
    for (sig, patience) in [
        (libc::SIGTERM, grace),
        (libc::SIGKILL, Duration::from_secs(2)),
    ] {
        vm::signal(pid, sig);
        let deadline = Instant::now() + patience;
        while alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if !alive(pid) {
            return true;
        }
    }
    false
}

#[cfg(windows)]
pub(crate) fn stop(pid: i32, _grace: Duration) -> bool {
    Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success() || !alive(pid))
}

#[cfg(all(not(unix), not(windows)))]
pub(crate) fn stop(_pid: i32, _grace: Duration) -> bool {
    false
}

pub(crate) fn write_state(dir: &Path, s: &str) {
    let _ = std::fs::write(dir.join("state"), s);
}

pub(crate) fn read_state(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join("state"))
        .ok()
        .map(|s| s.trim().to_string())
}

pub(crate) fn managed_vm_active() -> bool {
    home_root().is_some_and(|home| {
        let dir = home.join(".hanzo/up");
        running(&dir, SUPERVISOR).is_some() || running(&dir, VM).is_some()
    })
}

/// Detect whether host-native Linux `k3s` is active and listening on `127.0.0.1:6443`
/// without our `hanzo-vm` supervisor owning the port.
pub(crate) fn host_native_k3s_active() -> bool {
    if !cfg!(target_os = "linux") || crate::commands::lifecycle::client::hermetic_test_mode() {
        return false;
    }
    if managed_vm_active() {
        return false;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], K3S_PORT));
    if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_err() {
        return false;
    }
    Path::new("/etc/hanzo/kubeconfig").is_file()
        || Path::new("/etc/rancher/k3s/k3s.yaml").is_file()
        || existing_local_kubeconfig_path().is_some()
}

pub(crate) use diagnose::adopt_native_linux_kubeconfig;
#[cfg(test)]
pub(crate) use diagnose::{adopt_native_linux_kubeconfig_from, classify_kubeconfig_adoption_error};

/// `boot` with the current directory's `hanzo.config.json` folded in: a flag
/// left at its default takes the manifest's value. One implementation, two
/// readers: `up` boots from it and the provisioner's blueprint digests it, so a
/// changed manifest is a changed blueprint. Folding twice is a no-op.
pub(crate) fn with_app_manifest(mut boot: Boot) -> Result<Boot> {
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(boot);
    };
    if let Some(m) = discover_app_manifest(&cwd)? {
        if boot.cloud == CLOUD {
            if let Some(img) = m.cloud {
                boot.cloud = img;
            }
        }
        if boot.staged.is_none() {
            boot.staged = m.staged;
        }
        if boot.iam_issuer.is_none() {
            boot.iam_issuer = m.iam_issuer;
        }
        if boot.ai_base_url.is_none() {
            boot.ai_base_url = m.ai_base_url;
        }
        boot.strict_registry = boot.strict_registry || m.strict_registry;
    }
    Ok(boot)
}

#[cfg_attr(windows, allow(unreachable_code))]
pub async fn up(
    cfg: &mut Config,
    boot: Boot,
    link: Option<String>,
    ui: bool,
    no_ui: bool,
    native: bool,
) -> Result<()> {
    let host_active = host_native_k3s_active();
    lifecycle::runtime::check_owner(native, host_active, managed_vm_active())?;
    if native && (!host_active || boot.local.is_some()) {
        bail!("the requested host k3s is unavailable or incompatible with a local image");
    }
    let dir = up_dir()?;
    let _ = pki::ensure_ca()?;
    #[cfg(windows)]
    {
        let _ = (boot, ui, no_ui);
        let addr = format!("127.0.0.1:{LOCAL_PORT}");
        let existed = host::healthy(&addr).await;
        host::ensure(&addr).await?;
        write_state(&dir, "ready");
        let kc = kubeconfig_path()?;
        if !kc.exists() {
            if let Some(default_kc) = dirs::home_dir().map(|h| h.join(".kube").join("config")) {
                if default_kc.is_file() {
                    if let Some(parent) = kc.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::copy(&default_kc, &kc);
                }
            }
        }
        let verb = if existed {
            "already running"
        } else {
            "started"
        };
        println!(
            "{} local cloud {verb} at {}",
            "✓".green(),
            format!("http://{addr}").cyan()
        );
        endpoints()?;
        return finish_link(cfg, link).await;
    }

    // An image this machine built takes its own road: it is loaded, never resolved
    // against a registry, so none of what follows applies to it.
    if boot.local.is_some() {
        return up_local(cfg, boot, None, link, ui, no_ui).await;
    }

    let boot = with_app_manifest(boot)?;

    let kms_env = manifest::fetch_dev_oauth_from_kms(cfg).await;
    let mut resumed_from_state = false;
    let native_warm = native;
    if running(&dir, SUPERVISOR).is_none() && !native_warm && persist::has_state_checkpoint() {
        vm::preflight_host()?;
        collect_orphan_vm(&dir, "hanzo down")?;
        let _ = vm::resolve_or_install().await?;
        write_state(&dir, "starting");
        let mut sup = spawn_supervisor(&dir, &boot, cfg.org.as_deref(), true, &kms_env)?;
        wait_ready_state_for(&dir, Some(&mut sup))?;
        resumed_from_state = true;
    }

    if running(&dir, SUPERVISOR).is_some() || native_warm {
        persist::reconcile_warm_cluster(cfg, &dir, boot, native_warm, resumed_from_state, &kms_env)
            .await?;
        let hanzod_ready = register_hanzod_upstream().await;
        endpoints_with_hanzod(hanzod_ready)?;
        let res = finish_link(cfg, link).await;
        if lifecycle::should_launch_ui(ui, no_ui) {
            return tui::run_dashboard();
        }
        return res;
    }

    vm::preflight_host()?;
    collect_orphan_vm(&dir, "hanzo down")?;

    let has_hanzo_oci = !image::credentials_for("oci.hanzo.ai", cfg).await.is_empty();

    let boot = Boot {
        cloud: manifest::pin_cloud_image(
            &hanzo_client::shared_http_client(),
            &boot.cloud,
            boot.strict_registry,
            has_hanzo_oci,
            image::architecture(),
            cfg,
        )
        .await?,
        ..boot
    };
    let bin = vm::resolve_or_install().await?;
    ensure_k3s_checkpoint(&bin, boot.strict_registry).await?;

    write_state(&dir, "starting");
    let mut sup = spawn_supervisor(&dir, &boot, cfg.org.as_deref(), false, &kms_env)?;
    wait_ready_state_for(&dir, Some(&mut sup))?;
    write_state(&dir, "cloud-starting");
    KubeClient::from_kubeconfig(&kubeconfig_path()?)?
        .rollout("hanzo", "cloud", UP_TIMEOUT)
        .await?;
    write_state(&dir, "ready");
    println!(
        "{} k3s & Cloud are up — API at https://127.0.0.1:{K3S_PORT}",
        "✓".green()
    );
    let hanzod_ready = register_hanzod_upstream().await;
    endpoints_with_hanzod(hanzod_ready)?;
    let res = finish_link(cfg, link).await;
    if lifecycle::should_launch_ui(ui, no_ui) {
        return tui::run_dashboard();
    }
    res
}

fn is_mount_unsupported_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("unexpected argument '--mount'")
        || lower.contains("virtiofsd not found")
        || lower.contains("guest does not support directory mounts")
}

/// Ensure the base k3s airgap checkpoint exists. Downloads `k3s` and its
/// airgap images tarball in parallel on the host into `~/.hanzo/cache/k3s/<arch>/`
/// and mounts them read-only into an offline checkpoint VM (zero guest proxy
/// download). Falls back to the legacy in-guest `curl` path only if `--mount`
/// is unavailable on this host.
async fn ensure_k3s_checkpoint(bin: &Path, strict_registry: bool) -> Result<()> {
    let cp = checkpoint();
    vm::preflight_boot(bin)?;
    if vm::checkpoint_exists(bin, &cp)? {
        return Ok(());
    }
    let plan = manifest::k3s_artifacts(strict_registry)?;

    if vm::supports_checkpoint_mount() {
        let cache_dir = manifest::k3s_cache_dir()?;
        println!(
            "{} preparing k3s artifacts in {} …",
            "→".cyan(),
            cache_dir.display()
        );
        manifest::download_k3s_cache(&plan, &cache_dir).await?;
        let install = manifest::mounted_install_cmd_for(&plan);
        let opts = vm::CheckpointOptions {
            allow_net: false,
            cpus: Some(vm::checkpoint_cpus()),
            mounts: vec![(cache_dir, manifest::K3S_CACHE_MOUNT.to_string())],
        };
        match vm::ensure_checkpoint_with(bin, &cp, &install, &opts) {
            Ok(()) => return Ok(()),
            Err(err) if is_mount_unsupported_error(&err.to_string()) => {
                crate::warn(&format!(
                    "host-mounted checkpoint creation unavailable ({err:#}); falling back to in-guest download"
                ));
            }
            Err(err) => return Err(err),
        }
    }

    let install = install_cmd(strict_registry)?;
    let opts = vm::CheckpointOptions {
        allow_net: true,
        cpus: Some(vm::checkpoint_cpus()),
        mounts: Vec::new(),
    };
    vm::ensure_checkpoint_with(bin, &cp, &install, &opts)
}

fn collect_orphan_vm(dir: &Path, hint: &str) -> Result<()> {
    if let Some(pid) = running(dir, VM) {
        crate::warn(&format!(
            "collecting an orphaned vm (pid {pid}) from an earlier boot"
        ));
        if !stop(pid, Duration::from_secs(10)) {
            bail!("an earlier vm (pid {pid}) is still running — `{hint}` first");
        }
        clear_pid(dir, VM);
    }
    Ok(())
}

async fn register_hanzod_upstream() -> bool {
    match host::register_upstream(Some(&format!("127.0.0.1:{LOCAL_PORT}"))).await {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "{} k3s is up, but registering local cloud with hanzod failed:\n  {e:#}\n  \
                 Install/upgrade the unified daemon with `hanzo upgrade hanzod` (then `hanzo host start`) \
                 to expose http://127.0.0.1:3690; the local cloud is already reachable directly at http://127.0.0.1:{LOCAL_PORT}.",
                "warning:".yellow().bold()
            );
            false
        }
    }
}

/// `hanzo up --local`: Cloud from an image this machine built (`up/local.rs`).
/// `built` is how long the checkout's own build took, when this invocation ran it.
#[cfg(unix)]
pub async fn up_local(
    cfg: &mut Config,
    boot: Boot,
    built: Option<Duration>,
    link: Option<String>,
    ui: bool,
    no_ui: bool,
) -> Result<()> {
    local::up(cfg, boot, built).await?;
    let res = finish_link(cfg, link).await;
    if lifecycle::should_launch_ui(ui, no_ui) {
        return tui::run_dashboard();
    }
    res
}

#[cfg(not(unix))]
pub async fn up_local(
    _cfg: &mut Config,
    _boot: Boot,
    _built: Option<Duration>,
    _link: Option<String>,
    _ui: bool,
    _no_ui: bool,
) -> Result<()> {
    bail!("`hanzo up --local` needs the microVM runtime, which this platform does not have")
}

/// Run a checkout's declared local build and answer the image layout it wrote.
#[cfg(unix)]
pub fn prepare_local(arg: &str, cwd: &Path) -> Result<(String, Duration)> {
    local::prepare(arg, cwd)
}

#[cfg(not(unix))]
pub fn prepare_local(_arg: &str, _cwd: &Path) -> Result<(String, Duration)> {
    bail!("`hanzo up --local` needs the microVM runtime, which this platform does not have")
}

pub fn dashboard() -> Result<()> {
    tui::run_dashboard()
}

#[allow(dead_code)]
pub fn console() -> Result<()> {
    tui::run_dashboard()
}

#[cfg(windows)]
fn endpoints() -> Result<()> {
    endpoints_with_hanzod(true)
}

fn endpoints_with_hanzod(hanzod_ready: bool) -> Result<()> {
    print!(
        "{}",
        format_endpoints(
            &kubeconfig_path()?,
            hanzod_ready,
            &lifecycle::platform::Shell::here()
        )
    );
    Ok(())
}

pub(crate) fn format_endpoints(
    kubeconfig: &Path,
    hanzod_ready: bool,
    shell: &lifecycle::platform::Shell,
) -> String {
    let cloud_line = if hanzod_ready {
        format!(
            "  the cloud             http://127.0.0.1:3690  via hanzod → 127.0.0.1:{LOCAL_PORT}  (hanzo network use local)\n"
        )
    } else {
        format!(
            "  the cloud (direct)    http://127.0.0.1:{LOCAL_PORT}  (http://127.0.0.1:3690 requires hanzod: `hanzo upgrade hanzod`)\n"
        )
    };
    format!(
        "  {}\n{cloud_line}  the cloud (HTTPS)     https://127.0.0.1:{LOCAL_HTTPS_PORT}  (.zt DNS: 127.0.0.1:{LOCAL_DNS_PORT} · CA env: hanzo up ca)\n  what this cluster is  hanzo up --attest\n",
        shell.export_line("KUBECONFIG", &kubeconfig.display().to_string())
    )
}

/// `hanzo up ca` — ensure Hanzo's self-contained local dev Root CA exists and
/// print its path, `.zt` DNS responder address, and shell TLS exports (zero OS
/// keychain manipulation).
pub fn ca(env_only: bool, path_only: bool, json: bool) -> Result<()> {
    let ca = pki::ensure_ca()?;
    if path_only {
        println!("{}", ca.cert_path.display());
        return Ok(());
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&pki::ca_json(&ca.cert_path))?
        );
        return Ok(());
    }
    let shell = lifecycle::platform::Shell::here();
    if env_only {
        print!("{}", pki::format_ca_exports(&ca.cert_path, &shell));
    } else {
        print!("{}", pki::format_ca_summary(&ca.cert_path, &shell));
    }
    Ok(())
}

pub(crate) fn supervisor_args(boot: &Boot, org: Option<&str>, runtime_only: bool) -> Vec<String> {
    let mut args = vec!["cloud".to_string(), "up".to_string()];
    if let Some(org) = org {
        args.extend(["--as".to_string(), org.to_string()]);
    }
    args.extend([
        "--cpus".to_string(),
        boot.cpus.to_string(),
        "--memory".to_string(),
        boot.memory_mb.to_string(),
        "--disk-size".to_string(),
        boot.disk_mb.to_string(),
        "--cloud".to_string(),
        boot.cloud.clone(),
    ]);
    if let Some(staged) = boot.staged.as_deref() {
        args.extend(["--staged".to_string(), staged.to_string()]);
    }
    if let Some(issuer) = boot.iam_issuer.as_deref() {
        args.extend(["--iam-issuer".to_string(), issuer.to_string()]);
    }
    if let Some(ai_url) = boot.ai_base_url.as_deref() {
        args.extend(["--ai-base-url".to_string(), ai_url.to_string()]);
    }
    if boot.strict_registry {
        args.push("--strict-registry".to_string());
    }
    args.push("supervise".to_string());
    if runtime_only {
        args.push("--runtime-only".to_string());
    }
    args
}

fn spawn_supervisor(
    dir: &Path,
    boot: &Boot,
    org: Option<&str>,
    runtime_only: bool,
    extra_env: &std::collections::BTreeMap<String, String>,
) -> Result<std::process::Child> {
    let exe = std::env::current_exe().context("resolving our own binary")?;
    let path = dir.join("supervisor.log");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .truncate(false)
        .open(&path)
        .and_then(|f| f.set_len(0).map(|()| f))
        .with_context(|| format!("creating {}", path.display()))?;
    let mut cmd = Command::new(exe);
    cmd.args(supervisor_args(boot, org, runtime_only));
    for (k, v) in extra_env {
        if std::env::var(k)
            .ok()
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            cmd.env(k, v);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(
            log.try_clone().context("duplicating the log handle")?,
        ))
        .stderr(Stdio::from(log));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn().context("starting the k3s supervisor")
}

fn log_tail(path: &Path, max_lines: usize) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].join(" | "))
}

#[cfg(any(unix, test))]
pub(crate) fn wait_ready_state(dir: &Path) -> Result<()> {
    wait_ready_state_for(dir, None)
}

pub(crate) fn wait_ready_state_for(
    dir: &Path,
    mut supervisor: Option<&mut std::process::Child>,
) -> Result<()> {
    use std::io::{IsTerminal, Write};
    const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let log = dir.join("supervisor.log");
    let started = Instant::now();
    let deadline = started + UP_TIMEOUT;
    let is_tty = std::io::stderr().is_terminal();
    let mut frame_idx: usize = 0;
    let mut drew = false;
    let clear = |d: bool| {
        if is_tty && d {
            let _ = write!(std::io::stderr(), "\r\x1b[2K");
            let _ = std::io::stderr().flush();
        }
    };
    loop {
        let state = read_state(dir);
        match state.as_deref() {
            // "stopped" means `hanzo down` scaled Cloud to 0 while keeping the k3s
            // supervisor warm; "cloud-starting" means k3s is already up while a
            // rollout is in flight. In all four states the k3s runtime is ready.
            Some("ready") | Some("runtime-ready") | Some("stopped") | Some("cloud-starting") => {
                clear(drew);
                return Ok(());
            }
            Some(s) if s.starts_with("error") || s.starts_with("down") => {
                clear(drew);
                bail!("{s} — see {}", log.display())
            }
            _ => {}
        }
        if let Some(child) = supervisor.as_deref_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                clear(drew);
                if let Some(s) = read_state(dir) {
                    if matches!(
                        s.as_str(),
                        "ready" | "runtime-ready" | "stopped" | "cloud-starting"
                    ) {
                        return Ok(());
                    }
                    if s.starts_with("error") || s.starts_with("down") {
                        bail!("{s} — see {}", log.display());
                    }
                }
                let detail = log_tail(&log, 6)
                    .map(|t| format!(": {t}"))
                    .unwrap_or_default();
                bail!(
                    "k3s supervisor exited before ready ({status}){detail} — see {}",
                    log.display()
                );
            }
        }
        let now = Instant::now();
        if now >= deadline {
            clear(drew);
            bail!(
                "k3s did not come up within {}s — see {}",
                UP_TIMEOUT.as_secs(),
                log.display()
            );
        }
        if is_tty {
            let spinner = FRAMES[frame_idx % FRAMES.len()];
            frame_idx = frame_idx.wrapping_add(1);
            let label = state.as_deref().unwrap_or("booting k3s");
            let elapsed = now.duration_since(started).as_secs();
            let _ = write!(
                std::io::stderr(),
                "\r\x1b[2K  {spinner} runtime — {label} ({elapsed}s)"
            );
            let _ = std::io::stderr().flush();
            drew = true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

async fn finish_link(cfg: &mut Config, cluster: Option<String>) -> Result<()> {
    crate::commands::machines::host::ensure_linked(cfg).await;
    let Some(cluster) = cluster else {
        return Ok(());
    };
    let caller = link::Caller::sign_in(cfg, None).await?;
    let target = format!("127.0.0.1:{K3S_PORT}");
    let dns = link::publish(&caller, &format!("k8s-{cluster}"), &target).await?;
    println!(
        "{} {} → {target} — `hanzo link --install` carries it",
        "✓".green(),
        dns.cyan().bold()
    );
    Ok(())
}

pub async fn status() -> Result<()> {
    #[cfg(windows)]
    {
        let addr = format!("127.0.0.1:{LOCAL_PORT}");
        if host::healthy(&addr).await {
            match host::running_pid() {
                Some(pid) => println!(
                    "{} local cloud running at http://{addr} (pid {pid})",
                    "●".green()
                ),
                None => println!("{} local cloud running at http://{addr}", "●".green()),
            }
            return Ok(());
        }
    }

    let dir = up_dir()?;
    if running(&dir, SUPERVISOR).is_none() && host_native_k3s_active() {
        println!(
            "{} native Linux k3s active on https://127.0.0.1:{K3S_PORT}",
            "●".green()
        );
        return Ok(());
    }
    let Some(pid) = running(&dir, SUPERVISOR) else {
        if let Some(vm) = running(&dir, VM) {
            println!(
                "{} a vm (pid {vm}) is running with no supervisor — `hanzo down`",
                "●".yellow()
            );
        } else {
            println!("{} not running", "○".dimmed());
        }
        return Ok(());
    };
    let state = read_state(&dir).unwrap_or_else(|| "unknown".into());
    println!("{} supervisor running (pid {pid}, {state})", "●".green());
    println!(
        "  logs {}",
        dir.join("supervisor.log").display().to_string().dimmed()
    );
    let kc = existing_or_canonical_kubeconfig_path()?;
    if !kc.exists() {
        println!("  no kubeconfig yet ({})", kc.display());
        return Ok(());
    }
    match which::which("kubectl") {
        Ok(kubectl) => {
            let _ = Command::new(kubectl)
                .arg("--kubeconfig")
                .arg(&kc)
                .args(["get", "nodes"])
                .status();
        }
        Err(_) => println!("  kubectl not on PATH — KUBECONFIG={}", kc.display()),
    }
    Ok(())
}

/// `hanzo start` — boot the local Hanzo runtime (microVM or native Linux k3s)
/// without deploying Cloud or user workloads.
#[cfg_attr(windows, allow(unreachable_code, unused_variables))]
pub async fn start(cfg: &mut Config, boot: Boot, native: bool) -> Result<()> {
    lifecycle::runtime::check_owner(native, host_native_k3s_active(), managed_vm_active())?;
    #[cfg(windows)]
    {
        bail!(
            "`hanzo start` boots a Linux k3s microVM (`hanzo-vm`), which is not supported natively on Windows.\n\
             Either run `hanzo up` for the native Windows local Cloud host, or run `hanzo start` inside WSL2:\n  \
               wsl --install   # if WSL2 is not set up yet"
        );
    }

    let dir = up_dir()?;
    if let Some(pid) = running(&dir, SUPERVISOR) {
        let state = read_state(&dir).unwrap_or_else(|| "unknown".into());
        println!(
            "{} Hanzo runtime already running (supervisor pid {pid}, {state})",
            "●".green()
        );
        return Ok(());
    }
    if native {
        if host_native_k3s_active() {
            let kc = adopt_native_linux_kubeconfig()?;
            write_state(&dir, "runtime-ready");
            println!(
                "{} Hanzo native Linux runtime ready — k3s at https://127.0.0.1:{K3S_PORT} (run `hanzo up` to start Cloud)",
                "✓".green()
            );
            println!("  {}", lifecycle::platform::kubeconfig_line(&kc));
            return Ok(());
        } else {
            // Attempt to start system k3s unit if installed without password prompt
            let _ = Command::new("systemctl")
                .args(["start", "--no-ask-password", "k3s.service"])
                .status();
            if host_native_k3s_active() {
                let kc = adopt_native_linux_kubeconfig()?;
                write_state(&dir, "runtime-ready");
                println!(
                    "{} Hanzo native Linux runtime started — k3s at https://127.0.0.1:{K3S_PORT}",
                    "✓".green()
                );
                println!("  {}", lifecycle::platform::kubeconfig_line(&kc));
                return Ok(());
            }
            bail!(
                "--native Linux runtime requested, but host `k3s` is not active on 127.0.0.1:{K3S_PORT}.\n\
                 Start host k3s (`sudo systemctl start k3s`) or omit `--native` to boot a `hanzo-vm` microVM."
            );
        }
    }

    vm::preflight_host()?;
    collect_orphan_vm(&dir, "hanzo stop")?;
    let bin = vm::resolve_or_install().await?;
    if !persist::has_state_checkpoint() {
        ensure_k3s_checkpoint(&bin, boot.strict_registry).await?;
    }

    write_state(&dir, "starting");
    let mut sup = spawn_supervisor(
        &dir,
        &boot,
        cfg.org.as_deref(),
        true,
        &std::collections::BTreeMap::new(),
    )?;
    wait_ready_state_for(&dir, Some(&mut sup))?;

    let kc = kubeconfig_path()?;
    if kc.is_file() {
        if let Ok(kube) = KubeClient::from_kubeconfig(&kc) {
            if kube
                .cloud_replicas()
                .await
                .ok()
                .flatten()
                .is_some_and(|r| r > 0)
            {
                kube.rollout("hanzo", "cloud", UP_TIMEOUT).await?;
                write_state(&dir, "ready");
                let _ = host::register_upstream(Some(&format!("127.0.0.1:{LOCAL_PORT}"))).await;
                println!(
                    "{} Hanzo runtime & Cloud resumed — Ready at http://127.0.0.1:{LOCAL_PORT} (API at https://127.0.0.1:{K3S_PORT})",
                    "✓".green()
                );
                println!("  {}", lifecycle::platform::kubeconfig_line(&kc));
                return Ok(());
            }
        }
    }

    println!(
        "{} Hanzo runtime started — k3s Ready at https://127.0.0.1:{K3S_PORT} (run `hanzo up` to start Cloud)",
        "✓".green()
    );
    println!("  {}", lifecycle::platform::kubeconfig_line(&kc));
    Ok(())
}

/// `hanzo stop` — gracefully drain workloads (Cloud + user apps), checkpoint
/// the live ext4 disk, stop k3s and shut down the microVM; leave `hanzod` running.
pub async fn stop_runtime() -> Result<()> {
    stop_runtime_saving(true).await
}

pub(crate) async fn stop_runtime_saving(save: bool) -> Result<()> {
    #[cfg(windows)]
    if let Some(_pid) = host::stop_recorded_pid()? {
        let _ = save;
        let dir = up_dir()?;
        write_state(&dir, "down");
        println!("{} local cloud stopped", "✓".green());
        return Ok(());
    }

    let dir = up_dir()?;
    let (supervisor, vm_pid) = (running(&dir, SUPERVISOR), running(&dir, VM));
    if supervisor.is_none() && vm_pid.is_none() {
        clear_pid(&dir, SUPERVISOR);
        clear_pid(&dir, VM);
        vm::prune();
        if host_native_k3s_active() {
            if let Some(kc) = existing_local_kubeconfig_path() {
                if let Ok(kube) = KubeClient::from_kubeconfig(&kc) {
                    let _ = kube.scale_cloud(0).await;
                }
            }
            let _ = Command::new("systemctl")
                .args(["stop", "--no-ask-password", "k3s.service"])
                .status();
            write_state(&dir, "down");
            println!("{} native Linux runtime workloads drained", "✓".green());
            return Ok(());
        }
        println!("{} not running", "○".dimmed());
        return Ok(());
    }

    #[cfg(unix)]
    if let Some(pid) = supervisor {
        match control::call(&dir, &control::Request::Stop { save }, |msg| {
            println!("  {}", msg.dimmed());
        }) {
            Ok(_) => {
                let deadline = Instant::now() + Duration::from_secs(10);
                while alive(pid) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                clear_pid(&dir, SUPERVISOR);
                clear_pid(&dir, VM);
                vm::prune();
                write_state(&dir, "down");
                if save {
                    println!(
                        "{} stopped (k3s microVM checkpoint saved — data & local images preserved)",
                        "✓".green()
                    );
                } else {
                    println!("{} down (k3s microVM stopped)", "✓".green());
                }
                return Ok(());
            }
            Err(control::Unreachable::NoSocket) if save => {
                crate::warn(
                    "running runtime predates checkpoint-on-stop; stopping without saving disk",
                );
            }
            Err(control::Unreachable::Other(e)) if save => {
                crate::warn(&format!(
                    "could not checkpoint runtime disk before stop ({e:#}); stopping microVM"
                ));
            }
            Err(_) => {}
        }
    }

    down_vm(&dir, supervisor)
}

pub async fn ps() -> Result<()> {
    crate::commands::lifecycle::ps(false).await
}

pub async fn reset(all: bool) -> Result<()> {
    let _ = stop_runtime_saving(false).await;
    if let Ok(dir) = up_dir() {
        if dir.exists() {
            std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
            println!("{} removed {}", "✓".green(), dir.display());
        }
    }
    if let Ok(kc) = kubeconfig_path() {
        if kc.exists() {
            std::fs::remove_file(&kc).with_context(|| format!("removing {}", kc.display()))?;
            println!("{} removed {}", "✓".green(), kc.display());
        }
    }
    if let Some(legacy) = legacy_kubeconfig_path() {
        if legacy.exists() {
            std::fs::remove_file(&legacy)
                .with_context(|| format!("removing {}", legacy.display()))?;
            println!("{} removed {}", "✓".green(), legacy.display());
        }
    }
    if persist::delete_state_checkpoint() {
        println!("{} cleared saved runtime state checkpoint", "✓".green());
    }
    if all {
        if let Ok(bin) = vm::resolve_or_install().await {
            let cp = checkpoint();
            let _ = Command::new(&bin)
                .args(["checkpoint", "delete", &cp])
                .status();
            let legacy = format!("k3s-{}", vm::VM_VERSION);
            let _ = Command::new(&bin)
                .args(["checkpoint", "delete", &legacy])
                .status();
            println!("{} cleared k3s microVM checkpoints", "✓".green());
        }
    }
    println!(
        "{} local environment reset (run `hanzo up` to boot fresh)",
        "✓".green()
    );
    Ok(())
}

pub async fn down(stop_vm: bool) -> Result<()> {
    if stop_vm {
        return stop_runtime().await;
    }
    #[cfg(windows)]
    if let Some(_pid) = host::stop_recorded_pid()? {
        let dir = up_dir()?;
        write_state(&dir, "down");
        println!("{} local cloud down", "✓".green());
        return Ok(());
    }

    let dir = up_dir()?;
    let (supervisor, vm_pid) = (running(&dir, SUPERVISOR), running(&dir, VM));
    let native = supervisor.is_none() && host_native_k3s_active();
    if supervisor.is_none() && vm_pid.is_none() && !native {
        clear_pid(&dir, SUPERVISOR);
        clear_pid(&dir, VM);
        println!("{} not running", "○".dimmed());
        return Ok(());
    }

    if supervisor.is_some() || native {
        let kc = if native {
            adopt_native_linux_kubeconfig()
                .unwrap_or_else(|_| existing_local_kubeconfig_path().unwrap_or_default())
        } else {
            existing_or_canonical_kubeconfig_path()?
        };
        if kc.exists() {
            match KubeClient::from_kubeconfig(&kc) {
                Ok(kube) => match kube.scale_cloud(0).await {
                    Ok(()) => {
                        write_state(&dir, "stopped");
                        println!(
                            "{} hanzo stopped (k3s runtime kept warm — next `hanzo up` skips image pulls; run `hanzo stop` to shut down the runtime too)",
                            "✓".green()
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        crate::warn(&format!(
                            "could not scale cloud deployment on local k3s ({e:#}); stopping the runtime instead"
                        ));
                    }
                },
                Err(e) => {
                    crate::warn(&format!(
                        "could not load {} ({e:#}); stopping the runtime instead",
                        kc.display()
                    ));
                }
            }
        }
    }

    down_vm(&dir, supervisor)
}

fn down_vm(dir: &Path, supervisor: Option<i32>) -> Result<()> {
    if let Some(pid) = supervisor {
        if !stop(pid, Duration::from_secs(30)) {
            bail!("supervisor (pid {pid}) did not exit");
        }
    }
    clear_pid(dir, SUPERVISOR);
    #[cfg(unix)]
    let _ = std::fs::remove_file(control::socket_path(dir));
    if let Some(pid) = running(dir, VM) {
        if !stop(pid, Duration::from_secs(10)) {
            bail!("the vm (pid {pid}) did not exit");
        }
        vm::remove_instance_dir(pid as u32);
    }
    clear_pid(dir, VM);
    // A vm that is stopped by signal leaves its disk behind — the whole of it, 32 GiB
    // by default, once for every stop — and nothing boots from it again.
    vm::prune();

    write_state(dir, "down");
    println!("{} down (k3s microVM stopped)", "✓".green());
    Ok(())
}

pub(crate) fn service_argv(argv: Vec<String>) -> (String, Vec<String>) {
    let mut it = argv.into_iter();
    let service = it.next().unwrap_or_else(|| "cloud".into());
    let mut rest: Vec<String> = it.collect();
    if rest.first().map(String::as_str) == Some("--") {
        rest.remove(0);
    }
    (service, rest)
}

pub async fn deprecated_service(argv: Vec<String>) -> Result<()> {
    let (service, rest) = service_argv(argv);
    crate::warn(&format!(
        "`hanzo up {service}` is now `hanzo host serve {service}`; \
         this forwarding goes away next release"
    ));
    host::serve(service, rest).await
}
