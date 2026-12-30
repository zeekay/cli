//! `hanzo vm <args…>` — the native microVM CLI (hanzoai/vm), run verbatim — and
//! the one way this CLI drives it: install, checkpoints, and the stdio wire that
//! `hanzo up` and `hanzo build` both boot their vms through.
//!
//! One resolver, no reimplementation: `hanzo-vm` on PATH, else the place its
//! installer puts it (`~/.local/bin/hanzo-vm`) — and when neither exists, or the
//! found binary is older than [`VM_VERSION`], the CLI installs that pinned
//! release itself. `hanzo up` boots its k3s VM through the same
//! [`resolve_or_install`], so "where is the vm binary?" is answered in exactly
//! one place and a clean machine needs no separate install step.
//!
//! The pin is deliberate: the CLI controls which vm it spawns, never "latest at
//! runtime", so the same CLI build always boots the same vm. The release asset
//! is `hanzo-vm-v<VER>-<platform>.tar.gz` with a `.sha256` sidecar (the exact
//! names hanzoai/vm's install.sh and assets.rs use); the download is refused on
//! a digest mismatch. On macOS the fresh binary is ad-hoc signed with the
//! Virtualization.framework entitlement — unsigned, the kernel SIGKILLs it.

use crate::commands::launch;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use colored::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};
use vm_measure::{attest, Log};

/// The hanzoai/vm release this CLI installs and spawns.
pub(crate) const VM_VERSION: &str = "2.2.0";

/// The Virtualization.framework entitlement (hanzoai/vm's `vm.entitlements`),
/// vendored so signing needs no second download.
#[cfg(target_os = "macos")]
const ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
</dict>
</plist>
"#;

/// Locate an existing `hanzo-vm`: PATH first, then the installer's default.
fn resolve() -> Option<PathBuf> {
    which::which("hanzo-vm").ok().or_else(|| {
        let p = dirs::home_dir()?.join(".local/bin/hanzo-vm");
        p.is_file().then_some(p)
    })
}

/// Whether the pinned `hanzo-vm` is already here, so a plan can say whether
/// the apply downloads it. Runs the binary's `--version`, nothing else.
pub(crate) fn installed_current() -> bool {
    resolve()
        .and_then(|b| binary_version(&b))
        .is_some_and(|found| !older(&found, VM_VERSION))
}

/// Locate `hanzo-vm`, installing the pinned release when it is absent or older
/// than [`VM_VERSION`]. The ONE entry point — `hanzo vm` and `hanzo up` both
/// come through here, so a bare machine bootstraps instead of erroring.
pub(crate) async fn resolve_or_install() -> Result<PathBuf> {
    if let Some(bin) = resolve() {
        match binary_version(&bin) {
            Some(found) if !older(&found, VM_VERSION) => return Ok(bin),
            Some(found) => eprintln!(
                "hanzo-vm {found} at {} is older than the pinned v{VM_VERSION} — updating",
                bin.display()
            ),
            // `--version` failed: a broken install (on macOS typically an
            // unsigned binary the kernel kills). Reinstalling is the repair.
            None => eprintln!(
                "hanzo-vm at {} does not answer --version — reinstalling",
                bin.display()
            ),
        }
    }
    install().await
}

/// `hanzo vm <args…>` — exec the binary with the args verbatim. A passthrough is
/// transparent: the child owns the terminal and its exit is our exit, exactly
/// the [`launch`] contract.
pub async fn run(args: Vec<String>) -> Result<()> {
    let bin = resolve_or_install().await?;
    if args_need_virtualization(&args) {
        preflight_boot(&bin)?;
    }
    launch::exec(&bin, &args)
}

/// Whether a `hanzo vm <args…>` invocation will boot a VM and therefore needs
/// host virtualization prerequisites checked before exec.
fn args_need_virtualization(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        None
        | Some(
            "-h" | "--help" | "help" | "-V" | "--version" | "version" | "measure" | "init"
            | "upgrade" | "prune" | "capabilities",
        ) => false,
        Some("run") if matches!(args.get(1).map(String::as_str), Some("-h" | "--help")) => false,
        Some("checkpoint") => matches!(args.get(1).map(String::as_str), Some("create")),
        Some(_) => true,
    }
}

/// ARM64 KVM builds through 2.0.2 could connect a second launch to an
/// existing guest. Require evidence from the selected companion, even for
/// a locally rebuilt binary reporting the same version. Never try a guest
/// connection to probe this.
fn exclusive_guest_cid(data: &[u8]) -> bool {
    serde_json::from_slice::<Value>(data)
        .ok()
        .and_then(|v| v.get("exclusive_guest_cid")?.as_bool())
        == Some(true)
}

fn check_isolation(bin: &Path) -> Result<()> {
    if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        let supported = Command::new(bin)
            .arg("capabilities")
            .output()
            .is_ok_and(|out| out.status.success() && exclusive_guest_cid(&out.stdout));
        if !supported {
            bail!("refusing ARM64 KVM boot: {} does not confirm exclusive guest CID ownership. Install a fixed hanzo-vm with the exclusive_guest_cid capability.", bin.display());
        }
    }
    Ok(())
}

/// Check before mutating desired state or draining a running VM. Until the
/// installer pin moves, a fresh 2.0.2 download cannot satisfy this check.
pub(crate) fn check_installed_isolation() -> Result<()> {
    if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        if let Some(bin) = resolve() {
            return check_isolation(&bin);
        }
        if VM_VERSION == "2.0.2" {
            bail!("the pinned hanzo-vm 2.0.2 lacks exclusive guest CID ownership on ARM64 Linux. Install a fixed companion before booting.");
        }
    }
    Ok(())
}

pub(crate) fn preflight_boot(bin: &Path) -> Result<()> {
    check_isolation(bin)?;
    preflight_host()
}

/// State of `/dev/kvm` on a Linux virtualization host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum KvmState {
    Available,
    Missing,
    Unreadable,
}

/// Validate Linux `/dev/kvm` presence and permissions for any Linux architecture.
pub(crate) fn require_kvm(kvm: KvmState) -> Result<()> {
    check_linux_kvm(kvm, std::env::consts::ARCH)
}

/// Validate Linux `/dev/kvm` presence and permissions for both `x86_64` and `aarch64`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn check_linux_kvm(kvm: KvmState, arch: &str) -> Result<()> {
    let module_hint = match arch {
        "x86_64" => "sudo modprobe kvm_intel   # or: sudo modprobe kvm_amd",
        _ => "sudo modprobe kvm",
    };
    match kvm {
        KvmState::Missing => bail!(
            "/dev/kvm does not exist — KVM is required to run hanzo-vm on Linux {arch}.\n\
             Enable CPU virtualization in firmware and load the KVM module:\n  \
               {module_hint}"
        ),
        KvmState::Unreadable => bail!(
            "/dev/kvm is not readable/writable by the current user.\n\
             Add your user to the `kvm` group and start a new login session:\n  \
               sudo usermod -aG kvm $USER && newgrp kvm"
        ),
        KvmState::Available => Ok(()),
    }
}

/// Validate Linux x86-64 virtualization prerequisites, separating `/dev/kvm`
/// issues from a missing `cloud-hypervisor` binary so users never see the
/// misleading `"Virtualization is not enabled on this machine"` error.
pub(crate) fn check_linux_x86_64_host(
    kvm: KvmState,
    cloud_hypervisor: Option<&Path>,
) -> Result<()> {
    check_linux_kvm(kvm, "x86_64")?;
    if cloud_hypervisor.is_none() {
        bail!(
            "cloud-hypervisor is required on Linux x86-64 (not found in PATH or ~/.local/bin).\n\
             Install the pinned release into ~/.local/bin:\n  \
               mkdir -p ~/.local/bin && curl -fsSL -o ~/.local/bin/cloud-hypervisor \\\n    \
                 https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v53.0/cloud-hypervisor-static && \\\n    \
                 chmod +x ~/.local/bin/cloud-hypervisor"
        );
    }
    Ok(())
}

/// Validate macOS `Virtualization.framework` prerequisites before spawning `hanzo-vm`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn check_macos_virtualization_host(
    arch: &str,
    hv_support: Option<i64>,
    codesigned_entitled: Option<bool>,
) -> Result<()> {
    if arch != "aarch64" {
        bail!(
            "hanzo-vm requires Apple Silicon (arm64) Virtualization.framework (detected `{arch}`).\n\
             Connect to a remote cluster (`hanzo network use ...`) or use a Linux KVM host."
        );
    }
    if hv_support == Some(0) {
        bail!(
            "Virtualization.framework is unavailable (`kern.hv_support=0`).\n\
             Ensure this Mac supports hypervisor execution and is not inside an unprivileged nested VM."
        );
    }
    if codesigned_entitled == Some(false) {
        bail!(
            "hanzo-vm is missing the `com.apple.security.virtualization` entitlement and macOS will SIGKILL it.\n\
             Reinstall and re-sign the pinned binary:\n  \
               hanzo reset --all && hanzo start"
        );
    }
    Ok(())
}

pub(crate) fn probe_kvm(path: &Path) -> KvmState {
    if !path.exists() {
        return KvmState::Missing;
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(_) => KvmState::Available,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => KvmState::Missing,
        Err(_) => KvmState::Unreadable,
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn find_cloud_hypervisor() -> Option<PathBuf> {
    if let Ok(found) = which::which("cloud-hypervisor") {
        return Some(found);
    }
    let fallback = dirs::home_dir()?.join(".local/bin/cloud-hypervisor");
    is_executable_file(&fallback).then_some(fallback)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn find_virtiofsd() -> Option<PathBuf> {
    if let Ok(found) = which::which("virtiofsd") {
        return Some(found);
    }
    let fallback = dirs::home_dir()?.join(".local/bin/virtiofsd");
    is_executable_file(&fallback).then_some(fallback)
}

/// Whether `hanzo-vm checkpoint create --mount` is supported on this host.
/// macOS Virtualization.framework and Linux aarch64 KVM have built-in virtiofs;
/// Linux x86-64 (cloud-hypervisor) requires `virtiofsd` on PATH or `~/.local/bin`.
pub(crate) fn supports_checkpoint_mount() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        find_virtiofsd().is_some()
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        true
    }
}

/// Whether `cloud-hypervisor` — what `hanzo-vm` drives on Linux x86-64 — is
/// on PATH or in `~/.local/bin`. Only that platform needs it.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn cloud_hypervisor_present() -> bool {
    find_cloud_hypervisor().is_some()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn cloud_hypervisor_present() -> bool {
    false
}

/// Preflight check before spawning `hanzo-vm` on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn preflight_host() -> Result<()> {
    let kvm = probe_kvm(Path::new("/dev/kvm"));
    #[cfg(target_arch = "x86_64")]
    {
        let ch = find_cloud_hypervisor();
        check_linux_x86_64_host(kvm, ch.as_deref())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        check_linux_kvm(kvm, std::env::consts::ARCH)
    }
}

/// Preflight check before spawning `hanzo-vm` on macOS.
#[cfg(target_os = "macos")]
pub(crate) fn preflight_host() -> Result<()> {
    let hv_support = Command::new("sysctl")
        .args(["-n", "kern.hv_support"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<i64>()
                .ok()
        });
    let codesigned_entitled = resolve().and_then(|bin| {
        let out = Command::new("codesign")
            .args(["-d", "--entitlements", ":-"])
            .arg(&bin)
            .output()
            .ok()?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Some(out.status.success() && combined.contains("com.apple.security.virtualization"))
    });
    check_macos_virtualization_host(std::env::consts::ARCH, hv_support, codesigned_entitled)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn preflight_host() -> Result<()> {
    Ok(())
}

// ---- the bootstrap ------------------------------------------------------------

/// Download the pinned release, verify its sha256 sidecar, extract `hanzo-vm`
/// to `~/.local/bin`, and (macOS) sign it for Virtualization.framework.
async fn install() -> Result<PathBuf> {
    let platform = platform(std::env::consts::OS, std::env::consts::ARCH).ok_or_else(|| {
        anyhow!(
            "no hanzo-vm build for {}-{} — it supports macOS arm64 and Linux x86_64/aarch64",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;
    let asset = format!("hanzo-vm-v{VM_VERSION}-{platform}.tar.gz");
    let url = format!("https://github.com/hanzoai/vm/releases/download/v{VM_VERSION}/{asset}");
    eprintln!("installing hanzo-vm v{VM_VERSION} ({platform}) → ~/.local/bin/hanzo-vm …");

    let http = hanzo_client::shared_http_client();
    let tarball = fetch(&http, &url).await?;
    let sidecar = String::from_utf8(fetch(&http, &format!("{url}.sha256")).await?)
        .context("the .sha256 sidecar is not utf-8")?;
    verify_sha256(&tarball, &sidecar, &asset)?;

    let dir = dirs::home_dir()
        .context("no home directory")?
        .join(".local/bin");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let bin = dir.join("hanzo-vm");
    extract(&tarball, "hanzo-vm", &bin)?;
    #[cfg(target_os = "macos")]
    codesign(&bin)?;
    Ok(bin)
}

/// One GET, whole body, non-2xx is an error (a release asset either exists in
/// full or the install is off).
pub(crate) async fn fetch(http: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let resp = http
        .get(url)
        .send()
        .await
        .with_context(|| format!("fetching {url}"))?;
    if !resp.status().is_success() {
        bail!("{url}: HTTP {}", resp.status());
    }
    Ok(resp
        .bytes()
        .await
        .with_context(|| format!("reading {url}"))?
        .to_vec())
}

/// Unpack the tarball entry whose file name is `name` to `dest`, atomically
/// (temp file in the same directory, then rename) and executable.
pub(crate) fn extract(tar_gz: &[u8], name: &str, dest: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(tar_gz));
    for entry in archive.entries().context("reading the release tarball")? {
        let mut entry = entry.context("reading a tarball entry")?;
        if entry.path().context("tarball entry path")?.file_name() != Some(name.as_ref()) {
            continue;
        }
        let tmp = dest.with_extension("tmp");
        entry
            .unpack(&tmp)
            .with_context(|| format!("unpacking to {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        }
        std::fs::rename(&tmp, dest).with_context(|| format!("installing {}", dest.display()))?;
        return Ok(());
    }
    bail!("the release tarball has no {name} binary");
}

/// Ad-hoc sign with the virtualization entitlement. Without it the kernel
/// SIGKILLs the binary the moment it maps Virtualization.framework.
#[cfg(target_os = "macos")]
fn codesign(bin: &Path) -> Result<()> {
    let mut ent = tempfile::NamedTempFile::new().context("creating a temp entitlements file")?;
    std::io::Write::write_all(&mut ent, ENTITLEMENTS.as_bytes())?;
    let out = std::process::Command::new("codesign")
        .args(["--entitlements"])
        .arg(ent.path())
        .args(["--force", "-s", "-"])
        .arg(bin)
        .output()
        .context("running codesign")?;
    if !out.status.success() {
        bail!(
            "codesign failed on {} — hanzo-vm needs the virtualization entitlement to run:\n{}",
            bin.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

// ---- booting one ----------------------------------------------------------------

/// The argv a driver boots a vm with: the stdio wire, the network, the shape, a
/// `-p host:guest` per forward, and the checkpoint the disk starts from.
pub(crate) fn run_args(
    cpus: u32,
    memory_mb: u64,
    disk_mb: u64,
    forwards: &[(u16, u16)],
    from: &str,
) -> Vec<String> {
    let mut args: Vec<String> = ["run", "--stdio", "--allow-net"].map(String::from).to_vec();
    for (flag, value) in [
        ("--cpus", cpus as u64),
        ("--memory", memory_mb),
        ("--disk-size", disk_mb),
    ] {
        args.extend([flag.to_string(), value.to_string()]);
    }
    for (host, guest) in forwards {
        args.extend(["-p".to_string(), format!("{host}:{guest}")]);
    }
    args.extend(["--from".to_string(), from.to_string()]);
    args
}

/// Options for `hanzo-vm checkpoint create`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckpointOptions {
    /// Whether to pass `--allow-net` to the checkpoint build VM.
    pub allow_net: bool,
    /// Optional `--cpus <N>` override for faster checkpoint creation.
    pub cpus: Option<u32>,
    /// Read-only host→guest virtiofs mounts (`(host_dir, guest_dir)`).
    pub mounts: Vec<(PathBuf, String)>,
}

impl Default for CheckpointOptions {
    fn default() -> Self {
        Self {
            allow_net: true,
            cpus: None,
            mounts: Vec::new(),
        }
    }
}

/// Host-scaled vCPU count for checkpoint creation: 4 when the host has >= 4
/// CPUs, capped cleanly at 4 (and at least 1).
pub(crate) fn checkpoint_cpus_for(host_cpus: usize) -> u32 {
    host_cpus.clamp(1, 4) as u32
}

pub(crate) fn checkpoint_cpus() -> u32 {
    let host = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    checkpoint_cpus_for(host)
}

/// Whether `hanzo-vm checkpoint list` already contains `name`.
pub(crate) fn checkpoint_exists(bin: &Path, name: &str) -> Result<bool> {
    let out = Command::new(bin)
        .args(["checkpoint", "list"])
        .output()
        .with_context(|| format!("running {} checkpoint list", bin.display()))?;
    Ok(has_checkpoint(&String::from_utf8_lossy(&out.stdout), name))
}

/// Common ancestor directory for `--mount` host paths so `hanzo-vm`'s CWD
/// containment check (`host.starts_with(cwd)` and `cwd != "/"`) succeeds
/// regardless of where the user invoked `hanzo`.
fn mount_cwd(mounts: &[(PathBuf, String)]) -> Option<PathBuf> {
    let mut iter = mounts
        .iter()
        .map(|(host, _)| std::fs::canonicalize(host).unwrap_or_else(|_| host.clone()));
    let mut common = iter.next()?;
    for path in iter {
        while !path.starts_with(&common) {
            common = common.parent()?.to_path_buf();
        }
    }
    (common != Path::new("/")).then_some(common)
}

/// Create checkpoint `name` when the store lacks it — in the FOREGROUND, with
/// inherited stdio, so its one-time download is visible rather than a silent
/// minute.
pub(crate) fn ensure_checkpoint(bin: &Path, name: &str, install: &str) -> Result<()> {
    ensure_checkpoint_with(bin, name, install, &CheckpointOptions::default())
}

/// Create checkpoint `name` when the store lacks it using explicit VM options
/// (CPU count, network gating, and read-only host mounts).
pub(crate) fn ensure_checkpoint_with(
    bin: &Path,
    name: &str,
    install: &str,
    opts: &CheckpointOptions,
) -> Result<()> {
    preflight_boot(bin)?;
    if checkpoint_exists(bin, name)? {
        return Ok(());
    }
    println!("{} creating the {name} checkpoint (once)…", "→".cyan());
    let mut cmd = Command::new(bin);
    cmd.args(checkpoint_args_with(name, install, opts))
        .stderr(std::process::Stdio::piped());
    if let Some(cwd) = mount_cwd(&opts.mounts) {
        cmd.current_dir(cwd);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("running {} checkpoint create", bin.display()))?;
    // stderr is still shown as it comes; its last lines also ride in the error,
    // so a report says why the create failed, not only its exit status
    // (hanzo-inc/cloud#1296).
    let tail = child.stderr.take().map(tee_tail);
    let status = child
        .wait()
        .with_context(|| format!("running {} checkpoint create", bin.display()))?;
    let tail = tail.and_then(|t| t.join().ok()).unwrap_or_default();
    if !status.success() {
        bail!("{}", create_failure(status, &tail));
    }
    Ok(())
}

/// How many of the child's last stderr lines a failure carries.
const TAIL_LINES: usize = 8;

/// Copy `from` to our stderr line by line, keeping the last [`TAIL_LINES`].
fn tee_tail(from: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<Vec<String>> {
    std::thread::spawn(move || {
        use std::io::{BufRead, Write};
        let mut kept = std::collections::VecDeque::with_capacity(TAIL_LINES);
        for line in std::io::BufReader::new(from).lines().map_while(Result::ok) {
            let _ = writeln!(std::io::stderr(), "{line}");
            if kept.len() == TAIL_LINES {
                kept.pop_front();
            }
            kept.push_back(line);
        }
        kept.into_iter().collect()
    })
}

/// The error for a failed `checkpoint create`: its status, then what it said last.
fn create_failure(status: impl std::fmt::Display, tail: &[String]) -> String {
    let said: Vec<&str> = tail
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if said.is_empty() {
        format!("checkpoint create failed ({status}) and printed nothing on stderr")
    } else {
        format!("checkpoint create failed ({status}): {}", said.join(" | "))
    }
}

/// The one-time checkpoint argv with explicit options (CPU count, network flag,
/// and read-only host mounts).
pub(crate) fn checkpoint_args_with(
    name: &str,
    install: &str,
    opts: &CheckpointOptions,
) -> Vec<String> {
    let mut args = vec!["checkpoint".into(), "create".into(), name.into()];
    if let Some(cpus) = opts.cpus {
        args.extend(["--cpus".into(), cpus.to_string()]);
    }
    if opts.allow_net {
        args.push("--allow-net".into());
    }
    for (host, guest) in &opts.mounts {
        args.extend(["--mount".into(), format!("{}:{guest}", host.display())]);
    }
    args.extend(["--".into(), "sh".into(), "-c".into(), install.into()]);
    args
}

/// The one-time checkpoint: `install` run in the base image, the disk saved as
/// `name`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn checkpoint_args(name: &str, install: &str) -> Vec<String> {
    checkpoint_args_with(name, install, &CheckpointOptions::default())
}

/// Whether `hanzo-vm checkpoint list` names ours (the first column of a row).
fn has_checkpoint(listing: &str, name: &str) -> bool {
    listing
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .any(|first| first == name)
}

/// Remove the disks of vms that are no longer running. `hanzo-vm` keeps an
/// instance's disk when the vm did not shut itself down, which is how every vm this
/// CLI stops ends; `prune` is its own collector for those and leaves a live vm's
/// alone. Best effort: a disk that stays is space, not an error.
pub(crate) fn prune() {
    if crate::commands::lifecycle::client::hermetic_test_mode() {
        return;
    }
    if let Some(bin) = resolve() {
        let _ = Command::new(bin)
            .arg("prune")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Where `hanzo-vm` stores its checkpoints, digests, and per-pid instances:
/// `HANZO_VM_HOME` when set, else `~/.hanzo/vm` (`vm/src/lib.rs` `default_data_dir`).
pub(crate) fn vm_home_dir() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("HANZO_VM_HOME") {
        if !dir.trim().is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    Ok(dirs::home_dir()
        .ok_or_else(|| anyhow!("no home directory"))?
        .join(".hanzo")
        .join("vm"))
}

/// Remove any leftover per-instance working disk for `vm_pid` once that vm
/// process is no longer alive, preventing 26–32 GiB disk leaks across stops.
pub(crate) fn remove_instance_dir_in(vm_home: &Path, vm_pid: u32) {
    if alive(vm_pid as i32) {
        return;
    }
    let _ = std::fs::remove_dir_all(vm_home.join("instances").join(vm_pid.to_string()));
    #[cfg(target_os = "linux")]
    let _ = std::fs::remove_file(format!("/dev/shm/hanzo-vm/{vm_pid}.ext4"));
}

pub(crate) fn remove_instance_dir(vm_pid: u32) {
    if let Ok(home) = vm_home_dir() {
        remove_instance_dir_in(&home, vm_pid);
    }
}

// ---- the processes ----------------------------------------------------------------

/// Parse the single-character process state from Linux `/proc/<pid>/stat`.
/// Format: `<pid> (<comm>) <state> ...` where `<comm>` may contain spaces or
/// parentheses, so anchor on the last `')'`. `'Z'` (zombie) and `'X'`/`'x'`
/// (dead) mean the process has exited and is only awaiting reaping.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_proc_stat_dead(stat: &str) -> bool {
    let Some((_, after_comm)) = stat.rsplit_once(')') else {
        return false;
    };
    matches!(
        after_comm.trim_start().as_bytes().first().copied(),
        Some(b'Z' | b'X' | b'x')
    )
}

#[cfg(target_os = "linux")]
fn unix_pid_is_live(pid: i32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !is_proc_stat_dead(&stat),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            // When `/proc` is mounted, ENOENT/ESRCH means the pid was reaped
            // between `kill(pid, 0)` and reading `/proc/<pid>/stat`.
            !Path::new("/proc/self").exists()
        }
        Err(_) => true,
    }
}

#[cfg(target_os = "macos")]
fn unix_pid_is_live(pid: i32) -> bool {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if rc == size {
        return info.pbi_status != libc::SZOMB;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
fn unix_pid_is_live(_pid: i32) -> bool {
    true
}

/// Signal 0 — plus a zombie check so an exited process awaiting reaping (e.g.
/// an orphaned grandchild under a container PID 1 without an init reaper) is
/// reported dead rather than alive.
#[cfg(unix)]
pub(crate) fn alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    if unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }
    unix_pid_is_live(pid)
}

#[cfg(windows)]
pub(crate) fn alive(pid: i32) -> bool {
    crate::commands::host::win_alive(pid)
}

#[cfg(all(not(unix), not(windows)))]
pub(crate) fn alive(_pid: i32) -> bool {
    false
}

/// Signal a process and everything it started. Every vm this CLI starts is a
/// process-group leader, so `-pid` reaches the group; the direct signal
/// follows in case it is not one. `ESRCH` from either is the answer
/// "already gone", which is the outcome we wanted.
///
/// The group is what makes this complete on x86-64, where the vm runs
/// cloud-hypervisor as a child of its own: signalling only `hanzo-vm` would
/// leave the hypervisor holding the guest's memory and its ports.
#[cfg(unix)]
pub(crate) fn signal(pid: i32, sig: i32) {
    unsafe {
        libc::kill(-pid, sig);
        libc::kill(pid, sig);
    }
}

// ---- the stdio wire -------------------------------------------------------------

/// The `hanzo-vm --stdio` peer: JSON-lines JSON-RPC 2.0 on the child's
/// stdin/stdout (`vm-cli/src/stdio.rs`). Spoken BLOCKING — a driver holds one vm
/// and has nothing else to do while it waits.
pub(crate) struct Rpc {
    pub(crate) child: Child,
    /// Closing this is the designed stop: the guest sees EOF and shuts down.
    /// An `Option` so [`Drop`] can close it while the child is still held.
    stdin: Option<ChildStdin>,
    out: BufReader<ChildStdout>,
    next: u64,
    /// Where the vm's stderr goes, named when it stops mid-conversation.
    log: PathBuf,
}

impl Rpc {
    /// Spawn the vm with its stderr appended to `log`; stdout is the protocol.
    pub(crate) fn start(bin: &Path, args: &[String], log: &Path) -> Result<Rpc> {
        // Only the unit-test wire peer uses a shell instead of a VMM.
        if !cfg!(test) || bin != Path::new("sh") {
            preflight_boot(bin)?;
        }
        let stderr = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .with_context(|| format!("opening {}", log.display()))?;
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr));
        // Its own process group, so a later `stop` reaches whatever the vm
        // started — on x86-64 that is a cloud-hypervisor process holding the
        // guest's memory and its ports.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("starting {}", bin.display()))?;
        let stdin = child.stdin.take().expect("piped stdin");
        let out = BufReader::new(child.stdout.take().expect("piped stdout"));
        Ok(Rpc {
            child,
            stdin: Some(stdin),
            out,
            next: 0,
            log: log.to_path_buf(),
        })
    }

    /// One protocol line. EOF is the vm being gone — its own last words are in
    /// the log, so say where to look rather than guessing why.
    fn read_line(&mut self) -> Result<Value> {
        let mut line = String::new();
        loop {
            line.clear();
            if self.out.read_line(&mut line)? == 0 {
                bail!(
                    "hanzo-vm exited mid-conversation — see {}",
                    self.log.display()
                );
            }
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return Ok(v);
            }
        }
    }

    /// Block until the guest is up, and come back with what was booted.
    ///
    /// The vm sends its launch measurement before it says `ready` — that
    /// ordering is the point: the register is over the images the hypervisor
    /// was handed, taken before the guest could touch anything. A vm that
    /// reports no measurement is refused rather than run unmeasured.
    pub(crate) fn wait_ready(&mut self) -> Result<Log> {
        let mut launch = None;
        loop {
            let line = self.read_line()?;
            match line.get("method").and_then(Value::as_str) {
                Some("measurement") => {
                    let params = line
                        .get("params")
                        .ok_or_else(|| anyhow!("the vm sent a measurement with no log"))?;
                    launch = Some(
                        serde_json::from_value(params.clone())
                            .context("reading the vm's launch measurement")?,
                    );
                }
                Some("ready") => {
                    return launch.ok_or_else(|| {
                        anyhow!("this hanzo-vm booted without reporting a measurement")
                    })
                }
                _ => {}
            }
        }
    }

    /// One call: request out, notifications skipped, this id's result back. An
    /// `error` member is our error, never a silent null.
    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.next += 1;
        let id = self.next;
        let req = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow!("the vm's stdin is closed"))?;
        writeln!(stdin, "{req}").context("writing to hanzo-vm")?;
        stdin.flush().context("flushing to hanzo-vm")?;
        loop {
            let v = self.read_line()?;
            if v.get("id").and_then(Value::as_u64) != Some(id) {
                continue; // a notification (spawned k3s narrating), or nothing of ours
            }
            if let Some(e) = v.get("error") {
                bail!("{method}: {e}");
            }
            return Ok(v.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// Run to completion in the guest: (stdout, stderr, exit code).
    pub(crate) fn exec(&mut self, argv: &[&str]) -> Result<(String, String, i64)> {
        let r = self.call("exec", json!({ "argv": argv }))?;
        let s = |k: &str| {
            r.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let code = r.get("exit_code").and_then(Value::as_i64).unwrap_or(-1);
        Ok((s("stdout"), s("stderr"), code))
    }

    /// Start a long-lived guest process; its output arrives as notifications,
    /// which [`Rpc::call`] skips past.
    pub(crate) fn spawn(&mut self, argv: &[&str]) -> Result<String> {
        let r = self.call("spawn", json!({ "argv": argv }))?;
        r.get("pid")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| anyhow!("spawn answered without a pid: {r}"))
    }

    /// Write a guest file (the wire carries it base64), creating its directory.
    pub(crate) fn write_file(&mut self, path: &str, content: &str) -> Result<()> {
        let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("/");
        self.call("mkdir", json!({ "path": dir, "recursive": true }))?;
        let content = base64::engine::general_purpose::STANDARD.encode(content);
        self.call("write_file", json!({ "path": path, "content": content }))?;
        Ok(())
    }

    /// Create a guest directory and its parents.
    pub(crate) fn mkdir(&mut self, path: &str) -> Result<()> {
        self.call("mkdir", json!({ "path": path, "recursive": true }))?;
        Ok(())
    }

    /// Write bytes to a guest file whose directory already exists. One call, where
    /// [`Rpc::write_file`] is two: this is the one a large transfer is cut into.
    #[cfg(any(unix, test))]
    pub(crate) fn write_bytes(&mut self, path: &str, content: &[u8]) -> Result<()> {
        let content = base64::engine::general_purpose::STANDARD.encode(content);
        self.call("write_file", json!({ "path": path, "content": content }))?;
        Ok(())
    }

    /// Ask the guest's platform for a report over `bind`. On hardware with
    /// neither `/dev/sev-guest` nor `/dev/tdx_guest` the answer is `none`,
    /// which the document records as the fact it is.
    pub(crate) fn attest(&mut self, bind: &str) -> Result<attest::Status> {
        let r = self.call("attest", json!({ "bind": bind }))?;
        serde_json::from_value(r).context("reading the guest's attestation status")
    }

    /// Read a guest file (the wire carries it base64).
    pub(crate) fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        let r = self.call("read_file", json!({ "path": path }))?;
        let content = r
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("read_file answered without content: {r}"))?;
        base64::engine::general_purpose::STANDARD
            .decode(content)
            .context("decode read_file content")
    }

    /// Flush the guest disk, clone the live rootfs to checkpoint `name`, and
    /// stop the vm (`vm-cli/src/stdio.rs` `handle_checkpoint`).
    #[cfg(any(unix, test))]
    pub(crate) fn checkpoint(&mut self, name: &str) -> Result<()> {
        self.call("checkpoint", json!({ "name": name }))?;
        Ok(())
    }

    /// Close the vm's stdin so its `--stdio` loop sees EOF and stops cleanly.
    #[cfg(any(unix, test))]
    pub(crate) fn close_stdin(&mut self) {
        self.stdin.take();
    }

    /// Wait up to `patience` for the vm child to exit, reaping it when it does.
    pub(crate) fn wait_stopped(&mut self, patience: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + patience;
        loop {
            if let Some(status) = self.exited() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    /// Whether the child is finished within `patience`, reaping it if so. A
    /// child we killed is a zombie until we collect it, and `kill(pid, 0)`
    /// calls a zombie alive — so liveness for our OWN child is `try_wait`,
    /// never a signal.
    fn gone(&mut self, patience: Duration) -> bool {
        self.wait_stopped(patience).is_some()
    }
}

/// The vm does not outlive the conversation. Closing its stdin is the designed
/// stop and drop does that by itself — but only `hanzo-vm` is listening, and on
/// x86-64 it holds a cloud-hypervisor of its own. So the group is signalled and
/// the child is reaped here, where no error path can skip it.
///
/// Reaping through [`Child::wait`] rather than by polling for liveness is the
/// distinction that matters for a process we own: a killed child is a zombie
/// until its parent collects it, and `kill(pid, 0)` says a zombie is alive. The
/// parent is us.
impl Drop for Rpc {
    fn drop(&mut self) {
        // The leash, dropped: the guest sees EOF and shuts its disk down
        // cleanly. Everything below is for a vm that does not take the hint.
        self.stdin.take();
        if self.gone(Duration::from_secs(2)) {
            return;
        }
        #[cfg(unix)]
        {
            let pid = self.child.id() as i32;
            signal(pid, libc::SIGTERM);
            if self.gone(Duration::from_secs(3)) {
                return;
            }
            signal(pid, libc::SIGKILL);
        }
        let _ = self.child.wait();
    }
}

/// Test peers for the wire, shared by every module that drives one.
#[cfg(test)]
pub(crate) mod wire {
    use super::*;

    /// A fake peer speaking the real protocol, driven by a script.
    pub(crate) fn peer(dir: &Path, script: &str) -> Rpc {
        Rpc::start(
            Path::new("sh"),
            &["-c".into(), script.into()],
            &dir.join("log"),
        )
        .unwrap()
    }

    /// One `printf` of a protocol line, single-quoted for `sh`.
    pub(crate) fn line(json: &str) -> String {
        format!("printf '%s\\n' '{json}'; ")
    }

    /// A launch log as the vm would report one.
    pub(crate) fn launched() -> Log {
        let mut log = Log::default();
        log.text("kernel", "K");
        log.text("cmdline", "root=/dev/vda rw");
        log
    }
}

// ---- pure helpers (unit-tested) -----------------------------------------------

/// The release platform string, exactly install.sh's spelling. `None` when no
/// build exists for the host.
fn platform(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("macos", "aarch64") => Some("darwin-aarch64"),
        ("linux", "x86_64") => Some("linux-x86_64"),
        ("linux", "aarch64") => Some("linux-aarch64"),
        _ => None,
    }
}

/// `hanzo-vm --version` → its semver, from the last token of the first line
/// (`hanzo-vm 2.0.0`). `None` when the binary will not run or prints no version.
fn binary_version(bin: &Path) -> Option<String> {
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let first = String::from_utf8_lossy(&out.stdout);
    let token = first.lines().next()?.split_whitespace().last()?;
    let v = token.trim_start_matches('v');
    parse_semver(v).map(|_| v.to_string())
}

fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.splitn(3, '.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    // Tolerate a suffix (`2.0.0-rc1`): the numeric prefix orders it.
    let patch = it
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((major, minor, patch))
}

/// Is `found` strictly older than `pin`? Unparseable input counts as older —
/// a version we cannot read is not one we trust to boot.
fn older(found: &str, pin: &str) -> bool {
    match (parse_semver(found), parse_semver(pin)) {
        (Some(f), Some(p)) => f < p,
        _ => true,
    }
}

/// Compare the tarball against its `.sha256` sidecar (`<hex>  <filename>`).
/// A mismatch refuses the install — never run what we cannot verify.
pub(crate) fn verify_sha256(bytes: &[u8], sidecar: &str, asset: &str) -> Result<()> {
    let want = sidecar
        .split_whitespace()
        .next()
        .with_context(|| format!("{asset}.sha256 is empty"))?
        .to_ascii_lowercase();
    let got = hex(&Sha256::digest(bytes));
    if got != want {
        bail!(
            "sha256 mismatch for {asset}: expected {want}, downloaded {got} — refusing to install"
        );
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
