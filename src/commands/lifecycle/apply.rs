//! The real world behind [`provision::Executor`]: each step's act is the
//! command that already does it (`up::up`, `up::start`, `engine::up`, the app
//! deploy), and each observation is the readiness signal that command's own
//! status reads. No step has a second implementation here.

use anyhow::{bail, Result};
use colored::*;
use std::time::Duration;

use super::platform::{Platform, Runtime};
use super::project::{save_state, DesiredState, RegisteredApp};
use super::provision::{self, Blueprint, Executor, Progress, Step};
use super::resources::{deploy_or_spawn_app, local_engine_healthy, local_kube_client};
use super::UpMode;
use crate::commands::{engine, up, vm};
use crate::config::Config;

const APP_READY: Duration = Duration::from_secs(120);
/// `engine::up` restarts a user unit and returns; the router then binds.
const ENGINE_READY: Duration = Duration::from_secs(20);

/// A k3s checkpoint is on disk: the pristine one built from the pinned
/// release, or the state checkpoint `hanzo stop` saved.
fn persist_checkpoint_present() -> bool {
    up::persist::has_state_checkpoint()
        || vm::vm_home_dir()
            .ok()
            .is_some_and(|h| up::persist::checkpoint_file(&h, &up::checkpoint()).is_file())
}

/// The blueprint `hanzo up` with these inputs asks for.
pub fn blueprint(boot: &up::Boot, mode: UpMode, native: bool, app: Option<&str>) -> Blueprint {
    Blueprint {
        schema: provision::SCHEMA.into(),
        hanzo: env!("CARGO_PKG_VERSION").into(),
        vm: vm::VM_VERSION.into(),
        checkpoint: up::checkpoint(),
        mode: mode.as_str().into(),
        native,
        cpus: boot.cpus,
        memory_mb: boot.memory_mb,
        disk_mb: boot.disk_mb,
        cloud: boot.cloud.clone(),
        staged: boot.staged.clone(),
        iam_issuer: boot.iam_issuer.clone(),
        ai_base_url: boot.ai_base_url.clone(),
        strict_registry: boot.strict_registry,
        app: app.map(str::to_string),
    }
}

/// The inputs a blueprint was made from — what `rollback` re-applies.
pub fn boot_of(bp: &Blueprint) -> (up::Boot, UpMode) {
    let mode = match bp.mode.as_str() {
        "ai-only" => UpMode::AiOnly,
        "cloud-only" => UpMode::CloudOnly,
        _ => UpMode::Full,
    };
    let boot = up::Boot {
        cpus: bp.cpus,
        memory_mb: bp.memory_mb,
        disk_mb: bp.disk_mb,
        cloud: bp.cloud.clone(),
        staged: bp.staged.clone(),
        iam_issuer: bp.iam_issuer.clone(),
        ai_base_url: bp.ai_base_url.clone(),
        strict_registry: bp.strict_registry,
        local: None,
    };
    (boot, mode)
}

/// What the apply will fetch from the network on THIS machine, said before it
/// does — a plan never hides a download.
pub fn downloads(bp: &Blueprint, platform: &Platform) -> Vec<String> {
    let needs_vm = bp.steps().iter().any(|s| s.id == "cloud")
        && matches!(platform.runtime, Runtime::MacosVm | Runtime::LinuxVm { .. });
    let mut out = Vec::new();
    if needs_vm && !vm::installed_current() {
        out.push(format!(
            "hanzo-vm v{} from https://hanzo.sh/releases/hanzoai/vm (sha256-verified) → ~/.local/bin",
            bp.vm
        ));
    }
    if needs_vm && !persist_checkpoint_present() {
        out.push(format!(
            "k3s, once, into the runtime checkpoint `{}` (kept for offline restarts)",
            bp.checkpoint
        ));
    }
    if bp.steps().iter().any(|s| s.id == "cloud") {
        out.push(format!(
            "the Cloud image {} unless the runtime already holds it",
            bp.cloud
        ));
    }
    out
}

/// The step that needs the runtime, refused up front when this machine cannot
/// run it — with the fix for the person to run, never run for them.
pub fn refuse_if_blocked(bp: &Blueprint, platform: &Platform) -> Result<()> {
    let needs_runtime = bp
        .steps()
        .iter()
        .any(|s| s.id == "cloud" || s.id == "runtime");
    if let (true, Some(why)) = (needs_runtime, platform.blocker()) {
        bail!("this machine cannot run the local runtime yet: {why}");
    }
    if needs_runtime && !bp.native && matches!(platform.runtime, Runtime::LinuxVm { .. }) {
        vm::check_installed_isolation()?;
    }
    if bp.native && up::managed_vm_active() {
        bail!("{}", super::runtime::VM_BUSY);
    }
    Ok(())
}

pub struct LocalOs<'a> {
    pub native: bool,
    pub cfg: &'a mut Config,
    pub state: &'a mut DesiredState,
    pub boot: up::Boot,
    pub link: Option<String>,
}

impl Executor for LocalOs<'_> {
    fn reconciles(&self, step: &str) -> bool {
        step == "cloud" || step.starts_with("app:")
    }

    fn patience(&self, step: &str) -> Duration {
        match step {
            "engine" => ENGINE_READY,
            _ => Duration::ZERO,
        }
    }

    async fn observe(&mut self, step: &str) -> bool {
        match step {
            "runtime" => self.native && up::host_native_k3s_active(),
            "cloud" => cloud_ready().await,
            "engine" => local_engine_healthy().await,
            app => match app
                .strip_prefix("app:")
                .and_then(|s| self.state.apps.get(s))
            {
                Some(a) => app_ready(a).await,
                None => false,
            },
        }
    }

    fn not_ready(&self, step: &str) -> String {
        match step {
            "engine" => "the engine was started but nothing answers at \
                         127.0.0.1:1234/v1/models or 127.0.0.1:1235/health"
                .into(),
            "runtime" => {
                "neither host k3s on 127.0.0.1:6443 nor a hanzo-vm supervisor is running".into()
            }
            "cloud" => "Cloud's Deployment in namespace `hanzo` is not ready".into(),
            app => format!("{app} was deployed but is not running"),
        }
    }

    async fn act(&mut self, step: &str) -> Result<()> {
        match step {
            "runtime" => up::start(self.cfg, self.boot.clone(), self.native).await,
            "cloud" => {
                up::up(
                    self.cfg,
                    self.boot.clone(),
                    self.link.take(),
                    false,
                    true,
                    self.native,
                )
                .await
            }
            "engine" => engine::up().await,
            other => {
                let slug = other.strip_prefix("app:").unwrap_or(other);
                let Some(app) = self.state.apps.get(slug).cloned() else {
                    bail!("the blueprint names app `{slug}`, which is not registered here");
                };
                deploy_or_spawn_app(self.state, &app, self.native).await?;
                save_state(self.state)?;
                if app.image.is_some() {
                    if let Some(k) = local_kube_client() {
                        k.rollout(&app.namespace, &app.slug, APP_READY).await?;
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(not(windows))]
async fn cloud_ready() -> bool {
    let Some(k) = local_kube_client() else {
        return false;
    };
    matches!(
        k.get("/apis/apps/v1/namespaces/hanzo/deployments/cloud").await,
        Ok(Some(d)) if up::kube::cloud_deployment_ready(&d)
    )
}

#[cfg(windows)]
async fn cloud_ready() -> bool {
    crate::commands::host::healthy(&format!("127.0.0.1:{}", up::LOCAL_PORT)).await
}

async fn app_ready(app: &RegisteredApp) -> bool {
    if app.local_pid.is_some_and(|p| vm::alive(p as i32)) {
        return true;
    }
    if app.image.is_some() {
        if let Some(k) = local_kube_client() {
            let path = format!(
                "/apis/apps/v1/namespaces/{}/deployments/{}",
                app.namespace, app.slug
            );
            if let Ok(Some(d)) = k.get(&path).await {
                return up::kube::cloud_deployment_ready(&d);
            }
        }
        return false;
    }
    // Nothing to run on this machine: registering it was the whole act.
    app.command.is_none() || skip_spawn()
}

fn skip_spawn() -> bool {
    std::env::var("HANZO_SKIP_APP_SPAWN")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// One line per step as it happens.
pub fn print_progress(p: &Progress) {
    match p {
        Progress::Satisfied(s) => println!("  {} {s} — already in place, left as is", "●".green()),
        Progress::Applying { step, resumed } => {
            let how = if *resumed { "resuming" } else { "applying" };
            println!("  {} {step} — {how}", "→".cyan());
        }
        Progress::Done(s) => println!("  {} {s} — ready", "✓".green()),
        Progress::Failed { step, error } => println!("  {} {step} — {error}", "✗".red()),
    }
}

/// `hanzo up plan` — what `hanzo up` with these flags would do here, changing
/// nothing.
pub fn print_plan(
    bp: &Blueprint,
    platform: &Platform,
    choice: super::RuntimeChoice,
    json: bool,
) -> Result<()> {
    let path = provision::journal_path()?;
    let journal = provision::Journal::load(&path)?;
    let key = bp.digest();
    let progress = |s: &Step| -> String {
        match &journal {
            Some(j) if j.key == key => j
                .steps
                .iter()
                .find(|e| e.id == s.id)
                .map(|e| format!("{:?}", e.status).to_lowercase())
                .unwrap_or_else(|| "pending".into()),
            _ => "pending".into(),
        }
    };
    let steps = bp.steps();
    let downloads = downloads(bp, platform);
    let warning = bp.native.then_some(super::runtime::RUNC_WARNING);
    let blocker = choice.blocker().map(str::to_string).or_else(|| {
        refuse_if_blocked(bp, platform)
            .err()
            .map(|err| err.to_string())
    });
    if json {
        let v = serde_json::json!({
            "platform": platform,
            "blueprint": bp,
            "digest": key,
            "steps": steps.iter().map(|s| serde_json::json!({
                "id": s.id, "after": s.after, "does": s.does, "status": progress(s),
            })).collect::<Vec<_>>(),
            "downloads": downloads,
            "privileges": privileges(bp),
            "blocked": blocker,
            "warning": warning,
            "tested_in_ci": platform.tested_in_ci(),
            "rollback_to": journal.as_ref().and_then(|j| j.last_good.as_ref()).map(Blueprint::digest),
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    println!(
        "{} {} {} · shell {} · {}{}",
        "machine".bold(),
        platform.os,
        platform.arch,
        platform.shell.name(),
        if platform.root { "root" } else { "not root" },
        if platform.wsl { " · WSL" } else { "" }
    );
    println!("  runtime   {}", runtime_words(&platform.runtime));
    if let Some(warning) = warning {
        println!("{warning}");
    }
    if !platform.tested_in_ci() {
        println!(
            "  {} this platform is built but not tested in CI — report what you see",
            "!".yellow()
        );
    }
    println!("{} {key}", "blueprint".bold());
    for s in &steps {
        let after = if s.after.is_empty() {
            String::new()
        } else {
            format!(" (after {})", s.after.join(", "))
        };
        println!("  [{}] {}{after}: {}", progress(s), s.id.bold(), s.does);
    }
    if downloads.is_empty() {
        println!("{} nothing", "downloads".bold());
    } else {
        println!("{}", "downloads".bold());
        for d in &downloads {
            println!("  {d}");
        }
    }
    println!("{}", "privileges".bold());
    for p in privileges(bp) {
        println!("  {p}");
    }
    if let Some(why) = blocker {
        println!("{} {why}", "blocked".red().bold());
    }
    Ok(())
}

/// Every service-manager or privileged act the steps make, said plainly. None
/// prompts and none runs sudo; each is refused unless already permitted.
pub fn privileges(bp: &Blueprint) -> Vec<String> {
    let mut out = Vec::new();
    for s in bp.steps() {
        match s.id.as_str() {
            "runtime" => out.push(
                "starts the system unit k3s.service with `systemctl --no-ask-password` when host \
                 k3s is down: it never prompts, and is refused unless this user may already"
                    .to_string(),
            ),
            "engine" => out.push(
                "restarts the user unit hanzo-router.service (`systemctl --user`), Linux only"
                    .to_string(),
            ),
            _ => {}
        }
    }
    if out.is_empty() {
        out.push("none: no step uses sudo, a system unit, or a system-wide install".into());
    }
    out.dedup();
    out
}

fn runtime_words(r: &Runtime) -> String {
    match r {
        Runtime::MacosVm => "hanzo-vm on Virtualization.framework".into(),
        Runtime::LinuxVm { kvm } => format!("hanzo-vm on KVM (/dev/kvm {kvm:?})").to_lowercase(),
        Runtime::NativeK3s => "host k3s on 127.0.0.1:6443 (requested)".into(),
        Runtime::WindowsHost => "local cloud host process (no microVM)".into(),
        Runtime::Unsupported => "none for this OS/arch".into(),
    }
}
