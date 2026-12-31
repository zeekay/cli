//! Canonical 3-Layer Hanzo CLI Lifecycle Controller (`Infrastructure` →
//! `Platform` → `Applications & Sandboxes`).
//!
//! Coordinates with `hanzod` over ZAP (`/v1/lifecycle/*`) when available and
//! seamlessly reconciles local desired state (`~/.hanzo/lifecycle/state.json`)
//! when `hanzod` is absent or running an older release (`404`).

pub mod apply;
pub mod client;
pub mod platform;
pub mod project;
pub mod provision;
pub mod resources;
pub mod runtime;
pub use runtime::RuntimeChoice;
pub mod status;
pub mod units;
pub mod workloads;

#[cfg(test)]
mod provision_tests;
#[cfg(test)]
mod tests;

pub use status::{collect_local_snapshot, doctor_checks, ps, render_local_status_section};

use anyhow::Result;
use colored::*;
use hanzo_client::Method;
use std::process::Command;
use std::time::Duration;

use crate::commands::{engine, up, vm};
use crate::config::Config;

use client::{call_lifecycle, EnvironmentRequest, ResetRequest, RuntimeRequest};
use project::{
    detect_project, lifecycle_dir, load_state, resolve_registered_app, save_state,
    upsert_detected_app,
};
use resources::{
    boot_from_state, deploy_or_spawn_app, local_engine_healthy, local_kube_client,
    stop_registered_app_instance,
};
use units::format_size_mb;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpMode {
    Full,
    AiOnly,
    CloudOnly,
}

impl UpMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            UpMode::Full => "full",
            UpMode::AiOnly => "ai-only",
            UpMode::CloudOnly => "cloud-only",
        }
    }
}

/// Resolve the `hanzo up` execution mode from CLI flags.
///
/// Bare `hanzo up` defaults to `UpMode::CloudOnly` (local k3s + Cloud served on
/// `http://127.0.0.1:36930`, skipping deploying the current directory's user app).
/// `--cloud-only` remains accepted as a compatibility alias for the default.
/// Pass `--full` to also deploy the current directory's app, or `--ai-only`
/// for the local AI engine only.
pub fn resolve_up_mode(full: bool, ai_only: bool, cloud_only: bool) -> UpMode {
    let _ = cloud_only;
    if ai_only {
        UpMode::AiOnly
    } else if full {
        UpMode::Full
    } else {
        UpMode::CloudOnly
    }
}

/// Whether `hanzo up` should open the interactive Sandboxes TUI dashboard.
///
/// Bare `hanzo up` is headless by default; only an explicit `--ui` (without
/// `--no-ui`) launches the TUI. `--no-ui` remains accepted for compatibility.
pub fn should_launch_ui(ui: bool, no_ui: bool) -> bool {
    ui && !no_ui
}

/// Bind `cfg.network` for `hanzo up` so mainnet / production is NEVER targeted
/// implicitly:
/// - Explicit `--mainnet` / `--production` binds `mainnet`.
/// - Without `--mainnet` / `--production`:
///   - `--link` against `mainnet` (configured or default) is refused with a
///     prompt to pass `--mainnet` / `--production` explicitly.
///   - `--link` against an explicitly configured non-mainnet network (`devnet`,
///     `testnet`, `local`, or custom) keeps that network bound.
///   - Otherwise, `hanzo up` always binds `local` so bare `hanzo up` never
///     reaches mainnet/production APIs.
pub fn resolve_up_network(cfg: &mut Config, mainnet: bool, has_link: bool) -> Result<()> {
    if mainnet {
        return crate::commands::network::bind(cfg, "mainnet");
    }
    let configured = cfg
        .network
        .active
        .as_deref()
        .unwrap_or(crate::commands::network::DEFAULT)
        .to_string();
    if has_link {
        if configured == "mainnet" {
            anyhow::bail!(
                "refusing to target mainnet implicitly with `hanzo up --link`: pass `--mainnet` \
                 (or `--production`) to target mainnet explicitly, or switch networks with \
                 `hanzo network use devnet|testnet|local`"
            );
        }
        return crate::commands::network::bind(cfg, &configured);
    }
    crate::commands::network::bind(cfg, "local")
}

pub(crate) fn hanzod_backend_for(backend: &str) -> &'static str {
    if backend == "native-linux" {
        "native-linux"
    } else {
        "managed-vm"
    }
}

/// `hanzo start` — boot Layer 1 infrastructure (`hanzo-vm` or native Linux `k3s`
/// and `containerd`), resuming Cloud automatically when a saved checkpoint had it
/// running, then synchronize `hanzod` desired/actual state.
pub async fn runtime_start(
    cfg: &mut Config,
    cpus: u32,
    memory_mb: u64,
    disk_mb: u64,
    runtime: RuntimeChoice,
    strict_registry: bool,
) -> Result<()> {
    let native = runtime.authorize(UpMode::CloudOnly)?;
    if !native {
        vm::check_installed_isolation()?;
    }
    let backend = if native { "native-linux" } else { "managed-vm" };
    let mut state = load_state().unwrap_or_default();
    state.runtime.cpus = cpus;
    state.runtime.memory_mb = memory_mb;
    state.runtime.disk_mb = disk_mb;
    state.runtime.backend = backend.to_string();
    state.runtime.strict_registry = strict_registry;
    state.runtime.desired_running = true;
    save_state(&state)?;

    let boot = boot_from_state(&state);
    up::start(cfg, boot, native).await?;

    let req = RuntimeRequest {
        action: "start".to_string(),
        cpus: Some(cpus),
        memory_mb: Some(memory_mb),
        disk_mb: Some(disk_mb),
        backend: Some(hanzod_backend_for(backend).to_string()),
        strict_registry: Some(strict_registry),
    };
    let _ = call_lifecycle(
        Some(cfg),
        Method::POST,
        "runtime",
        Some(serde_json::to_value(&req)?),
        true,
    )
    .await;
    Ok(())
}

/// `hanzo stop` — gracefully drain workloads (apps + Cloud), checkpoint the
/// live microVM disk, stop `k3s` & VM, release ports/CPU/memory, and then
/// notify `hanzod` (never before checkpointing, because `hanzod`'s stop handler
/// scales Deployments to 0 and sends `SIGTERM` to `supervisor.pid`).
pub async fn runtime_stop(cfg: &mut Config) -> Result<()> {
    let mut state = load_state().unwrap_or_default();
    let was_engine_enabled = state.platform.engine_enabled;
    state.runtime.desired_running = false;
    state.platform.engine_enabled = false;
    let native_only = up::up_dir()
        .ok()
        .is_some_and(|d| up::running(&d, up::SUPERVISOR).is_none() && up::host_native_k3s_active());
    let kube = if native_only {
        local_kube_client()
    } else {
        None
    };
    for app in state.apps.values_mut() {
        if let Some(pid) = app.local_pid.take() {
            let _ = up::stop(pid as i32, Duration::from_secs(5));
        }
        if let Some(ref k) = kube {
            let _ = k.scale_deployment(&app.namespace, &app.slug, 0).await;
        }
    }
    save_state(&state)?;

    if was_engine_enabled {
        let _ = engine::down().await;
    }
    up::stop_runtime().await?;

    let req = RuntimeRequest {
        action: "stop".to_string(),
        cpus: None,
        memory_mb: None,
        disk_mb: None,
        backend: None,
        strict_registry: None,
    };
    let _ = call_lifecycle(
        Some(cfg),
        Method::POST,
        "runtime",
        Some(serde_json::to_value(&req)?),
        false,
    )
    .await;
    Ok(())
}

/// `hanzo restart` — restart Layer 1 runtime and restore ALL workloads (Cloud,
/// Engine, and every user app in `~/.hanzo/lifecycle/state.json` with
/// `desired_running == true`) that were active prior to restart.
pub async fn runtime_restart(
    cfg: &mut Config,
    boot: up::Boot,
    runtime: RuntimeChoice,
) -> Result<()> {
    let native = runtime.authorize(UpMode::CloudOnly)?;
    if !native {
        vm::check_installed_isolation()?;
    }
    let mut state = load_state().unwrap_or_default();
    let live_cloud = match local_kube_client() {
        Some(k) => k
            .cloud_replicas()
            .await
            .ok()
            .flatten()
            .is_some_and(|r| r > 0),
        None => false,
    };
    let restore_cloud = state.platform.cloud_enabled || live_cloud;
    // Whether what runs now is this machine's own build, read off the cluster
    // before it is stopped: the Deployment says what is deployed, the state file
    // only what was last asked for.
    let live_local = match local_kube_client() {
        Some(k) => k
            .get("/apis/apps/v1/namespaces/hanzo/deployments/cloud")
            .await
            .ok()
            .flatten()
            .and_then(|d| {
                d.pointer("/spec/template/spec/containers/0/image")
                    .and_then(|i| i.as_str())
                    .map(|i| i.starts_with("hanzo.local/"))
            })
            .unwrap_or(false),
        None => false,
    };
    let restore_engine = state.platform.engine_enabled || local_engine_healthy().await;
    let restore_apps: Vec<project::RegisteredApp> = state
        .apps
        .values()
        .filter(|a| a.desired_running)
        .cloned()
        .collect();

    let backend = if native { "native-linux" } else { "managed-vm" };
    state.runtime.cpus = boot.cpus;
    state.runtime.memory_mb = boot.memory_mb;
    state.runtime.disk_mb = boot.disk_mb;
    state.runtime.backend = backend.to_string();
    state.runtime.strict_registry = boot.strict_registry;
    state.runtime.desired_running = true;

    for app in state.apps.values_mut() {
        if let Some(pid) = app.local_pid.take() {
            let _ = up::stop(pid as i32, Duration::from_secs(5));
        }
    }
    save_state(&state)?;
    up::stop_runtime().await?;

    let req = RuntimeRequest {
        action: "start".to_string(),
        cpus: Some(boot.cpus),
        memory_mb: Some(boot.memory_mb),
        disk_mb: Some(boot.disk_mb),
        backend: Some(hanzod_backend_for(backend).to_string()),
        strict_registry: Some(boot.strict_registry),
    };

    if restore_cloud {
        state.platform.cloud_enabled = true;
        save_state(&state)?;
        // What ran before the restart is what runs after it: a local build is
        // loaded again from the layout it came from, not replaced by a published
        // image because the restart's flags name the default one.
        let boot = match &state.platform.cloud_local {
            Some(layout)
                if live_local
                    && boot.cloud == up::CLOUD
                    && std::path::Path::new(layout).exists() =>
            {
                up::Boot {
                    local: Some(layout.clone()),
                    ..boot
                }
            }
            _ => boot,
        };
        if native {
            up::start(cfg, boot.clone(), true).await?;
        }
        up::up(cfg, boot, None, false, true, native).await?;
    } else {
        up::start(cfg, boot, native).await?;
    }

    let _ = call_lifecycle(
        Some(cfg),
        Method::POST,
        "runtime",
        Some(serde_json::to_value(&req)?),
        true,
    )
    .await;

    if restore_engine {
        let _ = engine::up().await;
    }

    for app in &restore_apps {
        deploy_or_spawn_app(&mut state, app, native).await?;
    }
    save_state(&state)?;
    Ok(())
}

/// `hanzo vm resize` — update CPU/memory/disk allocation, resizing offline disk
/// checkpoints if needed and restarting runtime if currently running.
pub async fn runtime_resize(
    cfg: &mut Config,
    cpus: Option<u32>,
    memory_mb: Option<u64>,
    disk_mb: Option<u64>,
) -> Result<()> {
    if cpus.is_none() && memory_mb.is_none() && disk_mb.is_none() {
        anyhow::bail!("specify at least one of `--cpus`, `--memory`, or `--disk`");
    }
    let mut state = load_state().unwrap_or_default();
    // A shape change is a managed VM operation. A saved host preference
    // must never trigger a host restart or a native resize request.
    if state.runtime.backend == "native-linux" || up::host_native_k3s_active() {
        anyhow::bail!("host k3s cannot be resized by `hanzo vm resize`");
    }
    if up::managed_vm_active() {
        vm::check_installed_isolation()?;
    }
    if let Some(c) = cpus {
        state.runtime.cpus = c.max(1);
    }
    if let Some(m) = memory_mb {
        state.runtime.memory_mb = m.max(256);
    }
    if let Some(d) = disk_mb {
        state.runtime.disk_mb = d.max(1024);
    }
    save_state(&state)?;

    let req = RuntimeRequest {
        action: "resize".to_string(),
        cpus,
        memory_mb,
        disk_mb,
        backend: Some(hanzod_backend_for(&state.runtime.backend).to_string()),
        strict_registry: Some(state.runtime.strict_registry),
    };
    let _ = call_lifecycle(
        Some(cfg),
        Method::POST,
        "runtime",
        Some(serde_json::to_value(&req)?),
        true,
    )
    .await;

    let is_running = up::up_dir()
        .ok()
        .and_then(|d| up::running(&d, up::SUPERVISOR))
        .is_some();

    if !is_running {
        if let Some(d) = disk_mb {
            if let Ok(bin) = vm::resolve_or_install().await {
                let cp = up::checkpoint();
                let _ = Command::new(&bin)
                    .args(["resize", "--checkpoint", &cp, "--disk", &d.to_string()])
                    .status();
            }
        }
        println!(
            "{} configured Hanzo Runtime shape → {} CPUs · {} RAM · {} disk (applies on next `hanzo start` / `hanzo up`)",
            "✓".green(),
            state.runtime.cpus,
            format_size_mb(state.runtime.memory_mb),
            format_size_mb(state.runtime.disk_mb),
        );
        return Ok(());
    }

    let boot = boot_from_state(&state);
    runtime_restart(cfg, boot, RuntimeChoice::saved(false, false)).await?;
    println!(
        "{} resized & restarted Hanzo Runtime → {} CPUs · {} RAM · {} disk",
        "✓".green(),
        state.runtime.cpus,
        format_size_mb(state.runtime.memory_mb),
        format_size_mb(state.runtime.disk_mb),
    );
    Ok(())
}

/// `hanzo up` — bring up the developer environment (`cloud-only` by default, or `full` / `ai-only`), headless unless `--ui` is passed.
#[allow(clippy::too_many_arguments)]
pub async fn env_up(
    cfg: &mut Config,
    boot: up::Boot,
    mode: UpMode,
    link: Option<String>,
    ui: bool,
    no_ui: bool,
    runtime: RuntimeChoice,
    local: Option<String>,
) -> Result<()> {
    let native = runtime.authorize(mode)?;
    if let Some(arg) = local {
        if native {
            anyhow::bail!("--local requires the managed microVM. Unset HANZO_RUNTIME.");
        }
        vm::check_installed_isolation()?;
        return env_up_local(cfg, boot, &arg, link, ui, no_ui).await;
    }
    let cwd = std::env::current_dir().ok();
    let project_dir_str = cwd
        .as_deref()
        .map(project::normalize_project_dir)
        .map(|p| p.to_string_lossy().into_owned());

    let detected = match (mode, cwd.as_deref()) {
        (UpMode::Full, Some(dir)) => detect_project(dir)?,
        _ => None,
    };
    let boot = up::with_app_manifest(boot)?;
    let slug = detected.as_ref().map(|p| p.slug.as_str());
    let bp = apply::blueprint(&boot, mode, native, slug);
    // Refused, and the machine's one apply taken, BEFORE the state file is read
    // or written or hanzod is told: a refused or concurrent `hanzo up` changes
    // nothing, and this one reads what the previous holder left.
    apply::refuse_if_blocked(&bp, &platform::Platform::detect(native))?;
    let path = provision::journal_path()?;
    let lock = provision::ApplyLock::take(&path)?;
    let mut state = load_state().unwrap_or_default();
    if let Some(proj) = &detected {
        upsert_detected_app(&mut state, proj);
    }
    record_desired(&mut state, &boot, mode, native);
    save_state(&state)?;

    let req = EnvironmentRequest {
        action: "up".to_string(),
        mode: Some(mode.as_str().to_string()),
        no_ui: Some(!should_launch_ui(ui, no_ui)),
        project_dir: project_dir_str,
        scope: Some("auto".to_string()),
        cloud_image: Some(boot.cloud.clone()),
        staged: boot.staged.clone(),
        iam_issuer: boot.iam_issuer.clone(),
        ai_base_url: boot.ai_base_url.clone(),
        strict_registry: Some(boot.strict_registry),
    };
    // Older daemons start their own default backend on "environment up",
    // even for AI-only requests. The CLI owns launch. Notify only after a
    // successful apply and name the backend before the environment.
    run_apply(cfg, &mut state, &bp, boot, link, &path).await?;
    if native || (mode != UpMode::AiOnly && up::managed_vm_active()) {
        let backend = hanzod_backend_for(&state.runtime.backend);
        let reply = call_lifecycle(
            Some(cfg),
            Method::POST,
            "runtime",
            Some(serde_json::json!({"action":"start","backend":backend})),
            true,
        )
        .await?;
        if matches!(reply, client::HanzodOutcome::Handled(ref body)
            if body.pointer("/runtime/backend").and_then(|b| b.as_str()) == Some(backend))
        {
            let _ = call_lifecycle(
                Some(cfg),
                Method::POST,
                "environment",
                Some(serde_json::to_value(&req)?),
                false,
            )
            .await?;
        }
    }
    // The apply is over; the dashboard is not part of it.
    drop(lock);

    if mode == UpMode::AiOnly {
        println!(
            "{} AI-only environment ready (Cloud workloads skipped — run `hanzo up` for local Cloud or `hanzo up --full` to include this project)",
            "✓".green()
        );
        return Ok(());
    }
    if should_launch_ui(ui, no_ui) {
        return up::dashboard();
    }
    Ok(())
}

/// What `hanzo up` was asked for, kept in the desired-state file `hanzo restart`
/// and `hanzo ps` read.
fn record_desired(state: &mut project::DesiredState, boot: &up::Boot, mode: UpMode, native: bool) {
    state.runtime.cpus = boot.cpus;
    state.runtime.memory_mb = boot.memory_mb;
    state.runtime.disk_mb = boot.disk_mb;
    state.runtime.strict_registry = boot.strict_registry;
    state.runtime.desired_running = true;
    if native || mode != UpMode::AiOnly {
        state.runtime.backend = if native { "native-linux" } else { "managed-vm" }.to_string();
    }
    match mode {
        UpMode::AiOnly => state.platform.engine_enabled = true,
        UpMode::CloudOnly | UpMode::Full => {
            state.platform.cloud_enabled = true;
            state.platform.cloud_image = boot.cloud.clone();
            if boot.staged.is_some() {
                state.platform.staged = boot.staged.clone();
            }
            if boot.iam_issuer.is_some() {
                state.platform.iam_issuer = boot.iam_issuer.clone();
            }
            if boot.ai_base_url.is_some() {
                state.platform.ai_base_url = boot.ai_base_url.clone();
            }
        }
    }
}

/// The one apply path, run by a caller that already refused what this
/// machine cannot run and holds the machine's apply lock.
async fn run_apply(
    cfg: &mut Config,
    state: &mut project::DesiredState,
    bp: &provision::Blueprint,
    boot: up::Boot,
    link: Option<String>,
    path: &std::path::Path,
) -> Result<()> {
    println!("{} {}", "applying".bold(), bp.digest().dimmed());
    let mut exec = apply::LocalOs {
        native: bp.native,
        cfg,
        state,
        boot,
        link,
    };
    provision::apply(bp, path, &mut exec, apply::print_progress).await?;
    Ok(())
}

/// `hanzo up plan` — the blueprint, steps, downloads and privileges `hanzo up`
/// with the same flags would use here. Reads only.
pub fn env_plan(boot: up::Boot, mode: UpMode, runtime: RuntimeChoice, json: bool) -> Result<()> {
    let native = runtime.native;
    let cwd = std::env::current_dir().ok();
    let app = match (mode, cwd.as_deref()) {
        (UpMode::Full, Some(dir)) => detect_project(dir)?.map(|p| p.slug),
        _ => None,
    };
    let boot = up::with_app_manifest(boot)?;
    let bp = apply::blueprint(&boot, mode, native, app.as_deref());
    apply::print_plan(&bp, &platform::Platform::detect(native), runtime, json)
}

/// `hanzo up rollback` — apply the last blueprint that completed on this
/// machine, through the same journaled apply. Changes what runs, deletes
/// nothing.
pub async fn env_rollback(cfg: &mut Config, allow_runc: bool) -> Result<()> {
    let path = provision::journal_path()?;
    let _lock = provision::ApplyLock::take(&path)?;
    let target = provision::rollback_target(&path)?;
    let (boot, mode) = apply::boot_of(&target);
    RuntimeChoice::saved(target.native, allow_runc).authorize(mode)?;
    // What runs is this release's vm and checkpoint with the target's choices,
    // so that is what is journaled — never a digest naming software not running.
    let bp = apply::blueprint(&boot, mode, target.native, target.app.as_deref());
    // `up::up` folds the current directory's hanzo.config.json into its boot; a
    // manifest that would change the target makes the rollback something else.
    let folded = up::with_app_manifest(boot.clone())?;
    if apply::blueprint(&folded, mode, target.native, target.app.as_deref()) != bp {
        anyhow::bail!(
            "this directory's hanzo.config.json would change the blueprint being rolled back to; \
             run `hanzo up rollback` from outside the project"
        );
    }
    apply::refuse_if_blocked(&bp, &platform::Platform::detect(target.native))?;
    let mut state = load_state().unwrap_or_default();
    if let Some(slug) = &bp.app {
        if !state.apps.contains_key(slug) {
            anyhow::bail!(
                "the blueprint to roll back to deploys app `{slug}`, which is no longer registered"
            );
        }
    }
    println!(
        "{} rolling back to Cloud {} in {} mode (was {})",
        "↺".cyan(),
        bp.cloud,
        bp.mode,
        target.digest().dimmed()
    );
    record_desired(&mut state, &boot, mode, bp.native);
    save_state(&state)?;
    run_apply(cfg, &mut state, &bp, boot, None, &path).await
}

/// `hanzo up --local` — Cloud from this machine's source.
///
/// `hanzod` is not asked to bring the environment up, as it is for a published
/// image: its request names an image to deploy, and here there is none to name. The
/// local build runs first, and only a build that succeeded reaches the runtime.
async fn env_up_local(
    cfg: &mut Config,
    mut boot: up::Boot,
    arg: &str,
    link: Option<String>,
    ui: bool,
    no_ui: bool,
) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let (layout, built) = up::prepare_local(arg, &cwd)?;
    boot.local = Some(layout.clone());

    let mut state = load_state().unwrap_or_default();
    state.runtime.desired_running = true;
    state.platform.cloud_enabled = true;
    state.runtime.backend = "managed-vm".into();
    state.platform.cloud_local = Some(layout);
    if boot.staged.is_some() {
        state.platform.staged = boot.staged.clone();
    }
    if boot.iam_issuer.is_some() {
        state.platform.iam_issuer = boot.iam_issuer.clone();
    }
    if boot.ai_base_url.is_some() {
        state.platform.ai_base_url = boot.ai_base_url.clone();
    }
    save_state(&state)?;

    let runtime_req = RuntimeRequest {
        action: "start".to_string(),
        cpus: Some(boot.cpus),
        memory_mb: Some(boot.memory_mb),
        disk_mb: Some(boot.disk_mb),
        backend: Some("managed-vm".to_string()),
        strict_registry: Some(boot.strict_registry),
    };
    up::up_local(cfg, boot, Some(built), link, false, true).await?;
    let _ = call_lifecycle(
        Some(cfg),
        Method::POST,
        "runtime",
        Some(serde_json::to_value(&runtime_req)?),
        true,
    )
    .await;
    if should_launch_ui(ui, no_ui) {
        return up::dashboard();
    }
    Ok(())
}

/// `hanzo down` — stop workloads belonging to the selected environment while
/// preserving running VM & `k3s`, image caches, volumes, model weights,
/// `kube-system`, unrelated projects, and local networking.
pub async fn env_down(
    cfg: &mut Config,
    stop_vm: bool,
    cloud_scope: bool,
    all_workloads: bool,
) -> Result<()> {
    if stop_vm {
        return runtime_stop(cfg).await;
    }

    let cwd = std::env::current_dir().ok();
    let project_dir_str = cwd
        .as_deref()
        .map(project::normalize_project_dir)
        .map(|p| p.to_string_lossy().into_owned());

    let scope = if all_workloads {
        "all"
    } else if cloud_scope {
        "cloud"
    } else {
        "auto"
    };

    let req = EnvironmentRequest {
        action: "down".to_string(),
        mode: None,
        no_ui: None,
        project_dir: project_dir_str,
        scope: Some(scope.to_string()),
        cloud_image: None,
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: None,
    };
    let _ = call_lifecycle(
        Some(cfg),
        Method::POST,
        "environment",
        Some(serde_json::to_value(&req)?),
        false,
    )
    .await?;

    let mut state = load_state().unwrap_or_default();

    if !cloud_scope && !all_workloads {
        if let Ok(app) = resolve_registered_app(&state, None, cwd.as_deref()) {
            let slug = app.slug.clone();
            let display_name = app.name.clone();
            stop_registered_app_instance(&mut state, &slug).await?;
            save_state(&state)?;
            println!(
                "{} stopped application `{}` (Hanzo Runtime, k3s, Cloud & other projects kept warm)",
                "✓".green(),
                display_name.bold()
            );
            return Ok(());
        }
    }

    if all_workloads {
        let slugs: Vec<String> = state.apps.keys().cloned().collect();
        for slug in slugs {
            let _ = stop_registered_app_instance(&mut state, &slug).await;
        }
        let was_engine_enabled = state.platform.engine_enabled;
        state.platform.engine_enabled = false;
        if was_engine_enabled {
            let _ = engine::down().await;
        }
    }
    state.platform.cloud_enabled = false;
    save_state(&state)?;

    up::down(false).await
}

/// `hanzo reset [--all]` — stop runtime, wipe `~/.hanzo/up`, `~/.hanzo/lifecycle`,
/// and `~/.hanzo/kube.yml` (plus cached VM checkpoints when `--all`).
pub async fn reset(cfg: &mut Config, all: bool) -> Result<()> {
    let req = ResetRequest { all };
    let _ = call_lifecycle(
        Some(cfg),
        Method::POST,
        "reset",
        Some(serde_json::to_value(&req)?),
        false,
    )
    .await?;

    if let Ok(mut state) = load_state() {
        for app in state.apps.values_mut() {
            if let Some(pid) = app.local_pid.take() {
                let _ = up::stop(pid as i32, Duration::from_secs(3));
            }
        }
    }
    if let Ok(lc_dir) = lifecycle_dir() {
        if lc_dir.exists() {
            let _ = std::fs::remove_dir_all(&lc_dir);
            println!("{} removed {}", "✓".green(), lc_dir.display());
        }
    }
    up::reset(all).await
}
