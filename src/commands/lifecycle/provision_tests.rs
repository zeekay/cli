//! cli#109 acceptance, as tests that need no VM: the apply's state machine is
//! driven by a fake world, and host detection by fake readings, so the macOS,
//! Windows and WSL branches run on whatever machine runs `cargo test`.

use super::apply::{blueprint, boot_of};
use super::platform::{Platform, Probe, Runtime, Shell};
use super::provision::*;
use super::UpMode;
use crate::commands::up;
use crate::commands::vm::KvmState;
use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet};

fn boot() -> up::Boot {
    up::Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 32768,
        cloud: up::CLOUD.into(),
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: false,
        local: None,
    }
}

fn full(app: Option<&str>) -> Blueprint {
    blueprint(&boot(), UpMode::Full, false, app)
}

/// A world where acting on a step makes it hold, unless it is told to fail.
#[derive(Default)]
struct World {
    ready: HashSet<String>,
    acts: HashMap<String, u32>,
    fail: HashSet<String>,
    /// Acts succeed but the step never becomes ready.
    stuck: HashSet<String>,
    /// Steps whose act is a reconciler: run every time.
    reconcile: HashSet<String>,
    /// Steps that become ready only after this many more observations.
    slow: HashMap<String, u32>,
}

impl World {
    fn acts(&self, step: &str) -> u32 {
        self.acts.get(step).copied().unwrap_or(0)
    }
    fn total(&self) -> u32 {
        self.acts.values().sum()
    }
}

impl Executor for World {
    fn reconciles(&self, step: &str) -> bool {
        self.reconcile.contains(step)
    }
    fn patience(&self, step: &str) -> std::time::Duration {
        if self.slow.contains_key(step) {
            std::time::Duration::from_secs(5)
        } else {
            std::time::Duration::ZERO
        }
    }
    async fn observe(&mut self, step: &str) -> bool {
        if let Some(n) = self.slow.get_mut(step) {
            if *n > 0 {
                *n -= 1;
                return false;
            }
        }
        self.ready.contains(step)
    }
    async fn act(&mut self, step: &str) -> Result<()> {
        *self.acts.entry(step.into()).or_default() += 1;
        if self.fail.contains(step) {
            bail!("{step} broke");
        }
        if !self.stuck.contains(step) {
            self.ready.insert(step.into());
        }
        Ok(())
    }
}

async fn run(bp: &Blueprint, path: &std::path::Path, w: &mut World) -> Result<Journal> {
    apply(bp, path, w, |_| {}).await
}

#[tokio::test]
async fn a_repeated_apply_leaves_a_non_reconciling_step_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let bp = full(Some("solar-crm"));
    let mut w = World::default();
    let j = run(&bp, &path, &mut w).await.unwrap();
    assert!(j.completed);
    assert_eq!((w.acts("cloud"), w.acts("app:solar-crm")), (1, 1));

    let mut seen = Vec::new();
    apply(&bp, &path, &mut w, |p| seen.push(p.clone()))
        .await
        .unwrap();
    assert_eq!(w.total(), 2, "the second `hanzo up` acted again");
    assert_eq!(
        seen,
        vec![
            Progress::Satisfied("cloud".into()),
            Progress::Satisfied("app:solar-crm".into())
        ]
    );
}

#[tokio::test]
async fn a_failure_halfway_resumes_from_that_step_not_from_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let bp = full(Some("solar-crm"));
    let mut w = World::default();
    w.fail.insert("app:solar-crm".into());
    let e = run(&bp, &path, &mut w).await.unwrap_err().to_string();
    assert!(
        e.contains("step `app:solar-crm` failed") && e.contains("resume"),
        "{e}"
    );

    let j = Journal::load(&path).unwrap().unwrap();
    assert_eq!(j.steps[0].status, Status::Done);
    assert_eq!(j.steps[1].status, Status::Failed);
    assert!(j.steps[1].error.as_deref().unwrap().contains("broke"));

    w.fail.clear();
    let mut seen = Vec::new();
    apply(&bp, &path, &mut w, |p| seen.push(p.clone()))
        .await
        .unwrap();
    assert_eq!(w.acts("cloud"), 1, "resume re-ran a finished step");
    assert_eq!(w.acts("app:solar-crm"), 2);
    assert!(seen.contains(&Progress::Applying {
        step: "app:solar-crm".into(),
        resumed: true
    }));
}

#[tokio::test]
async fn a_process_killed_mid_step_resumes_that_step() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let bp = full(None);
    // What a SIGKILL during `cloud` leaves behind: the step marked running.
    let mut w = World::default();
    w.stuck.insert("cloud".into());
    let _ = run(&bp, &path, &mut w).await;
    let mut j = Journal::load(&path).unwrap().unwrap();
    j.steps[0].status = Status::Running;
    j.steps[0].error = None;
    j.save(&path).unwrap();

    w.stuck.clear();
    let mut seen = Vec::new();
    apply(&bp, &path, &mut w, |p| seen.push(p.clone()))
        .await
        .unwrap();
    assert_eq!(
        seen[0],
        Progress::Applying {
            step: "cloud".into(),
            resumed: true
        }
    );
}

#[tokio::test]
async fn an_applied_step_that_never_becomes_ready_is_not_done() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let mut w = World::default();
    w.stuck.insert("cloud".into());
    let e = run(&full(None), &path, &mut w)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("applied but is not ready"), "{e}");
    assert_eq!(
        Journal::load(&path).unwrap().unwrap().steps[0].status,
        Status::Failed
    );
}

#[tokio::test]
async fn a_done_step_that_stopped_holding_is_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let bp = full(Some("solar-crm"));
    let mut w = World::default();
    run(&bp, &path, &mut w).await.unwrap();
    w.ready.remove("app:solar-crm"); // the app died since
    run(&bp, &path, &mut w).await.unwrap();
    assert_eq!((w.acts("cloud"), w.acts("app:solar-crm")), (1, 2));
}

#[tokio::test]
async fn a_changed_blueprint_is_a_new_apply_and_the_completed_one_is_what_rollback_applies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let first = full(None);
    let mut w = World::default();
    assert!(rollback_target(&path).is_err(), "nothing applied yet");
    run(&first, &path, &mut w).await.unwrap();
    assert!(
        rollback_target(&path)
            .unwrap_err()
            .to_string()
            .contains("no earlier blueprint completed"),
        "a first apply has nothing before it"
    );

    let mut b = boot();
    b.cloud = "oci.hanzo.ai/hanzoai/cloud:next".into();
    let second = blueprint(&b, UpMode::Full, false, None);
    assert_ne!(first.digest(), second.digest());
    run(&second, &path, &mut w).await.unwrap();
    assert_eq!(
        w.acts("cloud"),
        2,
        "a new key reconciles even though cloud was up"
    );
    assert_eq!(rollback_target(&path).unwrap(), first);

    // A third that fails keeps the last COMPLETED blueprint as the target.
    let mut c = boot();
    c.cpus = 8;
    let third = blueprint(&c, UpMode::Full, false, None);
    w.fail.insert("cloud".into());
    let e = run(&third, &path, &mut w).await.unwrap_err().to_string();
    assert!(e.contains("hanzo up rollback"), "{e}");
    assert_eq!(rollback_target(&path).unwrap(), second);

    // Rolling back is the same apply, keyed by the target's digest.
    w.fail.clear();
    let target = rollback_target(&path).unwrap();
    let (rb_boot, rb_mode) = boot_of(&target);
    assert_eq!(blueprint(&rb_boot, rb_mode, target.native, None), target);
    run(&target, &path, &mut w).await.unwrap();
    assert_eq!(Journal::load(&path).unwrap().unwrap().key, second.digest());
}

#[test]
fn the_digest_is_canonical_and_moves_with_every_input() {
    let a = full(Some("x"));
    let v = serde_json::to_value(&a).unwrap();
    // The same value, keys in reverse order, hashes the same.
    let mut reversed = serde_json::Map::new();
    for (k, val) in v.as_object().unwrap().iter().rev() {
        reversed.insert(k.clone(), val.clone());
    }
    assert_eq!(
        canonical(&v),
        canonical(&serde_json::Value::Object(reversed))
    );
    assert_eq!(a.digest(), full(Some("x")).digest());
    assert!(a.digest().starts_with("sha256:") && a.digest().len() == 71);

    let mut digests = HashSet::new();
    digests.insert(a.digest());
    let mut b = boot();
    b.memory_mb = 8192;
    for bp in [
        full(None),
        full(Some("y")),
        blueprint(&boot(), UpMode::CloudOnly, false, Some("x")),
        blueprint(&boot(), UpMode::Full, true, Some("x")),
        blueprint(&b, UpMode::Full, false, Some("x")),
    ] {
        assert!(digests.insert(bp.digest()), "two blueprints share a key");
    }
}

#[test]
fn every_step_comes_after_what_it_depends_on_and_none_uses_docker() {
    for (mode, native, app) in [
        (UpMode::Full, false, Some("a")),
        (UpMode::Full, true, None),
        (UpMode::CloudOnly, false, None),
        (UpMode::AiOnly, false, None),
        (UpMode::AiOnly, true, None),
    ] {
        let steps = blueprint(&boot(), mode, native, app).steps();
        assert!(!steps.is_empty());
        let mut seen = HashSet::new();
        for s in &steps {
            for dep in &s.after {
                assert!(seen.contains(dep), "{} runs before {dep}", s.id);
            }
            assert!(seen.insert(s.id.clone()), "duplicate step {}", s.id);
            assert!(!s.does.to_lowercase().contains("docker"), "{}", s.does);
        }
    }
    let ai: Vec<String> = blueprint(&boot(), UpMode::AiOnly, false, None)
        .steps()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(ai, vec!["engine"], "--ai-only boots no cloud");
}

#[test]
fn a_journal_in_another_schema_is_not_read_as_progress() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let mut bp = full(None);
    bp.schema = "hanzo.ai/runtime-blueprint/v0".into();
    let j = Journal {
        key: bp.digest(),
        blueprint: bp,
        steps: vec![],
        completed: false,
        last_good: None,
    };
    j.save(&path).unwrap();
    assert!(Journal::load(&path).unwrap().is_none());
    // A corrupt journal, or one a later release wrote in a richer shape, is
    // replaced: refusing it would leave `hanzo up` unusable until a person
    // deleted the file by hand.
    std::fs::write(&path, "{not json").unwrap();
    assert!(Journal::load(&path).unwrap().is_none());
    std::fs::write(
        &path,
        r#"{"blueprint":{"schema":"hanzo.ai/runtime-blueprint/v1"},"key":7}"#,
    )
    .unwrap();
    assert!(Journal::load(&path).unwrap().is_none());
}

#[test]
fn a_second_apply_on_the_same_machine_is_refused_not_run_beside_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let held = ApplyLock::take(&path).unwrap();
    let e = ApplyLock::take(&path).err().unwrap().to_string();
    assert!(e.contains("another `hanzo up` is applying"), "{e}");
    drop(held);
    ApplyLock::take(&path).unwrap();
}

// ── the machine ──────────────────────────────────────────────────────────────

fn probe(os: &str, arch: &str) -> Probe {
    Probe {
        os: os.into(),
        arch: arch.into(),
        shell: None,
        kernel_release: None,
        wsl_distro: None,
        root: false,
        kvm: KvmState::Available,
        cloud_hypervisor: true,
        native_k3s: false,
    }
}

#[test]
fn the_shell_is_read_never_assumed() {
    for (raw, want) in [
        ("/bin/zsh", Shell::Posix("zsh".into())),
        ("/usr/bin/bash", Shell::Posix("bash".into())),
        ("/opt/homebrew/bin/fish", Shell::Fish),
        ("/usr/bin/nu", Shell::Nu),
        ("C:\\Program Files\\PowerShell\\7\\pwsh.exe", Shell::Pwsh),
        ("/usr/bin/xonsh", Shell::Unknown),
        ("", Shell::Unknown),
    ] {
        assert_eq!(Shell::from_env(Some(raw)), want, "{raw}");
    }
    assert_eq!(Shell::from_env(None), Shell::Unknown);

    let path = "/Users/a b/.hanzo/kube.yml";
    assert_eq!(
        Shell::Posix("zsh".into()).export_line("KUBECONFIG", path),
        "export KUBECONFIG='/Users/a b/.hanzo/kube.yml'"
    );
    assert_eq!(
        Shell::Pwsh.export_line("K", "C:\\it's"),
        "$env:K = 'C:\\it''s'"
    );
    assert_eq!(Shell::Cmd.export_line("K", "C:\\x"), "set \"K=C:\\x\"");
}

#[test]
fn each_os_gets_the_runtime_it_can_run_and_a_blocker_it_can_act_on() {
    let mac = Platform::of(&probe("macos", "aarch64"), false);
    assert_eq!(mac.runtime, Runtime::MacosVm);
    assert!(mac.blocker().is_none() && !mac.tested_in_ci());

    let intel_mac = Platform::of(&probe("macos", "x86_64"), false);
    assert_eq!(intel_mac.runtime, Runtime::Unsupported);
    assert!(intel_mac.blocker().unwrap().contains("macos-x86_64"));

    let linux = Platform::of(&probe("linux", "x86_64"), false);
    assert_eq!(
        linux.runtime,
        Runtime::LinuxVm {
            kvm: KvmState::Available
        }
    );
    assert!(linux.blocker().is_none() && linux.tested_in_ci());
    // x86-64 drives cloud-hypervisor too, which is never installed for you.
    let mut no_ch = probe("linux", "x86_64");
    no_ch.cloud_hypervisor = false;
    let why = Platform::of(&no_ch, false).blocker().unwrap();
    assert!(why.contains("cloud-hypervisor is required"), "{why}");
    let mut arm = probe("linux", "aarch64");
    arm.cloud_hypervisor = false;
    assert!(
        Platform::of(&arm, false).blocker().is_none(),
        "aarch64 needs only KVM"
    );

    let mut p = probe("linux", "aarch64");
    p.kvm = KvmState::Unreadable;
    let why = Platform::of(&p, false).blocker().unwrap();
    assert!(why.contains("kvm") && why.contains("usermod"), "{why}");
    // An explicit native request needs no KVM. Detection alone cannot select it.
    assert_eq!(Platform::of(&p, true).runtime, Runtime::NativeK3s);
    p.native_k3s = true;
    let occupied = Platform::of(&p, false);
    assert!(matches!(occupied.runtime, Runtime::LinuxVm { .. }));
    assert!(occupied.blocker().unwrap().contains("6443"));
    assert!(Platform::of(&p, true).blocker().is_none());

    let win = Platform::of(&probe("windows", "x86_64"), false);
    assert_eq!(win.runtime, Runtime::WindowsHost);
    assert_eq!(
        win.shell,
        Shell::Unknown,
        "Windows gives no reliable shell signal"
    );
    assert!(!win.tested_in_ci() && !win.root);
}

#[test]
fn wsl_is_recognised_and_said_to_be_untested() {
    let mut p = probe("linux", "x86_64");
    p.kernel_release = Some("5.15.153.1-microsoft-standard-WSL2\n".into());
    let wsl = Platform::of(&p, false);
    assert!(wsl.wsl && !wsl.tested_in_ci());
    let mut p = probe("linux", "x86_64");
    p.wsl_distro = Some("Ubuntu".into());
    assert!(Platform::of(&p, false).wsl);
    let mut p = probe("macos", "aarch64");
    p.wsl_distro = Some("Ubuntu".into());
    assert!(!Platform::of(&p, false).wsl, "WSL is a Linux fact");
}

#[test]
fn a_blocked_machine_is_refused_before_anything_is_downloaded() {
    let mut p = probe("linux", "x86_64");
    p.kvm = KvmState::Missing;
    let host = Platform::of(&p, false);
    let e = super::apply::refuse_if_blocked(&full(None), &host)
        .unwrap_err()
        .to_string();
    assert!(e.contains("/dev/kvm does not exist"), "{e}");
    // --ai-only needs no runtime, so the same machine may run it.
    let ai = blueprint(&boot(), UpMode::AiOnly, false, None);
    super::apply::refuse_if_blocked(&ai, &host).unwrap();
}

/// Review of cli#109: skipping a done `cloud` step also skipped what `up::up`
/// does on a warm cluster (re-pin, hanzod re-registration, `--link`). A
/// reconciling step runs on every apply; a disturbing one does not.
#[tokio::test]
async fn a_reconciling_step_runs_every_time_and_a_disturbing_one_only_when_needed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let bp = full(Some("solar-crm"));
    let mut w = World::default();
    w.reconcile.insert("cloud".into());
    run(&bp, &path, &mut w).await.unwrap();
    run(&bp, &path, &mut w).await.unwrap();
    assert_eq!(w.acts("cloud"), 2, "the warm-cluster reconcile was skipped");
    assert_eq!(w.acts("app:solar-crm"), 1);
}

#[tokio::test]
async fn a_step_that_takes_a_moment_to_answer_is_waited_for_not_failed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let mut w = World::default();
    w.slow.insert("engine".into(), 2);
    let ai = blueprint(&boot(), UpMode::AiOnly, false, None);
    run(&ai, &path, &mut w).await.unwrap();
    assert_eq!(w.acts("engine"), 1);
}

/// Review of cli#109: A completed, a repeat of A failed a repair, then B
/// failed — and rollback said there was nothing to go back to.
#[tokio::test]
async fn a_blueprint_that_once_completed_stays_the_rollback_target_after_a_failed_repeat() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let a = full(Some("solar-crm"));
    let mut w = World::default();
    run(&a, &path, &mut w).await.unwrap();
    w.ready.remove("app:solar-crm");
    w.fail.insert("app:solar-crm".into());
    assert!(run(&a, &path, &mut w).await.is_err());
    let mut c = boot();
    c.cpus = 2;
    let b = blueprint(&c, UpMode::Full, false, Some("solar-crm"));
    assert!(run(&b, &path, &mut w).await.is_err());
    assert_eq!(rollback_target(&path).unwrap(), a);
}

/// Review of cli#109: the key covers the release, not the code; a journal
/// whose steps differ from the blueprint's panicked on the missing entry.
#[tokio::test]
async fn a_journal_with_other_steps_under_the_same_key_starts_over_without_panicking() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let bp = full(Some("solar-crm"));
    let mut w = World::default();
    run(&bp, &path, &mut w).await.unwrap();
    let mut j = Journal::load(&path).unwrap().unwrap();
    j.steps.truncate(1);
    j.save(&path).unwrap();
    run(&bp, &path, &mut w).await.unwrap();
    assert_eq!(Journal::load(&path).unwrap().unwrap().steps.len(), 2);
}

#[test]
fn nu_takes_a_literal_string_so_a_windows_path_is_not_read_as_escapes() {
    assert_eq!(
        Shell::Nu.export_line("KUBECONFIG", "C:\\Users\\a\\kube.yml"),
        "$env.KUBECONFIG = 'C:\\Users\\a\\kube.yml'"
    );
    assert_eq!(Shell::Nu.export_line("K", "it's"), "$env.K = r#'it's'#");
}

/// Review of cli#109: the plan said "no step asks for root" while the native
/// runtime step starts a system unit. Each such act is named.
#[test]
fn the_plan_names_every_service_manager_act_it_makes() {
    use super::apply::privileges;
    let none = privileges(&full(None));
    assert_eq!(none.len(), 1);
    assert!(none[0].starts_with("none"), "{none:?}");
    let native_ai = privileges(&blueprint(&boot(), UpMode::AiOnly, true, None));
    assert!(native_ai
        .iter()
        .any(|p| p.contains("k3s.service") && p.contains("--no-ask-password")));
    assert!(native_ai.iter().any(|p| p.contains("hanzo-router.service")));
}

/// Review of cli#109: A completed, B failed, rollback applied A — and then
/// the journal named A as its own rollback target.
#[tokio::test]
async fn rolling_back_never_leaves_the_blueprint_as_its_own_rollback_target() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("apply.json");
    let a = full(None);
    let mut w = World::default();
    run(&a, &path, &mut w).await.unwrap();
    let mut c = boot();
    c.cpus = 2;
    let b = blueprint(&c, UpMode::Full, false, None);
    w.fail.insert("cloud".into());
    assert!(run(&b, &path, &mut w).await.is_err());
    w.fail.clear();
    run(&rollback_target(&path).unwrap(), &path, &mut w)
        .await
        .unwrap();
    assert!(
        rollback_target(&path).is_err(),
        "A became its own rollback target"
    );
}
