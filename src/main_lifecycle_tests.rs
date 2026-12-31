//! Canonical CLI Lifecycle Specification conformance tests under the
//! consolidated 22-command grammar (`hanzo cloud up|down|start|restart|reset`,
//! `hanzo model ...`, `hanzo compute ...`, and top-level lifecycle verbs
//! `run`, `ps`, `logs`, `watch`, `stop`, `resume`, `retry`, `inspect`).

use crate::*;
use clap::{CommandFactory, Parser};

#[test]
fn canonical_runtime_and_environment_commands_parse_with_human_units() {
    let cli = Cli::try_parse_from(["hanzo", "cloud", "up"]).expect("cloud up parses");
    let Some(Commands::Cloud {
        command: Some(CloudCommands::Up(up)),
    }) = cli.command
    else {
        panic!("expected cloud up")
    };
    assert!(up.command.is_none());
    assert_eq!((up.cpus, up.memory, up.disk_size), (4, 4096, 32768));
    assert_eq!(up.cloud, commands::up::CLOUD);
    assert!(
        !up.ui
            && !up.no_ui
            && !up.full
            && !up.ai_only
            && !up.cloud_only
            && !up.mainnet
            && !up.native
    );
    assert_eq!(
        commands::lifecycle::resolve_up_mode(up.full, up.ai_only, up.cloud_only),
        commands::lifecycle::UpMode::CloudOnly
    );
    assert!(!commands::lifecycle::should_launch_ui(up.ui, up.no_ui));

    let cli = Cli::try_parse_from([
        "hanzo",
        "cloud",
        "start",
        "--disk-size",
        "32GiB",
        "--memory",
        "8GiB",
        "--cpus",
        "8",
        "--native",
    ])
    .expect("cloud start with 32GiB/8GiB parses");
    assert!(matches!(
        cli.command,
        Some(Commands::Cloud {
            command: Some(CloudCommands::Start {
                cpus: 8,
                memory: 8192,
                disk_size: 32768,
                native: true,
                ..
            })
        })
    ));

    assert!(matches!(
        Cli::try_parse_from(["hanzo", "stop"]).unwrap().command,
        Some(Commands::Stop { target: None, .. })
    ));
    assert!(matches!(
        Cli::try_parse_from(["hanzo", "cloud", "reset", "--all"])
            .unwrap()
            .command,
        Some(Commands::Cloud {
            command: Some(CloudCommands::Reset { all: true })
        })
    ));
    assert!(Cli::try_parse_from(["hanzo", "cloud", "up", "--ui", "--no-ui"]).is_err());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "up", "--ai-only", "--cloud-only"]).is_err());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "down", "--vm", "--cloud"]).is_err());
}

#[test]
fn canonical_resource_vocabulary_parses_cleanly() {
    assert!(Cli::try_parse_from(["hanzo", "cloud", "service", "start", "cloud"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "service", "stop", "cloud"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "service", "list"]).is_ok());

    assert!(Cli::try_parse_from(["hanzo", "cloud", "app", "start", "solar"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "app", "stop", "solar"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "app", "list"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "app", "logs", "solar", "-f"]).is_ok());

    assert!(Cli::try_parse_from(["hanzo", "model", "pull", "zenlm/zen-nano-0.6b"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "model", "list"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "model", "serve", "zen7"]).is_ok());

    // Generated cloud `/v1/models` catalog lives under `hanzo cloud models list`.
    let hand = Cli::command();
    let merged = commands::product::augment(hand.clone());
    let m = merged
        .try_get_matches_from(["hanzo", "cloud", "models", "list"])
        .expect("`hanzo cloud models list` resolves to generated cloud product");
    assert!(commands::product::resolve(&hand, &m).is_some());

    // Compute sandboxes, fleet, devices, link, vm, runner, status
    assert!(Cli::try_parse_from([
        "hanzo",
        "compute",
        "sandbox",
        "start",
        "claude-env",
        "--node",
        "dgx",
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["hanzo", "compute", "fleet", "--json"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "compute", "status", "--local"]).is_ok());

    // Top-level lifecycle verbs
    let run_cmd =
        Cli::try_parse_from(["hanzo", "run", "zen-nano", "explain", "k3s"]).expect("hanzo run");
    assert!(matches!(
        run_cmd.command,
        Some(Commands::Run { target, args, .. }) if target == "zen-nano" && args == ["explain", "k3s"]
    ));
    assert!(matches!(
        Cli::try_parse_from(["hanzo", "ps", "--json"])
            .unwrap()
            .command,
        Some(Commands::Ps { json: true, all: false })
    ));
    assert!(matches!(
        Cli::try_parse_from(["hanzo", "ps", "--all", "--json"])
            .unwrap()
            .command,
        Some(Commands::Ps { json: true, all: true })
    ));
}

#[test]
fn lifecycle_resource_flags_validate_cleanly() {
    for bad in ["0", "257", "abc"] {
        let err = Cli::try_parse_from(["hanzo", "cloud", "start", "--cpus", bad])
            .err()
            .expect("invalid --cpus must fail")
            .to_string();
        assert!(err.contains("--cpus"), "{err}");
    }

    let low_up_mem = Cli::try_parse_from(["hanzo", "cloud", "up", "--memory", "2GiB"])
        .err()
        .expect("under-minimum up memory must fail")
        .to_string();
    assert!(low_up_mem.contains("3840 MiB"), "{low_up_mem}");

    let low_up_disk = Cli::try_parse_from(["hanzo", "cloud", "up", "--disk-size", "8GiB"])
        .err()
        .expect("under-minimum up disk must fail")
        .to_string();
    assert!(low_up_disk.contains("16384 MiB"), "{low_up_disk}");
}

#[test]
fn supervisor_args_parse_directly_as_cloud_up_supervise() {
    let boot = commands::up::Boot {
        cpus: 4,
        memory_mb: 4096,
        disk_mb: 32768,
        cloud: commands::up::CLOUD.to_string(),
        staged: None,
        iam_issuer: None,
        ai_base_url: None,
        strict_registry: false,
        local: None,
    };
    for (org, runtime_only) in [(Some("hanzo"), false), (None, true)] {
        let mut argv = vec!["hanzo".to_string()];
        argv.extend(commands::up::supervisor_args(&boot, org, runtime_only));
        // Must parse cleanly even without hoist(), directly through Cli::try_parse_from.
        let cli =
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        assert_eq!(cli.org.as_deref(), org);
        assert!(matches!(
            cli.command,
            Some(Commands::Cloud {
                command: Some(CloudCommands::Up(ref up))
            }) if up.cpus == 4
                && up.memory == 4096
                && up.disk_size == 32768
                && matches!(up.command, Some(UpCommands::Supervise { runtime_only: rt }) if rt == runtime_only)
        ));
    }
}
