//! Core CLI parsing, strict 26-command grammar conformance, zero-bridge purity,
//! coding-session backend selection, auth, compute, link, and model weights tests.

use crate::*;
use clap::{CommandFactory, Parser};

fn root() -> hanzo_gen::Root {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    hanzo_gen::Root::at(
        DIR.get_or_init(|| tempfile::tempdir().expect("a temp dir"))
            .path(),
    )
}

#[test]
fn strict_top_level_grammar_is_exactly_20_nouns_13_lifecycle_verbs_5_onboarding_verbs_and_upgrade() {
    let hand = Cli::command();
    let merged = commands::product::augment(Cli::command());

    let expected = [
        // 20 canonical nouns
        "dev",
        "console",
        "factory",
        "git",
        "pr",
        "issue",
        "ci",
        "cd",
        "science",
        "zoo",
        "model",
        "data",
        "memory",
        "agent",
        "compute",
        "gpu",
        "cloud",
        "universe",
        "auth",
        "config",
        // 13 universal lifecycle verbs (including symmetric `up`/`down` and native `build`/`test`/`serve`)
        "up",
        "down",
        "build",
        "test",
        "serve",
        "run",
        "ps",
        "logs",
        "watch",
        "stop",
        "resume",
        "retry",
        "inspect",
        // 5 onboarding & connection verbs
        "login",
        "init",
        "link",
        "contribute",
        // keeping the tools current
        "upgrade",
        "doctor",
    ];
    assert_eq!(expected.len(), 39);

    let hand_names: Vec<&str> = hand
        .get_subcommands()
        .map(clap::Command::get_name)
        .collect();
    let expected_set: std::collections::BTreeSet<&str> = expected.iter().copied().collect();
    let merged_set: std::collections::BTreeSet<&str> = merged
        .get_subcommands()
        .map(clap::Command::get_name)
        .collect();
    assert_eq!(
        hand_names, expected,
        "hand-written top-level commands must match exact 39"
    );
    assert_eq!(
        merged_set, expected_set,
        "augmented top-level commands must stay strictly 39 (generated cloud products live under `hanzo cloud`)"
    );
    assert_eq!(merged.get_subcommands().count(), 39);

    // Zero nested `factory git` or `factory ci` duplicates (strict one-way flat grammar).
    let factory = merged.find_subcommand("factory").expect("factory");
    assert!(
        factory.find_subcommand("git").is_none(),
        "nested `hanzo factory git` must not exist"
    );
    assert!(
        factory.find_subcommand("ci").is_none(),
        "nested `hanzo factory ci` must not exist"
    );
    assert!(merged
        .find_subcommand("git")
        .expect("git")
        .find_subcommand("repos")
        .is_some());
    assert!(merged
        .find_subcommand("ci")
        .expect("ci")
        .find_subcommand("runs")
        .is_some());
    assert!(merged
        .find_subcommand("cd")
        .expect("cd")
        .find_subcommand("applications")
        .is_some());

    // Zero top-level aliases and zero hidden legacy shims.
    for sub in merged.get_subcommands() {
        assert!(
            !sub.is_hide_set(),
            "top-level command `{}` must not be hidden",
            sub.get_name()
        );
        // `gpus` is the one plural a top-level noun answers to, and `deploy` is
        // what people call `cd`.
        if sub.get_name() == "gpu" {
            continue;
        }
        let allowed = usize::from(sub.get_name() == "cd");
        assert_eq!(
            sub.get_all_aliases().count(),
            allowed,
            "top-level command `{}` must have zero aliases",
            sub.get_name()
        );
        assert_eq!(
            sub.get_visible_aliases().count(),
            allowed,
            "top-level command `{}` must have zero visible aliases",
            sub.get_name()
        );
    }

    // Legacy top-level duplicates/shims must NOT exist.
    for gone in [
        "gen",
        "daemon",
        "research",
        "devices",
        "eval",
        "learn",
        "weights",
        "mcp",
        "engine",
        "pull",
        "start",
        "restart",
        "reset",
        "status",
        "version",
        "sandbox",
        "vm",
        "k8s",
        "runner",
        "service",
        "app",
        "bot",
        "inbox",
        "prompt",
        "rsi",
        "wsp",
        "autopilot",
        "desktop",
        "code",
        "network",
        "wallet",
        "chain",
        "kms",
        "release",
    ] {
        assert!(
            merged.find_subcommand(gone).is_none(),
            "legacy top-level command `{gone}` must be gone"
        );
    }
    // Nested `hanzo compute link` must NOT exist (top-level `hanzo link` is the one way).
    assert!(
        merged
            .find_subcommand("compute")
            .expect("compute")
            .find_subcommand("link")
            .is_none(),
        "nested `hanzo compute link` must be gone"
    );

    // `hanzo watch` is the SOLE watch command — no `science watch` or `science curve watch`.
    let science = merged.find_subcommand("science").expect("science");
    assert!(science.find_subcommand("watch").is_none());
    let curve = science.find_subcommand("curve").expect("science curve");
    assert!(curve.find_subcommand("watch").is_none());
    assert!(merged.find_subcommand("watch").is_some());

    // User-facing help text never exposes compound `gpu-jobs` (strictly `runs`).
    fn assert_no_compound_gpu_jobs(cmd: &clap::Command) {
        let mut c = cmd.clone();
        let help = c.render_help().to_string();
        assert!(
            !help.contains("gpu-jobs"),
            "user-facing help for `{}` must use `runs`, never `gpu-jobs`:\n{help}",
            cmd.get_name()
        );
        for sub in cmd.get_subcommands() {
            if sub.get_name() != "cloud" {
                assert_no_compound_gpu_jobs(sub);
            }
        }
    }
    assert_no_compound_gpu_jobs(&hand);
}

#[test]
fn pure_rust_no_python_bridges_and_no_legacy_workflow_routes_in_commands() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands");
    let mut files = Vec::new();
    walk(&root, &mut files);
    assert!(!files.is_empty());

    for file in files {
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "generated.rs" || name == "tests.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let prod_text = &text[..text.find("#[cfg(test)]").unwrap_or(text.len())];
        assert!(
            !prod_text.contains("/v1/flow/namespaces"),
            "dead 404 /v1/flow/namespaces route found in {} (use /v1/workflow/namespaces/{{ns}}/activities)",
            file.display()
        );
        assert!(
            !prod_text.contains("hanzo_learn.cli"),
            "python hanzo_learn bridge found in {}",
            file.display()
        );
        assert!(
            !prod_text.contains("zen7_memory_compiler.py"),
            "python zen7_memory_compiler bridge found in {}",
            file.display()
        );
        if name != "tui.rs" {
            assert!(
                !prod_text.contains("\"python3\""),
                "python3 shell-out found in {}",
                file.display()
            );
        }
    }
}

#[test]
fn bare_hanzo_has_no_subcommand() {
    let cli = Cli::try_parse_from(["hanzo"]).expect("bare hanzo parses");
    assert!(cli.command.is_none());
}

#[test]
fn bare_hanzo_carries_top_level_code_flags() {
    let cli = Cli::try_parse_from(["hanzo", "--model", "enso", "fix the bug"]).expect("parses");
    assert!(cli.command.is_none());
    assert_eq!(cli.code.model.as_deref(), Some("enso"));
    assert_eq!(cli.code.positional.as_deref(), Some("fix the bug"));

    let cli = Cli::try_parse_from(["hanzo", "--ask"]).expect("parses");
    assert!(cli.code.ask);
    assert!(Cli::try_parse_from(["hanzo", "--ask", "--no-sandbox"]).is_err());
}

#[test]
fn agent_desktop_and_canonical_nouns_parse() {
    let cli = Cli::try_parse_from([
        "hanzo",
        "agent",
        "desktop",
        "--model",
        "enso",
        "browse docs",
    ])
    .expect("`hanzo agent desktop` parses");
    let Some(Commands::Agent {
        command: AgentCommands::Desktop(code),
    }) = cli.command
    else {
        panic!("expected agent desktop")
    };
    assert_eq!(code.model.as_deref(), Some("enso"));
    assert_eq!(code.positional.as_deref(), Some("browse docs"));

    // Universal lifecycle verbs parse cleanly (including local & `--cloud` `build`, `test`, `serve`).
    assert!(Cli::try_parse_from(["hanzo", "build", "--release", "--json"]).is_ok());
    assert!(
        Cli::try_parse_from(["hanzo", "build", "--arch", "amd64,arm64", "--target", "go"]).is_ok()
    );
    assert!(
        Cli::try_parse_from(["hanzo", "build", "--image", "-t", "ghcr.io/hanzoai/app:v1"]).is_ok()
    );
    assert!(Cli::try_parse_from([
        "hanzo", "build", "./app", "--cloud", "--lang", "bun", "--kind", "web", "-t", "v1.0.0"
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["hanzo", "test", "--strict-native", "--json"]).is_ok());
    assert!(
        Cli::try_parse_from(["hanzo", "test", ".", "--filter", "zooLineage", "--no-cache"]).is_ok()
    );
    assert!(Cli::try_parse_from([
        "hanzo", "test", "--cloud", "--filter", "auth", "--", "--bail"
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["hanzo", "serve"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "serve", "./app", "--port", "4000"]).is_ok());
    assert!(Cli::try_parse_from([
        "hanzo",
        "serve",
        "--cloud",
        "--domain",
        "app.hanzo.ai",
        "--entrypoint",
        "bun run start"
    ])
    .is_ok());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "build", "-t", "app:dev"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "cloud", "serve", "--port", "3300"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "ci", "build", "-t", "ghcr.io/hanzoai/app:1"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "run", "zen7", "hello"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "ps", "--json"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "logs", "run-1", "--namespace", "runs"]).is_ok());
    assert!(
        Cli::try_parse_from(["hanzo", "watch", "run-1", "--namespace", "runs", "--json"]).is_ok()
    );
    assert!(Cli::try_parse_from(["hanzo", "stop"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "stop", "run-1", "--namespace", "runs"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "resume", "job-1"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "retry", "job-1"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "inspect", "run-1", "--json"]).is_ok());

    // Top-level symmetric `hanzo up` / `hanzo down`, `hanzo universe`, and rapid `hanzo cd` verbs parse cleanly.
    for argv in [
        ["hanzo", "up"].as_slice(),
        ["hanzo", "up", "status"].as_slice(),
        ["hanzo", "up", "ca", "--json"].as_slice(),
        ["hanzo", "down"].as_slice(),
        ["hanzo", "down", "--vm"].as_slice(),
        ["hanzo", "down", "--all-workloads"].as_slice(),
        ["hanzo", "universe", "guard", "--staged", "--json"].as_slice(),
        ["hanzo", "universe", "health", "--timeout", "10", "--json"].as_slice(),
        ["hanzo", "universe", "models", "--models", "zen5,enso"].as_slice(),
        ["hanzo", "universe", "up", "devnet", "--dry-run"].as_slice(),
        ["hanzo", "universe", "down", "devnet", "--dry-run"].as_slice(),
        ["hanzo", "universe", "status", "all", "--json"].as_slice(),
        ["hanzo", "universe", "cd-publish", "--dry-run", "--app", "cloud"].as_slice(),
        ["hanzo", "universe", "deploy", "cloud", "--wait", "--auto-rollback"].as_slice(),
        ["hanzo", "universe", "upgrade", "cloud", "--canary", "--auto-rollback"].as_slice(),
        ["hanzo", "universe", "rollback", "cloud"].as_slice(),
        ["hanzo", "universe", "canary", "cloud", "--url", "https://api.hanzo.ai/v1/health"].as_slice(),
        ["hanzo", "universe", "gate", "--mode", "pre", "--json"].as_slice(),
        ["hanzo", "universe", "pin", "--verify", "--offline"].as_slice(),
        ["hanzo", "universe", "hooks", "--check"].as_slice(),
        ["hanzo", "universe", "review", "--tier-only"].as_slice(),
        ["hanzo", "cd", "deploy", "cloud", "--wait", "--auto-rollback"].as_slice(),
        ["hanzo", "cd", "upgrade", "cloud", "--canary", "--auto-rollback"].as_slice(),
        ["hanzo", "cd", "canary", "cloud"].as_slice(),
        ["hanzo", "cd", "gate", "--mode", "netpol"].as_slice(),
    ] {
        assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?} failed to parse");
    }

    // All 3 onboarding verbs parse cleanly.
    assert!(Cli::try_parse_from(["hanzo", "login"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "init"]).is_ok());
    assert!(Cli::try_parse_from(["hanzo", "doctor", "--offline"]).is_ok());

    // Top-level `hanzo console` dispatches to the operations console, never `hanzo dev "console"`.
    for argv in [
        ["hanzo", "console"].as_slice(),
        ["hanzo", "console", "pods"].as_slice(),
        ["hanzo", "console", "models", "--json"].as_slice(),
        ["hanzo", "console", "workloads"].as_slice(),
    ] {
        let parsed = Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        assert!(
            matches!(parsed.command, Some(Commands::Console(_))),
            "{argv:?} must parse as Commands::Console"
        );
    }

    // `data` noun subcommands parse cleanly (canonical `filter`, zero `decontam` duplicate).
    for argv in [
        ["hanzo", "data", "list"].as_slice(),
        [
            "hanzo",
            "data",
            "add",
            "corpus.jsonl",
            "--license",
            "apache-2.0",
        ]
        .as_slice(),
        ["hanzo", "data", "inspect", "corpus.jsonl"].as_slice(),
        ["hanzo", "data", "verify", "corpus.jsonl"].as_slice(),
        ["hanzo", "data", "filter", "--input", "corpus.jsonl"].as_slice(),
        [
            "hanzo",
            "data",
            "filter",
            "corpus.jsonl",
            "--out",
            "clean.jsonl",
        ]
        .as_slice(),
        [
            "hanzo",
            "data",
            "compile",
            "corpus.jsonl",
            "--out",
            "bank.hmem",
        ]
        .as_slice(),
        ["hanzo", "science", "wedge", "omniscience", "--help"].as_slice(),
    ] {
        assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?}");
    }
    assert!(
        Cli::try_parse_from(["hanzo", "data", "decontam", "--input", "corpus.jsonl"]).is_err(),
        "legacy `hanzo data decontam` duplicate must not exist"
    );
}

#[test]
fn every_entry_spelling_resolves_to_one_session() {
    use hanzo_gen::backend::BackendKind;

    fn resolved(argv: &[&str]) -> BackendKind {
        let cli = Cli::try_parse_from(argv).expect("parses");
        let args = match cli.command {
            Some(Commands::Dev(a)) => (*a).dev("hanzo dev").expect("dev resolves"),
            None => cli.code,
            _ => panic!("expected a coding session for {argv:?}"),
        };
        args.into_options(root()).expect("resolves").backend
    }

    assert_eq!(resolved(&["hanzo", "dev"]), BackendKind::Dev);
    assert_eq!(resolved(&["hanzo", "dev", "fix the bug"]), BackendKind::Dev);
    assert_eq!(resolved(&["hanzo", "fix the bug"]), BackendKind::Dev);
    assert_eq!(resolved(&["hanzo", "dev", "--dev"]), BackendKind::Dev);
    assert_eq!(
        resolved(&["hanzo", "dev", "--backend", "dev"]),
        BackendKind::Dev
    );

    for (flag, kind) in [
        ("--claude", BackendKind::Claude),
        ("--codex", BackendKind::Codex),
        ("--agy", BackendKind::parse("agy").unwrap()),
        ("--cursor", BackendKind::parse("cursor").unwrap()),
    ] {
        assert_eq!(resolved(&["hanzo", "dev", flag]), kind, "{flag}");
        assert_eq!(
            resolved(&["hanzo", "dev", flag, "fix it"]),
            kind,
            "{flag} + task"
        );
        assert_eq!(
            resolved(&["hanzo", "dev", flag, "--", "-c"]),
            kind,
            "{flag} + passthrough"
        );
    }
    for argv in [
        ["hanzo", "agy"].as_slice(),
        ["hanzo", "antigravity"].as_slice(),
    ] {
        assert_eq!(resolved(argv).as_str(), "agy", "{argv:?}");
    }

    let merged = commands::product::augment(Cli::command());
    for name in [
        "gemini",
        "qwen",
        "opencode",
        "kilo",
        "crush",
        "pi",
        "copilot",
        "amp",
        "grok",
        "kilocode",
        "muse",
        "muse-code",
    ] {
        let argv: Vec<String> = ["hanzo", "dev", &format!("--{name}"), "fix it"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let argv = backend_flags(&merged, argv);
        let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{name}: {e}"));
        let Some(Commands::Dev(args)) = cli.command else {
            panic!("expected dev")
        };
        let opts = (*args)
            .dev("hanzo dev")
            .unwrap()
            .into_options(root())
            .expect("resolves");
        assert_eq!(opts.backend, BackendKind::parse(name).unwrap(), "{name}");
        assert_eq!(opts.task.as_deref(), Some("fix it"));
    }

    let keep = |line: &[&str]| -> Vec<String> { line.iter().map(|s| s.to_string()).collect() };
    assert_eq!(
        backend_flags(&merged, keep(&["hanzo", "--claude"])),
        keep(&["hanzo", "--claude"])
    );
    assert_eq!(
        backend_flags(
            &merged,
            keep(&["hanzo", "compute", "vm", "run", "--gemini"])
        ),
        keep(&["hanzo", "compute", "vm", "run", "--gemini"])
    );

    let cli = Cli::try_parse_from(["hanzo", "dev", "--claude", "--metered"]).expect("parses");
    let Some(Commands::Dev(args)) = cli.command else {
        panic!("expected dev")
    };
    assert!(
        (*args)
            .dev("hanzo dev")
            .unwrap()
            .into_options(root())
            .unwrap()
            .cloud
    );
    assert!(Cli::try_parse_from(["hanzo", "dev", "--claude", "--no-route"]).is_err());
    assert!(Cli::try_parse_from(["hanzo", "--no-route"]).is_err());
}

#[test]
fn contradictory_backend_spellings_are_refused() {
    assert!(Cli::try_parse_from(["hanzo", "dev", "--claude", "--codex"]).is_err());
    assert!(Cli::try_parse_from(["hanzo", "dev", "--claude", "--agy"]).is_err());
    assert!(Cli::try_parse_from(["hanzo", "dev", "--dev", "--backend", "claude"]).is_err());

    let cli = Cli::try_parse_from(["hanzo", "claude", "--codex"]).expect("parses");
    let err = match cli.code.into_options(root()) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("`claude --codex` must be refused, not resolved"),
    };
    assert!(err.contains("named twice"), "got: {err}");
}

#[test]
fn a_lone_near_miss_names_the_command_and_a_task_still_runs() {
    let merged = commands::product::augment(Cli::command());
    let line = |words: &[&str]| -> Vec<String> {
        std::iter::once("hanzo")
            .chain(words.iter().copied())
            .map(String::from)
            .collect()
    };
    let e = misspelled(&merged, &line(&["doctr"])).expect("a near miss");
    assert!(e.contains("`hanzo doctor`"), "{e}");
    assert!(misspelled(&merged, &line(&["claude"])).is_none());
    assert!(misspelled(&merged, &line(&["fix the failing test"])).is_none());
    assert!(misspelled(&merged, &line(&["doctr", "--cloud"])).is_none());
}

#[test]
fn a_lone_word_that_is_one_nested_command_names_its_path() {
    let merged = commands::product::augment(Cli::command());
    let line = |words: &[&str]| -> Vec<String> {
        std::iter::once("hanzo")
            .chain(words.iter().copied())
            .map(String::from)
            .collect()
    };
    let e = misspelled(&merged, &line(&["balance"])).expect("a nested command");
    assert!(
        e.contains("did you mean `hanzo cloud billing balance`?"),
        "{e}"
    );
    assert!(e.contains("`hanzo dev \"balance\"`"), "{e}");
    let e = misspelled(&merged, &line(&["undeploy"])).expect("a nested command");
    assert!(
        e.contains("did you mean `hanzo cloud ai deployments owner undeploy`"),
        "{e}"
    );
    // `create` matches multiple nested commands: never fall through silently to `hanzo dev`.
    let e = misspelled(&merged, &line(&["create"]))
        .expect("multiple nested matches must suggest commands rather than launch coding agent");
    assert!(
        e.contains("no command `create`: did you mean `hanzo "),
        "{e}"
    );
    assert!(e.contains("`hanzo dev \"create\"`"), "{e}");
    assert!(misspelled(&merged, &line(&["dev", "balance"])).is_none());
    assert!(misspelled(&merged, &line(&["nowhere-in-the-tree"])).is_none());
}

#[test]
fn misspelled_handles_zero_one_and_multiple_nested_matches() {
    use clap::Command;
    let tree = Command::new("hanzo")
        .subcommand(Command::new("status"))
        .subcommand(
            Command::new("cloud")
                .subcommand(Command::new("up"))
                .subcommand(Command::new("network").subcommand(Command::new("up"))),
        )
        .subcommand(
            Command::new("ops")
                .subcommand(Command::new("go"))
                .subcommand(Command::new("stauts"))
                .subcommand(Command::new("only").alias("solo"))
                .subcommand(
                    Command::new("quiet")
                        .hide(true)
                        .subcommand(Command::new("hush")),
                ),
        )
        .subcommand(Command::new("ci").subcommand(Command::new("go")))
        .subcommand(Command::new("run").subcommand(Command::new("go")));
    let line = |w: &str| vec!["hanzo".to_string(), w.to_string()];

    // 0 matches (non-command or hidden subtree): allowed as a coding task.
    assert!(misspelled(&tree, &line("nowhere")).is_none(), "0 matches");
    assert!(misspelled(&tree, &line("hush")).is_none(), "hidden subtree");

    // 1 nested match (including alias).
    let e = misspelled(&tree, &line("solo")).expect("an alias");
    assert!(e.contains("did you mean `hanzo ops only`?"), "{e}");

    // 2 nested matches (reproduces `cloud up` + `cloud network up` regression).
    let e = misspelled(&tree, &line("up")).expect("two nested matches must not fall through");
    assert!(
        e.contains("did you mean `hanzo cloud up` or `hanzo cloud network up`?"),
        "{e}"
    );
    assert!(e.contains("`hanzo dev \"up\"`"), "{e}");

    // 3 nested matches.
    let e = misspelled(&tree, &line("go")).expect("three nested matches must not fall through");
    assert!(
        e.contains("did you mean `hanzo ops go`, `hanzo ci go`, or `hanzo run go`?"),
        "{e}"
    );
    assert!(e.contains("`hanzo dev \"go\"`"), "{e}");

    // Exact nested match + near top-level match.
    let e = misspelled(&tree, &line("stauts")).expect("exact, and near status");
    assert!(
        e.contains("did you mean `hanzo ops stauts` or `hanzo status`?"),
        "{e}"
    );

    // Near top-level command only.
    let e = misspelled(&tree, &line("statuss")).expect("a near top-level command");
    assert!(e.contains("did you mean `hanzo status`?"), "{e}");
}

#[test]
fn core_top_level_commands_parse_and_never_fall_through() {
    let hand = Cli::command();
    let merged = commands::product::augment(hand.clone());

    for argv in [
        ["hanzo", "doctor"].as_slice(),
        ["hanzo", "gpu"].as_slice(),
        ["hanzo", "auth", "ssh-cert"].as_slice(),
        ["hanzo", "link", "git"].as_slice(),
    ] {
        let vec_argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        assert!(
            misspelled(&merged, &vec_argv).is_none(),
            "{argv:?} must not be intercepted by misspelled"
        );
        let m = merged
            .clone()
            .try_get_matches_from(argv)
            .unwrap_or_else(|e| panic!("{argv:?} must parse cleanly: {e}"));
        assert!(
            commands::product::resolve(&hand, &m).is_none(),
            "{argv:?} must resolve to native CLI command"
        );
        let cli = Cli::from_arg_matches(&m).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        assert!(
            cli.command.is_some(),
            "{argv:?} must match a real subcommand, never fall through to dev"
        );
    }
}

#[test]
fn dev_takes_the_tool_as_a_flag() {
    let cli = Cli::try_parse_from(["hanzo", "dev", "claude"]).expect("parses");
    let Some(Commands::Dev(args)) = cli.command else {
        panic!("expected dev")
    };
    let err = (*args)
        .dev("hanzo dev")
        .err()
        .expect("a tool named as a word is refused")
        .to_string();
    assert!(err.contains("`hanzo dev --claude`"), "got: {err}");

    let cli = Cli::try_parse_from(["hanzo", "dev", "fix the claude bug"]).expect("parses");
    let Some(Commands::Dev(args)) = cli.command else {
        panic!("expected dev")
    };
    assert_eq!(
        (*args).dev("hanzo dev").unwrap().positional.as_deref(),
        Some("fix the claude bug")
    );
}

#[test]
fn auth_owns_the_identity_verbs() {
    Cli::command().debug_assert();
    for line in [
        &["hanzo", "auth", "login"][..],
        &["hanzo", "auth", "logout"],
        &["hanzo", "auth", "whoami"],
        &["hanzo", "auth", "whoami", "--json"],
        &["hanzo", "auth", "list"],
        &["hanzo", "auth", "list", "--json"],
        &["hanzo", "auth", "switch", "admin/z"],
        &["hanzo", "auth", "switch", "carbon-district"],
        &["hanzo", "auth", "switch", "hanzo/james", "--org", "acme"],
        &["hanzo", "auth", "switch", "--clear-org"],
        &["hanzo", "auth", "token"],
        &["hanzo", "auth", "ssh-cert"],
        &[
            "hanzo",
            "auth",
            "ssh-cert",
            "--ttl",
            "4h",
            "--source-address",
            "203.0.113.0/24",
            "--json",
        ],
        &["hanzo", "auth", "git-credential", "get"],
        &["hanzo", "auth", "git-credential", "store"],
        &["hanzo", "auth", "git-credential", "erase"],
        &["hanzo", "auth", "ssh-key", "list"],
    ] {
        assert!(Cli::try_parse_from(line).is_ok(), "{line:?}");
    }
    assert!(
        Cli::try_parse_from(["hanzo", "auth", "switch", "--org", "acme", "--clear-org"]).is_err()
    );
    assert!(Cli::try_parse_from(["hanzo", "auth", "whoami", "--org", "x"]).is_err());
    assert!(Cli::try_parse_from(["hanzo", "auth", "list", "-o", "json"]).is_err());

    let root_cmd = Cli::command();
    let auth_cmd = root_cmd.find_subcommand("auth").expect("auth subcommand");
    for sub in auth_cmd.get_subcommands() {
        assert!(
            sub.get_about()
                .is_some_and(|a| !a.to_string().trim().is_empty()),
            "auth subcommand `{}` must have a non-empty description",
            sub.get_name()
        );
        assert_eq!(
            sub.get_visible_aliases().count(),
            0,
            "`{}` has an alias",
            sub.get_name()
        );
    }
}

#[test]
fn a_word_that_is_no_verb_is_refused_in_one_line_naming_the_verb() {
    let said =
        |group: &str, word: &str| commands::verb::refuse(group, &[word.to_string()]).to_string();
    for (word, verb) in [("show", "whoami"), ("status", "whoami"), ("use", "switch")] {
        let e = said("auth", word);
        assert!(!e.contains('\n'), "{e}");
        assert!(e.contains(&format!("no verb `{word}`")), "{e}");
        assert!(e.contains(&format!("use `{verb}`")), "{e}");
        assert!(
            e.contains("Verbs: login, logout, whoami, list, switch, token"),
            "{e}"
        );
    }
    let e = said("auth", "frobnicate");
    assert!(!e.contains("use `"), "{e}");
    assert!(e.contains("Verbs: login"), "{e}");

    let merged = commands::product::augment(Cli::command());
    for word in ["logout", "whoami", "switch"] {
        let e = misspelled(&merged, &["hanzo".to_string(), word.to_string()])
            .unwrap_or_else(|| panic!("`hanzo {word}` must not start a coding task"));
        assert!(e.contains(&format!("`hanzo auth {word}`")), "{e}");
    }
}

#[test]
fn leading_globals_and_compute_vm_and_link_parse() {
    let merged = commands::product::augment(Cli::command());
    let parse = |line: &str| {
        let argv = std::iter::once("hanzo")
            .chain(line.split(' '))
            .map(String::from)
            .collect();
        merged
            .clone()
            .try_get_matches_from(hoist(&merged, argv))
            .unwrap()
    };
    let path = |m: &clap::ArgMatches| {
        let mut out = Vec::new();
        let mut at = m;
        while let Some((name, sub)) = at.subcommand() {
            out.push(name.to_string());
            at = sub;
        }
        out
    };
    let m = parse("--as admin auth login");
    assert_eq!(path(&m), ["auth", "login"]);
    assert_eq!(
        m.get_one::<String>("org").map(String::as_str),
        Some("admin")
    );
    assert_eq!(path(&parse("--as admin link ls")), ["link", "ls"]);
    let m = parse("--as admin claude status");
    assert!(path(&m).is_empty());

    let cli = Cli::try_parse_from(["hanzo", "compute", "vm", "run", "--cpus", "2", "echo", "hi"])
        .expect("compute vm parses");
    let Some(Commands::Compute {
        command: ComputeCommands::Vm { args },
    }) = cli.command
    else {
        panic!("expected compute vm")
    };
    assert_eq!(args, ["run", "--cpus", "2", "echo", "hi"]);

    for good in [
        ["hanzo", "link"].as_slice(),
        ["hanzo", "link", "--shell", "bash", "--read-only"].as_slice(),
        ["hanzo", "link", "3000"].as_slice(),
        ["hanzo", "link", "127.0.0.1:8080", "--name", "web"].as_slice(),
        ["hanzo", "link", "ssh"].as_slice(),
        ["hanzo", "link", "ssh", "dgx"].as_slice(),
        ["hanzo", "link", "ssh", "--port", "2222"].as_slice(),
        ["hanzo", "link", "git"].as_slice(),
        ["hanzo", "link", "git", "--port", "2222"].as_slice(),
        ["hanzo", "link", "browser"].as_slice(),
        ["hanzo", "link", "browser", "--port", "9998", "--bind", "127.0.0.1"].as_slice(),
        ["hanzo", "link", "status"].as_slice(),
        ["hanzo", "link", "status", "--json"].as_slice(),
        ["hanzo", "link", "ls"].as_slice(),
        ["hanzo", "link", "ls", "--json"].as_slice(),
        ["hanzo", "link", "rm", "engine"].as_slice(),
        ["hanzo", "link", "grant", "/home/me/site"].as_slice(),
        ["hanzo", "link", "revoke", "site"].as_slice(),
        ["hanzo", "link", "folders"].as_slice(),
    ] {
        assert!(Cli::try_parse_from(good).is_ok(), "{good:?}");
    }
    for bad in [
        ["hanzo", "compute", "link"].as_slice(),
        ["hanzo", "compute", "link", "status"].as_slice(),
        ["hanzo", "compute", "devices"].as_slice(),
        ["hanzo", "compute", "devices", "link"].as_slice(),
        ["hanzo", "link", "ssh", "--port", "2222", "--install"].as_slice(),
        ["hanzo", "link", "git", "--port", "2222", "--install"].as_slice(),
        ["hanzo", "link", "host", "engine", "127.0.0.1:1235"].as_slice(),
        ["hanzo", "link", "dial", "k8s.hanzo", "26443"].as_slice(),
        ["hanzo", "link", "--contribute"].as_slice(),
        ["hanzo", "link", "--stake", "1000"].as_slice(),
        ["hanzo", "link", "0"].as_slice(),
    ] {
        assert!(Cli::try_parse_from(bad).is_err(), "{bad:?} should fail");
    }
}

#[test]
fn broken_pipe_detection() {
    assert!(is_broken_pipe(
        &"failed printing to stdout: Broken pipe (os error 32)".to_string()
    ));
    assert!(is_broken_pipe(
        &"failed printing to stderr: Broken pipe (os error 32)".to_string()
    ));
    assert!(!is_broken_pipe(&"index out of bounds".to_string()));
}

#[test]
fn model_subcommands_parse_cleanly() {
    use hanzo_gen::learning::cli::WeightsSubcommand;

    for argv in [
        [
            "hanzo",
            "model",
            "train",
            "--checkpoint",
            "zen7_10k",
            "--steps",
            "100",
        ]
        .as_slice(),
        [
            "hanzo",
            "model",
            "distill",
            "--teacher",
            "zen7",
            "--student",
            "zen7-mini",
        ]
        .as_slice(),
        ["hanzo", "model", "edit", "schema"].as_slice(),
        ["hanzo", "model", "learn", "status", "--json"].as_slice(),
        ["hanzo", "model", "weights", "status"].as_slice(),
        ["hanzo", "model", "serve", "zen7"].as_slice(),
        ["hanzo", "model", "list", "--json"].as_slice(),
        ["hanzo", "model", "pull", "zenlm/zen-nano-0.6b"].as_slice(),
        ["hanzo", "model", "inspect", "zen7", "--json"].as_slice(),
    ] {
        assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?}");
    }

    assert!(matches!(
        Cli::try_parse_from(["hanzo", "model", "weights", "status"])
            .unwrap()
            .command,
        Some(Commands::Model {
            command: ModelCommands::Weights {
                command: WeightsSubcommand::Status { .. }
            }
        })
    ));
    assert!(matches!(
        Cli::try_parse_from([
            "hanzo",
            "model",
            "weights",
            "promote",
            "--rev",
            "rev-0001-abcd1234",
            "--activate",
            "--engine-url",
            "http://127.0.0.1:1234",
            "--force",
        ])
        .unwrap()
        .command,
        Some(Commands::Model {
            command: ModelCommands::Weights {
                command: WeightsSubcommand::Promote {
                    activate: true,
                    force: true,
                    ..
                }
            }
        })
    ));
}

#[tokio::test]
async fn weights_cli_shows_pending_status_and_blocks_promote_when_compiler_unavailable() {
    use hanzo_gen::learning::cli::{execute, WeightsSubcommand};

    let tmp = tempfile::tempdir().unwrap();
    execute(
        tmp.path(),
        WeightsSubcommand::Learn {
            fact: "Use Zen 7 real compiler artifacts only".to_string(),
            agent: None,
            scope: None,
            json: false,
        },
    )
    .await
    .unwrap();

    let compile_out = execute(
        tmp.path(),
        WeightsSubcommand::Compile {
            compiler_bin: Some("/nonexistent/zen7_semantic_compiler".to_string()),
            engine_url: None,
            agent: None,
            scope: None,
            json: false,
        },
    )
    .await
    .unwrap();
    assert!(compile_out.contains("PENDING"), "{compile_out}");
    assert!(
        compile_out.contains("compiler_unavailable"),
        "{compile_out}"
    );

    let promote_err = execute(
        tmp.path(),
        WeightsSubcommand::Promote {
            rev: None,
            activate: true,
            engine_url: None,
            force: true,
            agent: None,
            scope: None,
            json: false,
        },
    )
    .await
    .expect_err("Pending revision MUST fail closed on promote");
    assert!(format!("{promote_err:#}").contains("pending/uncompiled"));
}

#[test]
fn upgrade_is_a_top_level_command() {
    for tools in [&[][..], &["hanzo"], &["mcp", "zt", "claude"]] {
        let line = ["hanzo", "upgrade"]
            .into_iter()
            .chain(tools.iter().copied());
        match Cli::try_parse_from(line).unwrap().command {
            Some(Commands::Upgrade { tools: got, .. }) => assert_eq!(got, tools),
            _ => panic!("not the upgrade command: {tools:?}"),
        }
    }
    match Cli::try_parse_from([
        "hanzo",
        "upgrade",
        "--check",
        "--release-url",
        "https://hanzo.sh/releases",
        "--force",
        "--allow-downgrade",
        "hanzo",
    ])
    .unwrap()
    .command
    {
        Some(Commands::Upgrade {
            tools,
            check,
            release_url,
            force,
            allow_downgrade,
        }) => {
            assert_eq!(tools, vec!["hanzo"]);
            assert!(check);
            assert_eq!(release_url.as_deref(), Some("https://hanzo.sh/releases"));
            assert!(force);
            assert!(allow_downgrade);
        }
        _ => panic!("not the upgrade command with flags"),
    }
    let command = Cli::try_parse_from(["hanzo", "upgrade"])
        .unwrap()
        .command
        .unwrap();
    assert_eq!(telemetry::label(&command), "upgrade");
    let argv: Vec<String> = ["hanzo", "cloud", "upgrade", "mcp"]
        .map(String::from)
        .into();
    let e = misspelled(&Cli::command(), &argv).unwrap();
    assert!(e.contains("did you mean `hanzo upgrade`?"), "{e}");
}

#[test]
fn pr_and_issue_commands_parse_cleanly() {
    for argv in [
        ["hanzo", "pr", "list", "--state", "open", "--json"].as_slice(),
        ["hanzo", "pr", "get", "4", "--repo", "cli"].as_slice(),
        [
            "hanzo", "pr", "open", "--title", "Add PR CLI", "--head", "feat/pr", "--base", "main",
        ]
        .as_slice(),
        [
            "hanzo", "pr", "update", "4", "--title", "Updated", "--state", "closed",
        ]
        .as_slice(),
        ["hanzo", "pr", "close", "4"].as_slice(),
        ["hanzo", "pr", "reopen", "4"].as_slice(),
        ["hanzo", "pr", "merge", "4"].as_slice(),
        ["hanzo", "pr", "diff", "4"].as_slice(),
        ["hanzo", "pr", "comment", "4", "--body", "LGTM"].as_slice(),
        ["hanzo", "pr", "comments", "4"].as_slice(),
        [
            "hanzo", "pr", "review", "4", "--state", "approved", "--body", "Ship it",
        ]
        .as_slice(),
        ["hanzo", "pr", "reviews", "4"].as_slice(),
        [
            "hanzo",
            "pr",
            "ref",
            "delete",
            "refs/heads/feat/old",
            "--repo",
            "cli",
        ]
        .as_slice(),
        ["hanzo", "issue", "list", "--state", "open", "--label", "bug"].as_slice(),
        ["hanzo", "issue", "get", "1"].as_slice(),
        [
            "hanzo", "issue", "open", "--title", "Bug", "--body", "Repro", "--label", "bug",
            "--label", "cli",
        ]
        .as_slice(),
        [
            "hanzo", "issue", "update", "1", "--state", "closed", "--label", "resolved",
        ]
        .as_slice(),
        ["hanzo", "issue", "close", "1"].as_slice(),
        ["hanzo", "issue", "reopen", "1"].as_slice(),
        ["hanzo", "issue", "comment", "1", "--body", "Fixed"].as_slice(),
        ["hanzo", "issue", "comments", "1"].as_slice(),
    ] {
        let cli = Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("{argv:?} must parse: {e}"));
        let cmd = cli.command.expect("subcommand");
        let expected_label = argv[1];
        assert_eq!(telemetry::label(&cmd), expected_label);
    }
}
