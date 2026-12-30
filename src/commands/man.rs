//! The root man page — what `hanzo --help` prints.
//!
//! Renders strictly the 39 canonical top-level commands read directly off the
//! Clap parser: 20 canonical nouns, 13 universal lifecycle verbs, and 5 onboarding
//! & connection verbs (`login`, `init`, `link`, `contribute`, `doctor`) plus `upgrade`. Generated
//! cloud products live cleanly beneath `hanzo cloud <product>`.

use colored::Colorize;

pub const CANONICAL_NOUNS: &[&str] = &[
    "dev", "console", "factory", "git", "pr", "issue", "ci", "cd", "science", "zoo", "model",
    "data", "memory", "agent", "compute", "gpu", "cloud", "universe", "auth", "config",
];

pub const LIFECYCLE_VERBS: &[&str] = &[
    "up", "down", "build", "test", "serve", "run", "ps", "logs", "watch", "stop", "resume",
    "retry", "inspect",
];

pub const ONBOARDING_VERBS: &[&str] = &["login", "init", "link", "contribute", "upgrade", "doctor"];

fn b(s: &str) -> String {
    s.bold().to_string()
}

fn entry(out: &mut String, name: &str, about: &str) {
    out.push_str(&format!("     {}\n", b(name)));
    let mut line = String::from("       ");
    for w in about.split_whitespace() {
        if line.len() + w.len() + 1 > 78 {
            out.push_str(line.trim_end());
            out.push('\n');
            line = String::from("       ");
        }
        line.push_str(w);
        line.push(' ');
    }
    let tail = line.trim_end();
    if !tail.is_empty() {
        out.push_str(tail);
        if !tail.ends_with('.') && !tail.ends_with('\u{2026}') {
            out.push('.');
        }
        out.push('\n');
    }
    out.push('\n');
}

fn about_of(cmd: &clap::Command, name: &str) -> String {
    cmd.find_subcommand(name)
        .and_then(|s| s.get_about().map(ToString::to_string))
        .unwrap_or_default()
}

/// Render the consolidated root man page for the 39 canonical top-level commands.
pub fn page(cmd: &clap::Command) -> String {
    let mut cmd = cmd.clone();
    cmd.build();
    let cmd = &cmd;

    let mut o = String::with_capacity(8 * 1024);

    o.push_str(&format!("{}\n", b("NAME")));
    o.push_str(
        "    hanzo - unified pure-Rust CLI for Hanzo AI, Science, Models, Compute, and Cloud\n\n",
    );

    o.push_str(&format!("{}\n", b("SYNOPSIS")));
    o.push_str(&format!(
        "    {} {} | {} [{}] [--config=FILE] [--as=ORG] [--verbose] [--version]\n",
        b("hanzo"),
        "NOUN".underline(),
        "VERB".underline(),
        "FLAGS".underline()
    ));
    o.push_str(&format!(
        "    {} [{}] [{}] [-- PASSTHROUGH...]\n\n",
        b("hanzo"),
        "FLAGS".underline(),
        "TASK".underline()
    ));

    o.push_str(&format!("{}\n", b("DESCRIPTION")));
    o.push_str(
        "    The hanzo CLI consolidates development, research, model weights, datasets,\n\
         \x20   HMEM memory banks, agents, compute fleets, and cloud products into one\n\
         \x20   orthogonal pure-Rust grammar: 20 canonical nouns, 13 lifecycle verbs, and\n\
         \x20   6 onboarding/connection/upgrade verbs.\n\n\
         \x20   `hanzo` on its own starts an AI coding session (`hanzo dev` is the same).\n\
         \x20   Sign in with `hanzo login` (or `hanzo auth login`); stream live events with\n\
         \x20   `hanzo watch`; inspect cloud products under `hanzo cloud`.\n\n",
    );

    o.push_str(&format!("{}\n", b("GLOBAL FLAGS")));
    for (f, d) in [
        (
            "--config=FILE",
            "Use a custom CLI config file for this invocation.",
        ),
        (
            "--as=ORG",
            "Act as this org, as your identity in it when you hold one.",
        ),
        (
            "--verbose, -v",
            "Increase logging verbosity (repeat for more).",
        ),
        ("--version, -V", "Print the CLI version."),
        (
            "--help, -h",
            "Display this page, or a subcommand's detailed help.",
        ),
    ] {
        o.push_str(&format!("     {}\n        {}\n\n", b(f), d));
    }

    o.push_str(&format!("{}\n", b("NOUNS (20)")));
    for &name in CANONICAL_NOUNS {
        entry(&mut o, name, &about_of(cmd, name));
    }

    o.push_str(&format!("{}\n", b("LIFECYCLE VERBS (13)")));
    for &name in LIFECYCLE_VERBS {
        entry(&mut o, name, &about_of(cmd, name));
    }

    o.push_str(&format!("{}\n", b("ONBOARDING VERBS (6)")));
    for &name in ONBOARDING_VERBS {
        entry(&mut o, name, &about_of(cmd, name));
    }

    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_page_names_every_global_flag() {
        let cmd = crate::Cli::command();
        let page = super::page(&cmd);
        let flags = page
            .split("GLOBAL FLAGS")
            .nth(1)
            .and_then(|rest| rest.split("NOUNS").next())
            .expect("the page has a GLOBAL FLAGS section");
        for arg in cmd.get_arguments().filter(|a| a.is_global_set()) {
            let long = format!(
                "--{}",
                arg.get_long().expect("a global flag has a long name")
            );
            assert!(
                flags.contains(&long),
                "`{long}` is global and the page never names it"
            );
        }
    }

    #[test]
    fn the_page_names_every_command_and_only_real_ones() {
        let hand = crate::Cli::command();
        let merged = crate::commands::product::augment(crate::Cli::command());
        let expected: Vec<&str> = CANONICAL_NOUNS
            .iter()
            .chain(LIFECYCLE_VERBS.iter())
            .chain(ONBOARDING_VERBS.iter())
            .copied()
            .collect();
        assert_eq!(expected.len(), 39);

        let expected_set: std::collections::BTreeSet<&str> = expected.iter().copied().collect();
        let actual_set: std::collections::BTreeSet<&str> = merged
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        assert_eq!(actual_set, expected_set);
        assert_eq!(merged.get_subcommands().count(), 39);

        for name in &expected {
            let sub = hand.find_subcommand(name).expect("command exists");
            assert!(
                sub.get_about()
                    .is_some_and(|a| !a.to_string().trim().is_empty()),
                "`hanzo {name}` is missing about text"
            );
        }

        let rendered = super::page(&hand);
        let prose = rendered
            .split("GLOBAL FLAGS")
            .next()
            .expect("the page opens with prose");
        for quoted in prose.split('`').skip(1).step_by(2) {
            let mut words = quoted.split_whitespace();
            if words.next() != Some("hanzo") {
                continue;
            }
            let mut at = None;
            for w in words {
                if w.starts_with('-') || w.starts_with('"') {
                    break;
                }
                at = match at {
                    None => merged.find_subcommand(w),
                    Some(c) => clap::Command::find_subcommand(c, w),
                };
                assert!(
                    at.is_some(),
                    "the page's prose names `{quoted}`, which the parser does not accept"
                );
            }
        }
    }

    #[test]
    fn hanzo_link_is_the_only_link_command() {
        let hand = crate::Cli::command();
        assert!(
            hand.find_subcommand("link").is_some(),
            "top-level `hanzo link` must be present"
        );
        let compute = hand
            .find_subcommand("compute")
            .expect("`hanzo compute` must be present");
        assert!(
            compute.find_subcommand("link").is_none(),
            "nested `hanzo compute link` must not exist"
        );
        assert!(
            compute.find_subcommand("devices").is_none(),
            "`hanzo compute devices` must be deleted"
        );
        let machines = compute
            .find_subcommand("machines")
            .expect("`hanzo compute machines` must be present");
        assert!(
            machines.find_subcommand("link").is_none(),
            "`hanzo compute machines link` must not exist"
        );
    }
}
