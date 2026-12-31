//! The one-line refusal for a verb a group does not have.
//!
//! `hanzo auth`, `hanzo science` and `hanzo-mcp` say the same thing in the same
//! words: no such verb, the verb to use when the word is a spelling another surface
//! or an older release used for it, and every verb the group has. The valid verbs are
//! read from the command tree, so the list cannot disagree with what parses.

use anyhow::anyhow;
use clap::CommandFactory;

/// `(group, word, verb)`: a word that names an operation the group spells differently.
const MEANT: &[(&str, &str, &str)] = &[
    ("auth", "show", "whoami"),
    ("auth", "status", "whoami"),
    ("auth", "me", "whoami"),
    ("auth", "use", "switch"),
    ("auth", "ls", "list"),
    ("science", "start", "run"),
    ("science", "study", "studies"),
    ("science", "program", "programs"),
    ("science", "hypothesis", "hypotheses"),
    ("science", "list", "runs"),
    ("science", "ls", "runs"),
    ("science", "get", "status"),
    ("science", "show", "status"),
    ("science", "queue", "jobs"),
    ("science", "job", "jobs"),
    ("science", "machine", "machines"),
    ("science", "workers", "machines"),
    ("science", "create", "run"),
    ("science", "new", "run"),
    ("memory", "ls", "list"),
    ("memory", "compile", "build"),
    ("memory", "train", "build"),
    ("memory", "upload", "publish"),
    ("memory", "purchase", "buy"),
    ("memory", "load", "mount"),
    ("memory", "unload", "unmount"),
    ("memory", "revenue", "earnings"),
];

/// One line: the word is no verb; the verb to use when it names one; every verb the group has.
pub fn refuse(group: &str, words: &[String]) -> anyhow::Error {
    let word = words.first().map(String::as_str).unwrap_or_default();
    let tree = crate::commands::product::augment(crate::Cli::command());
    let verbs: Vec<String> = tree
        .find_subcommand(group)
        .map(|g| {
            g.get_subcommands()
                .filter(|c| !c.is_hide_set() && c.get_name() != "help")
                .map(|c| c.get_name().to_string())
                .collect()
        })
        .unwrap_or_default();
    let meant = MEANT
        .iter()
        .find(|(g, w, _)| *g == group && *w == word)
        .map(|(_, _, v)| format!("; use `{v}`"))
        .unwrap_or_default();
    anyhow!("hanzo {group}: no verb `{word}`{meant}. Verbs: {}", verbs.join(", "))
}

/// The path of a command that lives under a canonical noun.
pub fn moved(word: &str) -> Option<&'static str> {
    match word {
        "logout" => Some("auth logout"),
        "whoami" => Some("auth whoami"),
        "switch" => Some("auth switch"),
        "devices" => Some("compute devices"),
        "vm" => Some("compute vm"),
        "eval" => Some("science eval"),
        "learn" => Some("model learn"),
        "weights" => Some("model weights"),
        _ => None,
    }
}
