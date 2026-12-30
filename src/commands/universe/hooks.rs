//! `hanzo universe hooks` — pure-Rust git hook installer (replaces `scripts/install-hooks.sh`).
//!
//! Writes minimal POSIX stubs that delegate 100% of logic to the native Rust
//! `hanzo` binary (`exec hanzo universe guard --staged` and
//! `exec hanzo universe guard --pre-push "$@"`).

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const PRE_COMMIT_STUB: &str = "\
#!/bin/sh
# Managed by `hanzo universe hooks` — pure-Rust security & invariant guard.
exec hanzo universe guard --staged
";

pub const PRE_PUSH_STUB: &str = "\
#!/bin/sh
# Managed by `hanzo universe hooks` — ZT-only Factory pre-push guard & audit log.
exec hanzo universe guard --pre-push \"$1\" \"$2\"
";

#[derive(Args, Debug, Clone)]
pub struct HooksArgs {
    /// Repository root directory (defaults to current working directory)
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
    /// Check whether hooks are installed and up to date without writing
    #[arg(long)]
    pub check: bool,
    /// Emit structured JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HooksReport {
    pub hooks_dir: String,
    pub pre_commit: String,
    pub pre_push: String,
    pub installed: bool,
}

pub fn run(args: HooksArgs) -> Result<()> {
    let hooks_dir = resolve_hooks_dir(&args.root)?;
    let pre_commit_path = hooks_dir.join("pre-commit");
    let pre_push_path = hooks_dir.join("pre-push");

    if args.check {
        let pc_ok = std::fs::read_to_string(&pre_commit_path)
            .is_ok_and(|s| s.contains("hanzo universe guard --staged"));
        let pp_ok = std::fs::read_to_string(&pre_push_path)
            .is_ok_and(|s| s.contains("hanzo universe guard --pre-push"));
        let report = HooksReport {
            hooks_dir: hooks_dir.display().to_string(),
            pre_commit: pre_commit_path.display().to_string(),
            pre_push: pre_push_path.display().to_string(),
            installed: pc_ok && pp_ok,
        };
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if report.installed {
            println!("hooks ok: {}", report.hooks_dir);
        } else {
            println!("hooks missing or outdated in {}", report.hooks_dir);
        }
        if !report.installed {
            bail!("git hooks not installed — run `hanzo universe hooks`");
        }
        return Ok(());
    }

    std::fs::create_dir_all(&hooks_dir)
        .with_context(|| format!("creating {}", hooks_dir.display()))?;
    write_executable(&pre_commit_path, PRE_COMMIT_STUB)?;
    write_executable(&pre_push_path, PRE_PUSH_STUB)?;

    let report = HooksReport {
        hooks_dir: hooks_dir.display().to_string(),
        pre_commit: pre_commit_path.display().to_string(),
        pre_push: pre_push_path.display().to_string(),
        installed: true,
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "installed: pre-commit (hanzo universe guard --staged), pre-push (hanzo universe guard --pre-push) in {}",
            report.hooks_dir
        );
    }
    Ok(())
}

fn resolve_hooks_dir(root: &Path) -> Result<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--git-dir"])
        .output()
        .context("running git rev-parse --git-dir")?;
    if !out.status.success() {
        bail!("not a git repository at {}", root.display());
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = PathBuf::from(&raw);
    let git_dir = if p.is_absolute() { p } else { root.join(p) };
    Ok(git_dir.join("hooks"))
}

fn write_executable(path: &Path, content: &str) -> Result<()> {
    std::fs::write(path, content).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("chmod +x {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_and_checks_minimal_rust_delegating_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let status = Command::new("git")
            .arg("init")
            .arg(dir.path())
            .status()
            .unwrap();
        assert!(status.success());

        run(HooksArgs {
            root: dir.path().to_path_buf(),
            check: false,
            json: false,
        })
        .unwrap();

        let pc = std::fs::read_to_string(dir.path().join(".git/hooks/pre-commit")).unwrap();
        let pp = std::fs::read_to_string(dir.path().join(".git/hooks/pre-push")).unwrap();
        assert!(pc.contains("exec hanzo universe guard --staged"));
        assert!(pp.contains("exec hanzo universe guard --pre-push"));

        run(HooksArgs {
            root: dir.path().to_path_buf(),
            check: true,
            json: false,
        })
        .unwrap();
    }
}
