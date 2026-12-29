//! `hanzo daemon` — direct client for the per-machine Rust `hanzod` daemon
//! (HIP-1330), the exact same backend Hanzo Desktop uses for local Dev sessions,
//! SQLite state, checkpoints, local AI catalog, and cloud relay.
//!
//! Speaks native ZAP-HTTP over `<data>/hanzo/hanzod.zap.sock` on Unix (loopback
//! HTTP on `127.0.0.1:3690` on Windows) and auto-starts `~/.hanzo/bin/hanzod`
//! when it is not already listening.

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand};
use colored::*;
#[cfg(not(unix))]
use hanzo_client::{Http, Request, Transport};
use hanzo_client::{Method, Reply};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use crate::commands::product::envelope_error;
use crate::commands::{genesis, host, machines, network, participation};
use crate::config::Config;
use crate::iam::{paths::DEFAULT_BRAND, store};

/// Canonical systemd service name and path for the hardened `hanzod` daemon on Linux.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const SYSTEMD_SERVICE_NAME: &str = "hanzo.service";
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/hanzo.service";
/// Dedicated unprivileged system user/group for `hanzod` on Linux.
pub const DAEMON_SYSTEM_USER: &str = "hanzo";
pub const DAEMON_SYSTEM_GROUP: &str = "hanzo";
pub const DAEMON_SYSTEM_UID: u32 = 65500;
pub const DAEMON_SYSTEM_GID: u32 = 65500;
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub const DAEMON_SYSTEM_SHELL: &str = "/usr/sbin/nologin";
pub const DAEMON_STATE_DIR: &str = "/var/lib/hanzo";
pub const DAEMON_RUN_DIR: &str = "/run/hanzo";
pub const DEFAULT_SYSTEM_HANZOD_BIN: &str = "/usr/local/bin/hanzod";

#[derive(Args, Clone)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub command: Option<DaemonCommand>,
}

#[derive(Subcommand, Clone)]
pub enum DaemonCommand {
    /// Show `hanzod` version, native Rust Dev runtime health, routes, and catalog
    Status {
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage Rust-native Dev sessions persisted in `hanzod`'s SQLite store
    Sessions {
        #[command(subcommand)]
        command: Option<SessionCommand>,
    },
    /// Run a coding turn through `hanzod`'s Rust-native Dev runtime (same backend as Hanzo Desktop)
    Dev {
        /// Prompt / task to execute
        prompt: Vec<String>,
        /// Resume an existing `hanzod` session id instead of creating a new one
        #[arg(long, value_name = "SESSION_ID")]
        session: Option<String>,
        /// Workspace root for file/exec/git tools (defaults to current directory)
        #[arg(long, value_name = "DIR")]
        workspace: Option<PathBuf>,
        /// Model to use (e.g. `enso-auto`, `enso-ultra`, `enso-flash`, `zen5-coder`, or a `local:*` model)
        #[arg(long)]
        model: Option<String>,
        /// Reasoning effort: auto | off (none) | minimal | low | medium | high | xhigh | max
        #[arg(
            long,
            visible_alias = "reasoning-effort",
            value_parser = hanzo_gen::reasoning::parse_cli_effort
        )]
        effort: Option<hanzo_gen::ReasoningEffort>,
        /// Optional label when creating a new session
        #[arg(long)]
        label: Option<String>,
        /// Emit raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Drive `hanzod`'s local computer-control route (read and act ops)
    Computer {
        /// Action to run (default: info), e.g. screenshot, list_windows, click
        #[arg(value_name = "ACTION")]
        action: Option<String>,
        /// JSON object of action arguments, e.g. '{"x":100,"y":200}'
        #[arg(long, value_name = "JSON")]
        data: Option<String>,
        /// Action argument as key=value (repeatable; values parse as JSON when possible)
        #[arg(long = "arg", value_name = "KEY=VALUE")]
        args: Vec<String>,
        /// Approve an act op (sends `{"approval": true}` with the request)
        #[arg(long)]
        approve: bool,
        /// Emit the raw JSON body on one line
        #[arg(long)]
        json: bool,
    },
    /// Install (or render) a hardened Linux systemd unit for `hanzod`
    Install {
        /// Fall back to a user-level systemd unit (~/.config/systemd/user/hanzo.service)
        /// instead of the hardened system unit (/etc/systemd/system/hanzo.service)
        #[arg(long)]
        user: bool,
        /// Explicit path to the `hanzod` binary (defaults to /usr/local/bin/hanzod in system mode)
        #[arg(long, value_name = "PATH")]
        bin: Option<PathBuf>,
        /// Print the generated systemd unit file without writing it or modifying system state
        #[arg(long)]
        print: bool,
        /// Write the unit file without running `systemctl`
        #[arg(long)]
        no_enable: bool,
    },
}

#[derive(Subcommand, Clone)]
pub enum SessionCommand {
    /// List local `hanzod` Dev sessions
    List {
        #[arg(long)]
        json: bool,
    },
    /// Create a new local `hanzod` Dev session
    New {
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show session details, messages, and checkpoints
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Delete a local `hanzod` Dev session
    #[command(alias = "delete")]
    Rm { id: String },
}

pub async fn run(cfg: &mut Config, args: DaemonArgs) -> Result<()> {
    match args
        .command
        .unwrap_or(DaemonCommand::Status { json: false })
    {
        DaemonCommand::Status { json } => status(cfg, json).await,
        DaemonCommand::Sessions { command } => {
            match command.unwrap_or(SessionCommand::List { json: false }) {
                SessionCommand::List { json } => list_sessions(cfg, json).await,
                SessionCommand::New {
                    label,
                    workspace,
                    model,
                    json,
                } => create_session(cfg, label, workspace, model, json).await,
                SessionCommand::Show { id, json } => show_session(cfg, &id, json).await,
                SessionCommand::Rm { id } => delete_session(cfg, &id).await,
            }
        }
        DaemonCommand::Dev {
            prompt,
            session,
            workspace,
            model,
            effort,
            label,
            json,
        } => {
            let text = prompt.join(" ").trim().to_string();
            let effective_effort = effort.or_else(|| {
                cfg.code
                    .effort
                    .as_deref()
                    .and_then(hanzo_gen::ReasoningEffort::parse)
            });
            if text.is_empty() {
                return run_interactive(cfg, session, workspace, model, effective_effort).await;
            }
            run_turn(
                cfg,
                &text,
                session,
                workspace,
                model,
                effective_effort,
                label,
                json,
            )
            .await
        }
        DaemonCommand::Computer {
            action,
            data,
            args,
            approve,
            json,
        } => computer(cfg, action, data, &args, approve, json).await,
        DaemonCommand::Install {
            user,
            bin,
            print,
            no_enable,
        } => install_daemon(user, bin, print, no_enable),
    }
}

fn is_interactive_exit(line: &str) -> bool {
    matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "/exit" | "/quit" | ":q" | "exit" | "quit"
    )
}

/// Interactive multi-turn coding session backed by the machine's single `hanzod`.
/// Creates one session (or resumes `session_id`) and sends every follow-up turn
/// to the same `hanzod` session until EOF or `/exit`.
pub async fn run_interactive(
    cfg: &mut Config,
    session_id: Option<String>,
    workspace: Option<PathBuf>,
    model: Option<String>,
    effort: Option<hanzo_gen::ReasoningEffort>,
) -> Result<()> {
    use std::io::{BufRead, IsTerminal, Write};

    let normalized_model = model.map(|m| hanzo_gen::enso::normalize_enso_model(&m).to_string());
    let token = bearer(cfg).await?;
    let ws = resolve_workspace(workspace)?;
    let sid = match session_id {
        Some(id) => id,
        None => {
            let body = create_session_body(None, &ws, normalized_model.as_deref());
            let reply = call(&Method::POST, "/v1/dev/sessions", &token, Some(body)).await?;
            let val = expect_ok(reply, "create hanzod dev session")?;
            val.get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| anyhow!("hanzod returned a session without an id"))?
        }
    };

    let model_suffix = normalized_model
        .as_deref()
        .filter(|m| !m.trim().is_empty())
        .map(|m| format!(" · {}", hanzo_gen::enso::format_model_id(m)))
        .unwrap_or_default();
    eprintln!(
        "{} interactive session {}{} · {} (type /exit to quit)",
        "hanzo".cyan().bold(),
        sid.dimmed(),
        model_suffix,
        ws.dimmed()
    );

    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    let mut reader = stdin.lock();
    let mut line = String::new();
    loop {
        if is_tty {
            eprint!("{} ", "hanzo>".cyan().bold());
            let _ = std::io::stderr().flush();
        }
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let prompt = line.trim();
        if prompt.is_empty() {
            continue;
        }
        if is_interactive_exit(prompt) {
            break;
        }
        run_turn(
            cfg,
            prompt,
            Some(sid.clone()),
            None,
            normalized_model.clone(),
            effort,
            None,
            false,
        )
        .await?;
    }
    Ok(())
}

/// True when the local machine's `hanzod` daemon is already reachable on `/v1/dev/health`.
pub(crate) async fn is_available() -> bool {
    probe_dev_health().await.is_some()
}

/// Entry point shared with `hanzo dev --daemon <prompt>`.
#[allow(clippy::too_many_arguments)]
pub async fn run_turn(
    cfg: &mut Config,
    prompt: &str,
    session_id: Option<String>,
    workspace: Option<PathBuf>,
    model: Option<String>,
    effort: Option<hanzo_gen::ReasoningEffort>,
    label: Option<String>,
    as_json: bool,
) -> Result<()> {
    let model = model.map(|m| hanzo_gen::enso::normalize_enso_model(&m).to_string());
    let token = bearer(cfg).await?;
    let sid = match session_id {
        Some(id) => id,
        None => {
            let ws = resolve_workspace(workspace)?;
            let body = create_session_body(label, &ws, model.as_deref());
            let reply = call(&Method::POST, "/v1/dev/sessions", &token, Some(body)).await?;
            let val = expect_ok(reply, "create hanzod dev session")?;
            val.get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| anyhow!("hanzod returned a session without an id"))?
        }
    };

    let mut req_body = json!({ "prompt": prompt });
    if let Some(m) = model.as_deref().filter(|s| !s.trim().is_empty()) {
        req_body["model"] = json!(m);
    }
    if let Some(eff) = effort {
        req_body["effort"] = json!(eff.cloud_wire());
    }

    let path = format!("/v1/dev/sessions/{sid}/turns");
    let reply = call(&Method::POST, &path, &token, Some(req_body)).await?;
    let val = expect_ok(reply, "run hanzod dev turn")?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }

    let turn_id = val.get("turn_id").and_then(Value::as_u64).unwrap_or(0);
    let outcome = val
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let model_suffix = val
        .get("model")
        .and_then(Value::as_str)
        .or(model.as_deref())
        .filter(|m| !m.trim().is_empty())
        .map(|m| format!(" · {}", hanzo_gen::enso::format_model_id(m)))
        .unwrap_or_default();
    eprintln!(
        "{} session {}{} · turn {} · {}",
        "hanzod".cyan().bold(),
        sid.dimmed(),
        model_suffix,
        turn_id,
        outcome
    );

    if let Some(actions) = val.get("actions").and_then(Value::as_array) {
        for a in actions {
            let kind = a.get("kind").and_then(Value::as_str).unwrap_or("action");
            let summary = a.get("summary").and_then(Value::as_str).unwrap_or("");
            let failed = a.get("failed").and_then(Value::as_bool).unwrap_or(false);
            let mark = if failed { "✗".red() } else { "·".dimmed() };
            eprintln!("  {mark} {} {}", kind.dimmed(), summary);
        }
    }

    if let Some(text) = val.get("text").and_then(Value::as_str) {
        println!("{text}");
    } else if let Some(emitted) = val.get("emitted").and_then(Value::as_array) {
        for item in emitted {
            if let Some(s) = item.as_str() {
                println!("{s}");
            }
        }
    }
    Ok(())
}

/// The id `discover`, `join` and `prove` give this machine: its ML-DSA-65 key's,
/// else the Ed25519 key's on a machine that only has that one. Creates no key.
fn read_existing_node_id() -> Option<String> {
    let mldsa = machines::host::machine_mldsa65_key_path()
        .ok()
        .filter(|p| p.is_file());
    if let Some(path) = mldsa {
        return machines::host::load_or_create_mldsa65_keypair(&path)
            .ok()
            .map(|kp| kp.node_id());
    }
    let key_path = crate::paths::existing_machine_key_path()?;
    let pkcs8 = std::fs::read(&key_path).ok()?;
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).ok()?;
    Some(machines::host::node_id(&kp))
}

fn read_local_participation() -> Option<participation::ParticipationRecord> {
    let path = crate::paths::resolve_existing_node_file("participation.json");
    if !path.is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_local_contribution() -> Option<genesis::ContributionPolicy> {
    let path = crate::paths::resolve_existing_node_file("contribution.json");
    if !path.is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_local_prover_summary() -> (usize, usize, Option<String>) {
    let receipts_file = crate::paths::resolve_existing_node_file("receipts.jsonl");
    let mut receipts: Vec<participation::ComputeReceipt> = Vec::new();
    if receipts_file.is_file() {
        if let Ok(raw) = std::fs::read_to_string(&receipts_file) {
            for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(r) = serde_json::from_str::<participation::ComputeReceipt>(line) {
                    receipts.push(r);
                }
            }
        }
    }
    let ledger_file = crate::paths::resolve_existing_node_file("receipt-nonces.json");
    let verified_nonces = if ledger_file.is_file() {
        std::fs::read_to_string(&ledger_file)
            .ok()
            .and_then(|s| serde_json::from_str::<std::collections::HashSet<String>>(&s).ok())
            .map(|set| set.len())
            .unwrap_or(0)
    } else {
        0
    };
    let latest_id = receipts.last().map(|r| r.receipt_id.clone());
    (receipts.len(), verified_nonces, latest_id)
}

fn build_roles_summary(
    daemon_running: bool,
    pid: Option<i32>,
    daemon_version: Option<&str>,
    info: Option<&Value>,
    chain: Option<&Value>,
) -> Value {
    let joined = read_local_participation();
    let contrib = read_local_contribution();
    let (total_receipts, verified_nonces, latest_receipt_id) = read_local_prover_summary();

    let compute_mining = info
        .and_then(|v| v.pointer("/sync/compute_mining"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let compute_registered = info
        .and_then(|v| v.pointer("/sync/compute_registered"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let contrib_enabled = contrib.as_ref().is_some_and(|p| p.enabled);
    let consent_granted = contrib.as_ref().is_some_and(|p| p.consent_granted);
    let execution_classes: Vec<String> = contrib
        .as_ref()
        .map(|p| p.execution_classes.clone())
        .or_else(|| joined.as_ref().map(|j| j.execution_classes.clone()))
        .unwrap_or_default();

    let chain_enabled = chain
        .and_then(|c| c.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let chain_running = chain
        .and_then(|c| c.get("running"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let chain_network = chain
        .and_then(|c| c.get("network"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let chain_version = chain
        .and_then(|c| c.get("version"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    json!({
        "node_operator": {
            "active": daemon_running,
            "daemon_running": daemon_running,
            "daemon_pid": pid,
            "daemon_version": daemon_version,
            "network_joined": joined.is_some(),
            "joined_network": joined.as_ref().map(|j| j.network.as_str()),
        },
        "compute_provider": {
            "active": contrib_enabled || compute_registered,
            "contribution_enabled": contrib_enabled,
            "consent_granted": consent_granted,
            "compute_mining": compute_mining,
            "compute_registered": compute_registered,
            "execution_classes": execution_classes,
        },
        "prover": {
            "active": total_receipts > 0,
            "total_receipts": total_receipts,
            "verified_nonces": verified_nonces,
            "latest_receipt_id": latest_receipt_id,
        },
        "consensus_validator": {
            "active": chain_enabled && chain_running,
            "enabled": chain_enabled,
            "running": chain_running,
            "network": chain_network,
            "chain_version": chain_version,
        },
    })
}

fn render_not_running_status(
    net: &crate::config::StoredNetwork,
    http_addr: &str,
    socket: Option<&std::path::Path>,
    stale_socket_detected: bool,
    stale_socket_cleaned: bool,
    stale_pid: Option<i32>,
    as_json: bool,
) -> Result<()> {
    let node_id = read_existing_node_id();
    let roles = build_roles_summary(false, None, None, None, None);
    let wire = socket.map(|s| format!("zap://{}", s.display()));
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "running": false,
                "status": "not_running",
                "pid": null,
                "wire": wire,
                "http": format!("http://{http_addr}"),
                "stale_socket_detected": stale_socket_detected,
                "stale_socket_cleaned": stale_socket_cleaned,
                "stale_pid": stale_pid,
                "network": {
                    "name": net.name,
                    "label": net.label,
                    "network_id": net.network_id,
                    "chain_id": net.chain_id,
                },
                "identity": {
                    "node_id": node_id,
                },
                "roles": roles,
                "hanzod": null,
                "dev": null,
                "catalog": null,
            }))?
        );
        return Ok(());
    }

    println!("{} hanzod not running", "○".dimmed());
    if stale_socket_detected {
        let action = if stale_socket_cleaned {
            "detected and cleaned"
        } else {
            "detected"
        };
        let pid_note = stale_pid
            .map(|p| format!(" (dead pid {p})"))
            .unwrap_or_default();
        println!("  stale     socket {action}{pid_note}");
    }
    if let Some(w) = wire {
        println!("  wire      {w}");
    }
    println!("  http      http://{http_addr}");
    println!(
        "  network   {} (chain_id={})",
        net.name.cyan(),
        net.chain_id
    );
    if let Some(nid) = node_id {
        println!("  node_id   {}", nid.cyan());
    }
    println!(
        "  roles     node_operator=off · compute_provider={} · prover={} · consensus_validator=off",
        if roles["compute_provider"]["active"]
            .as_bool()
            .unwrap_or(false)
        {
            "configured"
        } else {
            "off"
        },
        if roles["prover"]["active"].as_bool().unwrap_or(false) {
            "ready"
        } else {
            "idle"
        },
    );
    println!(
        "  hint      {}",
        "start with `hanzo host start` (read-only status does not auto-start hanzod)".dimmed()
    );
    Ok(())
}

async fn status(cfg: &mut Config, as_json: bool) -> Result<()> {
    let net = network::active(cfg);
    let http_addr = host::http_addr();

    // Read-only attachment probe: NEVER auto-spawn `hanzod` during `status`.
    let mut probe = host::probe_daemon(&http_addr).await;
    let mut stale_socket_detected = false;
    let mut stale_socket_cleaned = false;
    let mut stale_pid = None;

    if let host::DaemonProbe::StaleSocket {
        socket,
        pid_file,
        stale_pid: dead_pid,
    } = probe
    {
        stale_socket_detected = true;
        stale_pid = dead_pid;
        #[cfg(unix)]
        let cleaned = host::cleanup_stale_socket(&socket, pid_file.as_deref())?;
        #[cfg(not(unix))]
        let cleaned = {
            let _ = (&socket, &pid_file);
            false
        };
        if cleaned {
            stale_socket_cleaned = true;
            return render_not_running_status(
                &net,
                &http_addr,
                Some(&socket),
                stale_socket_detected,
                stale_socket_cleaned,
                stale_pid,
                as_json,
            );
        }
        // A concurrent daemon bound the socket while we acquired the cleanup
        // lock; re-probe once and attach to it cleanly.
        probe = host::probe_daemon(&http_addr).await;
    }

    let (pid, socket, effective_http) = match probe {
        host::DaemonProbe::Running {
            pid,
            socket,
            http_addr,
        } => (pid, socket, http_addr),
        host::DaemonProbe::NotRunning { socket, http_addr } => {
            return render_not_running_status(
                &net,
                &http_addr,
                socket.as_deref(),
                stale_socket_detected,
                stale_socket_cleaned,
                stale_pid,
                as_json,
            );
        }
        host::DaemonProbe::StaleSocket {
            socket,
            stale_pid: dead_pid,
            ..
        } => {
            return render_not_running_status(
                &net,
                &http_addr,
                Some(&socket),
                true,
                false,
                dead_pid,
                as_json,
            );
        }
        host::DaemonProbe::Incompatible { pid, reason, .. } => {
            let pid_note = pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
            bail!(
                "incompatible hanzod runtime{pid_note}: {reason}\n\
                 Stop or upgrade the daemon (`hanzo host stop` / `hanzo upgrade hanzod`)."
            );
        }
    };

    let token = bearer(cfg).await.unwrap_or_default();
    let info_reply = match call_attached(&Method::GET, "/v1/node", &token, None).await? {
        r if r.status == 404 => call_attached(&Method::GET, "/v1/hanzod", &token, None).await?,
        r => r,
    };
    let info = expect_ok(info_reply, "hanzod info")?;
    host::validate_daemon_info(&info)?;

    let dev = expect_ok(
        call_attached(&Method::GET, "/v1/dev/health", &token, None).await?,
        "hanzod dev health",
    )?;
    let catalog = match call_attached(&Method::GET, "/v1/ai/catalog", &token, None).await {
        Ok(r) if (200..300).contains(&r.status) => Some(r.body),
        Ok(r) if r.status == 404 => call_attached(&Method::GET, "/v1/engine/catalog", &token, None)
            .await
            .ok()
            .filter(|r| (200..300).contains(&r.status))
            .map(|r| r.body),
        _ => None,
    };
    let chain = call_attached(&Method::GET, "/v1/chain", &token, None)
        .await
        .ok()
        .filter(|r| (200..300).contains(&r.status))
        .map(|r| r.body);

    let version = info
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let node_id = read_existing_node_id();
    let roles = build_roles_summary(true, pid, Some(version), Some(&info), chain.as_ref());
    let wire = socket.as_deref().map(|s| format!("zap://{}", s.display()));
    let discovery = json!({
        "mesh_placement": info.get("mesh_placement").cloned().unwrap_or(Value::Null),
        "sync": info.get("sync").cloned().unwrap_or(Value::Null),
        "tasks_worker": info.get("tasks_worker").cloned().unwrap_or(Value::Null),
    });

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "running": true,
                "status": "running",
                "pid": pid,
                "wire": wire,
                "http": format!("http://{effective_http}"),
                "stale_socket_detected": stale_socket_detected,
                "stale_socket_cleaned": stale_socket_cleaned,
                "network": {
                    "name": net.name,
                    "label": net.label,
                    "network_id": net.network_id,
                    "chain_id": net.chain_id,
                },
                "identity": {
                    "node_id": node_id,
                },
                "discovery": discovery,
                "roles": roles,
                "hanzod": info,
                "dev": dev,
                "catalog": catalog,
            }))?
        );
        return Ok(());
    }

    let runtime = dev
        .get("runtime")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let sessions = dev.get("sessions").and_then(Value::as_u64).unwrap_or(0);
    let active = dev
        .get("active_sessions")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let sqlite = dev.get("sqlite_path").and_then(Value::as_str).unwrap_or("");
    let pid_suffix = pid.map(|p| format!(" · pid {p}")).unwrap_or_default();

    println!("{} hanzod v{version} ({runtime}){pid_suffix}", "●".green());
    if let Some(w) = wire {
        println!("  wire      {w}");
    }
    println!("  http      http://{effective_http}");
    println!(
        "  network   {} (chain_id={})",
        net.name.cyan(),
        net.chain_id
    );
    if let Some(nid) = node_id {
        println!("  node_id   {}", nid.cyan());
    }
    if let Some(mp) = info.get("mesh_placement").and_then(Value::as_object) {
        let dc = mp
            .get("datacenter")
            .and_then(Value::as_str)
            .unwrap_or("mesh");
        let healthy = mp.get("healthy_nodes").and_then(Value::as_u64).unwrap_or(0);
        let rack = mp.get("self_rack").and_then(Value::as_str).unwrap_or("-");
        println!("  discovery {dc} · {healthy} healthy peer(s) · rack {rack}");
    }
    println!(
        "  roles     node_operator=on · compute_provider={} · prover={} · consensus_validator={}",
        if roles["compute_provider"]["active"]
            .as_bool()
            .unwrap_or(false)
        {
            "on"
        } else {
            "off"
        },
        if roles["prover"]["active"].as_bool().unwrap_or(false) {
            "active"
        } else {
            "idle"
        },
        if roles["consensus_validator"]["active"]
            .as_bool()
            .unwrap_or(false)
        {
            "on"
        } else {
            "off"
        },
    );
    println!("  sessions  {sessions} total ({active} active)");
    if !sqlite.is_empty() {
        println!("  sqlite    {sqlite}");
    }
    if let Some(routes) = info.get("routes").and_then(Value::as_array) {
        println!("  routes");
        for r in routes {
            let prefix = r.get("prefix").and_then(Value::as_str).unwrap_or("");
            let name = r.get("name").and_then(Value::as_str).unwrap_or("");
            let running = r.get("running").and_then(Value::as_bool).unwrap_or(false);
            let dot = if running {
                "●".green()
            } else {
                "○".dimmed()
            };
            println!("    {dot} {prefix:<20} {name}");
        }
    }
    Ok(())
}

async fn list_sessions(cfg: &mut Config, as_json: bool) -> Result<()> {
    let token = bearer(cfg).await?;
    let val = expect_ok(
        call(&Method::GET, "/v1/dev/sessions", &token, None).await?,
        "list sessions",
    )?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }
    let sessions = val
        .get("sessions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if sessions.is_empty() {
        println!("no local hanzod sessions — start one with `hanzo dev --daemon \"<task>\"`");
        return Ok(());
    }
    for s in sessions {
        let id = s.get("id").and_then(Value::as_str).unwrap_or("");
        let status = s.get("status").and_then(Value::as_str).unwrap_or("");
        let label = s.get("label").and_then(Value::as_str).unwrap_or("");
        let ws = s.get("workspace").and_then(Value::as_str).unwrap_or("");
        println!("{id}  {status:<10}  {label:<24}  {ws}");
    }
    Ok(())
}

async fn create_session(
    cfg: &mut Config,
    label: Option<String>,
    workspace: Option<PathBuf>,
    model: Option<String>,
    as_json: bool,
) -> Result<()> {
    let token = bearer(cfg).await?;
    let ws = resolve_workspace(workspace)?;
    let body = create_session_body(label, &ws, model.as_deref());
    let val = expect_ok(
        call(&Method::POST, "/v1/dev/sessions", &token, Some(body)).await?,
        "create session",
    )?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }
    let id = val.get("id").and_then(Value::as_str).unwrap_or("");
    println!("{} created session {id} ({ws})", "✓".green());
    Ok(())
}

async fn show_session(cfg: &mut Config, id: &str, as_json: bool) -> Result<()> {
    let token = bearer(cfg).await?;
    let val = expect_ok(
        call(
            &Method::GET,
            &format!("/v1/dev/sessions/{id}"),
            &token,
            None,
        )
        .await?,
        "show session",
    )?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&val)?);
    Ok(())
}

async fn delete_session(cfg: &mut Config, id: &str) -> Result<()> {
    let token = bearer(cfg).await?;
    expect_ok(
        call(
            &Method::DELETE,
            &format!("/v1/dev/sessions/{id}"),
            &token,
            None,
        )
        .await?,
        "delete session",
    )?;
    println!("{} deleted session {id}", "✓".green());
    Ok(())
}

/// Build `/v1/computer/{action}`, defaulting the action to `info`. Actions are
/// single path segments: reject anything else rather than letting an argument
/// rewrite the URL.
fn computer_path(action: Option<&str>) -> Result<String> {
    let action = action
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .unwrap_or("info");
    if !action
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("invalid computer action `{action}`: use letters, digits, `_` or `-`");
    }
    Ok(format!("/v1/computer/{action}"))
}

/// Values in `--arg key=value` are JSON when they parse as such (`5`, `true`,
/// `{"x":1}`), plain strings otherwise (`hello`).
fn parse_arg_value(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

/// Merge `--data` and the repeatable `--arg` pairs into one request body, then
/// stamp approval on it when asked. The body field is accepted by both wires
/// (ZAP on Unix, HTTP on Windows), so no transport-specific header is needed.
fn computer_body(data: Option<&str>, args: &[String], approve: bool) -> Result<Value> {
    let mut body = match data {
        Some(raw) => match serde_json::from_str(raw)
            .with_context(|| format!("parsing --data as JSON: {raw}"))?
        {
            Value::Object(obj) => Value::Object(obj),
            other => bail!("--data must be a JSON object, got {other}"),
        },
        None => json!({}),
    };
    for arg in args {
        let (key, raw) = arg
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid --arg `{arg}`: expected key=value"))?;
        if key.is_empty() {
            bail!("invalid --arg `{arg}`: key is empty");
        }
        body[key] = parse_arg_value(raw);
    }
    if approve {
        body["approval"] = json!(true);
    }
    Ok(body)
}

async fn computer(
    cfg: &mut Config,
    action: Option<String>,
    data: Option<String>,
    args: &[String],
    approve: bool,
    as_json: bool,
) -> Result<()> {
    let path = computer_path(action.as_deref())?;
    let body = computer_body(data.as_deref(), args, approve)?;
    let token = bearer(cfg).await?;
    let label = format!("computer {}", path.rsplit('/').next().unwrap_or("action"));
    let val = expect_ok(
        call(&Method::POST, &path, &token, Some(body)).await?,
        &label,
    )?;

    // The body is the result: screenshot paths and all other fields stay in it.
    // `--json` is the compact, pipeable form; the default is the same JSON,
    // indented for a person.
    if as_json {
        println!("{}", serde_json::to_string(&val)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&val)?);
    }
    Ok(())
}

pub(crate) async fn bearer(cfg: &mut Config) -> Result<String> {
    if let Ok(key) = std::env::var("HANZO_API_KEY") {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    Ok(store::active_token(cfg, DEFAULT_BRAND)
        .await?
        .map(|(_, t)| t.access_token)
        .unwrap_or_default())
}

/// Read-only probe against a running `hanzod` without auto-spawning it.
pub(crate) async fn probe_no_spawn(method: &Method, path: &str) -> Option<Reply> {
    if host::hermetic_isolated() {
        return None;
    }
    #[cfg(unix)]
    {
        let sock = host::zap_socket().ok()?;
        if std::fs::symlink_metadata(&sock).is_err() {
            return None;
        }
        tokio::time::timeout(
            std::time::Duration::from_millis(600),
            crate::zap::send(&sock, method, path, "", None),
        )
        .await
        .ok()?
        .ok()
    }
    #[cfg(not(unix))]
    {
        let addr = host::http_addr();
        let url = format!("http://{addr}{path}");
        let req = Request::new(method.clone(), url);
        tokio::time::timeout(
            std::time::Duration::from_millis(600),
            Http::default().send(req),
        )
        .await
        .ok()?
        .ok()
    }
}

/// Probe `hanzod` `/v1/dev/health` if `hanzod` is running (never spawns).
pub(crate) async fn probe_dev_health() -> Option<Value> {
    probe_no_spawn(&Method::GET, "/v1/dev/health")
        .await
        .filter(|r| (200..300).contains(&r.status))
        .map(|r| r.body)
}

/// Probe `hanzod` `/v1/ai/catalog` (spawning `hanzod` if available, else `None`).
pub(crate) async fn probe_engine_catalog() -> Option<Value> {
    let addr = host::http_addr();
    let _ = host::ensure(&addr).await;
    if let Some(body) = probe_no_spawn(&Method::GET, "/v1/ai/catalog")
        .await
        .filter(|r| (200..300).contains(&r.status))
        .map(|r| r.body)
    {
        return Some(body);
    }
    probe_no_spawn(&Method::GET, "/v1/engine/catalog")
        .await
        .filter(|r| (200..300).contains(&r.status))
        .map(|r| r.body)
}

/// Send a request directly to an already-attached `hanzod` without spawning one.
async fn call_attached(
    method: &Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> Result<Reply> {
    #[cfg(unix)]
    {
        let sock = host::zap_socket()?;
        crate::zap::send(&sock, method, path, token, body.as_ref()).await
    }
    #[cfg(not(unix))]
    {
        let addr = host::http_addr();
        let url = format!("http://{addr}{path}");
        let mut req = Request::new(method.clone(), url).token(token);
        if let Some(b) = body {
            req = req.body(b);
        }
        Ok(Http::default().send(req).await?)
    }
}

/// Ensure `hanzod` is running and send a request over native ZAP-HTTP (Unix) or
/// loopback HTTP (Windows).
async fn call(method: &Method, path: &str, token: &str, body: Option<Value>) -> Result<Reply> {
    let addr = host::http_addr();
    host::ensure(&addr).await?;
    call_attached(method, path, token, body).await
}

fn expect_ok(reply: Reply, action: &str) -> Result<Value> {
    if (200..300).contains(&reply.status) {
        return Ok(reply.body);
    }
    let detail = envelope_error(&reply.body)
        .or_else(|| {
            reply
                .body
                .get("error")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| reply.body.to_string());
    bail!("{action} failed ({}): {detail}", reply.status)
}

fn resolve_workspace(workspace: Option<PathBuf>) -> Result<String> {
    let dir = match workspace {
        Some(p) => p,
        None => std::env::current_dir().context("reading current directory")?,
    };
    let canonical = std::fs::canonicalize(&dir).unwrap_or(dir);
    Ok(canonical.to_string_lossy().into_owned())
}

pub(crate) fn create_session_body(
    label: Option<String>,
    workspace: &str,
    model: Option<&str>,
) -> Value {
    let mut obj = json!({ "workspace": workspace });
    if let Some(l) = label.filter(|s| !s.trim().is_empty()) {
        obj["label"] = json!(l);
    }
    if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
        obj["model"] = json!(hanzo_gen::enso::normalize_enso_model(m));
    }
    obj
}

// ---------------------------------------------------------------------------
// hanzod's own node routes (hanzoai/node `daemon/src/routes.rs`), served on
// this machine's socket and never by api.hanzo.ai. Every client of them goes
// through `node`, so the routes are named here once.
// ---------------------------------------------------------------------------

/// The contribution policy hanzod enforces (`hanzo contribute`).
pub(crate) const NODE_CONTRIBUTE: &str = "/v1/node/contribute";
/// Local share-policy route that wakes hanzod's Zen 8 community network worker.
pub(crate) const NODE_SHARE_POLICY: &str = "/v1/node/share-policy";
/// Read-only status of hanzod's Zen 8 community network worker.
#[allow(dead_code)]
pub(crate) const NODE_NETWORK_WORKER: &str = "/v1/node/network-worker";
/// The mining worker (`hanzo mine start|stop|status`).
pub(crate) const NODE_MINE: &str = "/v1/node/mine";

/// One request to hanzod; a non-2xx is an error carrying hanzod's own words.
pub(crate) async fn node(method: Method, route: &str, body: Option<&Value>) -> Result<Value> {
    let reply = send_node(method, route, body).await?;
    if !(200..300).contains(&reply.status) {
        let why = reply
            .body
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| reply.body.to_string());
        bail!("hanzod refused {route} ({}): {}", reply.status, why);
    }
    Ok(reply.body)
}

async fn send_node(
    method: Method,
    route: &str,
    body: Option<&Value>,
) -> Result<hanzo_client::Reply> {
    if let Some(ep) = crate::zap::configured_env_endpoint()? {
        return crate::zap::send_endpoint_with_org(&ep, &method, route, "", None, body)
            .await
            .with_context(|| format!("ZAP node endpoint {} unreachable", ep.display_uri()));
    }
    #[cfg(unix)]
    {
        let sock = crate::commands::host::zap_socket()?;
        crate::zap::send(&sock, &method, route, "", body)
            .await
            .context("hanzod is not running; start it with `hanzo host start`")
    }
    #[cfg(not(unix))]
    {
        use hanzo_client::{Http, Request, Transport};
        let addr = crate::commands::host::http_addr();
        let mut req = Request::new(method, format!("http://{addr}{route}"));
        if let Some(b) = body {
            req = req.body(b.clone());
        }
        Http::default()
            .send(req)
            .await
            .context("hanzod is not running; start it with `hanzo host start`")
    }
}

// ---------------------------------------------------------------------------
// Linux systemd unit generation, validation, and hardened installation
// ---------------------------------------------------------------------------

fn validate_exec_path(path: &Path, label: &str, reject_home: bool) -> Result<()> {
    if !path.is_absolute() {
        bail!("{label} must be an absolute path, got {}", path.display());
    }
    let s = path.to_string_lossy();
    if s.contains('\n') || s.contains('\r') || s.contains('\0') {
        bail!("{label} contains invalid control characters");
    }
    if reject_home
        && (s == "/home"
            || s.starts_with("/home/")
            || s.contains("/home/")
            || s == "/root"
            || s.starts_with("/root/"))
    {
        bail!(
            "hardened system unit refuses {label} under /home or /root: {}",
            path.display()
        );
    }
    Ok(())
}

fn systemd_exec_arg(a: &str) -> String {
    let a = a.replace('%', "%%").replace('$', "$$");
    if !a.is_empty()
        && !a.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | ';'))
    {
        return a;
    }
    format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Generate the hardened system-level systemd unit for `/etc/systemd/system/hanzo.service`.
///
/// Runs `hanzod` under the dedicated unprivileged system user `hanzo` (`65500:65500`),
/// never `root`, with `/var/lib/hanzo` state dir and never `/home/...` paths.
pub fn render_hardened_system_unit(bin_path: &Path) -> Result<String> {
    validate_exec_path(bin_path, "hanzod binary", true)?;
    let exec_start = systemd_exec_arg(&bin_path.to_string_lossy());
    let unit = format!(
        "# Written by `hanzo daemon install`. Hardened system unit for hanzod.\n\
         [Unit]\n\
         Description=Hanzo Daemon (hanzod)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User={DAEMON_SYSTEM_USER}\n\
         Group={DAEMON_SYSTEM_GROUP}\n\
         ExecStart={exec_start}\n\
         WorkingDirectory={DAEMON_STATE_DIR}\n\
         StateDirectory=hanzo\n\
         RuntimeDirectory=hanzo\n\
         ProtectHome=true\n\
         ProtectSystem=strict\n\
         PrivateTmp=true\n\
         NoNewPrivileges=true\n\
         CapabilityBoundingSet=\n\
         RestrictSUIDSGID=true\n\
         LockPersonality=true\n\
         ReadWritePaths={DAEMON_STATE_DIR} {DAEMON_RUN_DIR}\n\
         Environment=\"HANZO_DATA_DIR={DAEMON_STATE_DIR}\"\n\
         Environment=\"HANZO_RUN_DIR={DAEMON_RUN_DIR}\"\n\
         Environment=\"HANZO_REMOTE_EXEC_REQUIRE_VM=1\"\n\
         Environment=\"HANZO_RESEARCH_ALLOW_WORKSPACE=0\"\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    validate_hardened_system_unit(&unit)?;
    Ok(unit)
}

/// Validate that a systemd unit string satisfies all system-user isolation invariants.
pub fn validate_hardened_system_unit(unit: &str) -> Result<()> {
    let lines: Vec<&str> = unit
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .collect();

    for line in &lines {
        if line.contains("/home/") || line.ends_with("/home") || line.contains("/root/") {
            bail!("hardened system unit must not reference /home or /root paths: {line}");
        }
        if let Some(u) = line.strip_prefix("User=") {
            if u.trim() != DAEMON_SYSTEM_USER {
                bail!("hardened system unit must set User={DAEMON_SYSTEM_USER}, found User={u}");
            }
        }
        if let Some(g) = line.strip_prefix("Group=") {
            if g.trim() != DAEMON_SYSTEM_GROUP {
                bail!("hardened system unit must set Group={DAEMON_SYSTEM_GROUP}, found Group={g}");
            }
        }
    }

    let required = [
        "User=hanzo",
        "Group=hanzo",
        "WorkingDirectory=/var/lib/hanzo",
        "ProtectHome=true",
        "ProtectSystem=strict",
        "PrivateTmp=true",
        "NoNewPrivileges=true",
        "CapabilityBoundingSet=",
        "RestrictSUIDSGID=true",
        "LockPersonality=true",
        "ReadWritePaths=/var/lib/hanzo /run/hanzo",
        "Environment=\"HANZO_REMOTE_EXEC_REQUIRE_VM=1\"",
        "Environment=\"HANZO_RESEARCH_ALLOW_WORKSPACE=0\"",
        "WantedBy=multi-user.target",
    ];
    for directive in required {
        if !lines.contains(&directive) {
            bail!("hardened system unit missing required directive `{directive}`");
        }
    }

    let exec_line = lines
        .iter()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .ok_or_else(|| anyhow!("hardened system unit missing ExecStart="))?;
    let exec_trimmed = exec_line.trim().trim_start_matches('"');
    if !exec_trimmed.starts_with('/') {
        bail!("hardened system unit ExecStart must be an absolute path: {exec_line}");
    }

    Ok(())
}

/// Generate a fallback user-level systemd unit (`~/.config/systemd/user/hanzo.service`).
pub fn render_user_unit(bin_path: &Path) -> Result<String> {
    validate_exec_path(bin_path, "hanzod binary", false)?;
    let exec_start = systemd_exec_arg(&bin_path.to_string_lossy());
    Ok(format!(
        "# Written by `hanzo daemon install --user`. User-level fallback unit for hanzod.\n\
         [Unit]\n\
         Description=Hanzo Daemon (hanzod, user fallback)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         NoNewPrivileges=true\n\
         PrivateTmp=true\n\
         Environment=\"HANZO_REMOTE_EXEC_REQUIRE_VM=1\"\n\
         Environment=\"HANZO_RESEARCH_ALLOW_WORKSPACE=0\"\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

fn is_home_or_root_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s == "/home"
        || s.starts_with("/home/")
        || s.contains("/home/")
        || s == "/root"
        || s.starts_with("/root/")
}

fn resolve_system_hanzod_bin(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    for candidate in ["/usr/local/bin/hanzod", "/usr/bin/hanzod"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(found) = which::which("hanzod") {
        if !is_home_or_root_path(&found) {
            return found;
        }
    }
    PathBuf::from(DEFAULT_SYSTEM_HANZOD_BIN)
}

fn resolve_user_hanzod_bin(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Some(home) = dirs::home_dir() {
        for rel in [".hanzo/bin/hanzod", ".local/bin/hanzod"] {
            let p = home.join(rel);
            if p.is_file() {
                return p;
            }
        }
    }
    if let Ok(found) = which::which("hanzod") {
        return found;
    }
    PathBuf::from(DEFAULT_SYSTEM_HANZOD_BIN)
}

#[cfg(target_os = "linux")]
fn is_effective_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(target_os = "linux")]
fn ensure_system_user_and_dirs() -> Result<()> {
    use std::os::unix::fs::{chown, PermissionsExt};

    let group_exists = Command::new("getent")
        .args(["group", DAEMON_SYSTEM_GROUP])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !group_exists {
        let gid = DAEMON_SYSTEM_GID.to_string();
        let status = if which::which("groupadd").is_ok() {
            Command::new("groupadd")
                .args(["-g", &gid, "-r", DAEMON_SYSTEM_GROUP])
                .status()
                .context("running groupadd for hanzo")?
        } else {
            Command::new("addgroup")
                .args(["-g", &gid, "-S", DAEMON_SYSTEM_GROUP])
                .status()
                .context("running addgroup for hanzo")?
        };
        if !status.success() {
            bail!(
                "failed to create system group `{DAEMON_SYSTEM_GROUP}` (gid {DAEMON_SYSTEM_GID})"
            );
        }
    }

    let user_exists = Command::new("getent")
        .args(["passwd", DAEMON_SYSTEM_USER])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !user_exists {
        let uid = DAEMON_SYSTEM_UID.to_string();
        let gid = DAEMON_SYSTEM_GID.to_string();
        let status = if which::which("useradd").is_ok() {
            Command::new("useradd")
                .args([
                    "-r",
                    "-u",
                    &uid,
                    "-g",
                    &gid,
                    "-d",
                    DAEMON_STATE_DIR,
                    "-s",
                    DAEMON_SYSTEM_SHELL,
                    "-M",
                    "-c",
                    "Hanzo Daemon",
                    DAEMON_SYSTEM_USER,
                ])
                .status()
                .context("running useradd for hanzo")?
        } else {
            Command::new("adduser")
                .args([
                    "-S",
                    "-D",
                    "-H",
                    "-u",
                    &uid,
                    "-G",
                    DAEMON_SYSTEM_GROUP,
                    "-h",
                    DAEMON_STATE_DIR,
                    "-s",
                    DAEMON_SYSTEM_SHELL,
                    DAEMON_SYSTEM_USER,
                ])
                .status()
                .context("running adduser for hanzo")?
        };
        if !status.success() {
            bail!("failed to create system user `{DAEMON_SYSTEM_USER}` (uid {DAEMON_SYSTEM_UID})");
        }
    }

    let (uid, gid) = lookup_hanzo_ids().unwrap_or((DAEMON_SYSTEM_UID, DAEMON_SYSTEM_GID));
    for dir in [DAEMON_STATE_DIR, DAEMON_RUN_DIR] {
        let path = Path::new(dir);
        std::fs::create_dir_all(path).with_context(|| format!("creating {dir}"))?;
        chown(path, Some(uid), Some(gid)).with_context(|| format!("setting ownership on {dir}"))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750))
            .with_context(|| format!("setting permissions on {dir}"))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn lookup_hanzo_ids() -> Option<(u32, u32)> {
    let out = Command::new("id")
        .args(["-u", DAEMON_SYSTEM_USER])
        .output()
        .ok()?;
    let uid = out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .ok()
    })??;
    let out = Command::new("id")
        .args(["-g", DAEMON_SYSTEM_USER])
        .output()
        .ok()?;
    let gid = out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .ok()
    })??;
    Some((uid, gid))
}

#[cfg(target_os = "linux")]
fn write_unit_atomically(dest: &Path, body: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let parent = dest.parent().context("unit path has no parent directory")?;
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{SYSTEMD_SERVICE_NAME}.tmp.{}",
        std::process::id()
    ));
    let write_res = (|| -> Result<()> {
        std::fs::write(&tmp, body).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("chmod 0644 {}", tmp.display()))?;
        std::fs::rename(&tmp, dest)
            .with_context(|| format!("installing unit {}", dest.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

#[cfg(target_os = "linux")]
fn reload_and_enable_systemd(user_scope: bool) -> Result<()> {
    let mut reload = Command::new("systemctl");
    if user_scope {
        reload.arg("--user");
    }
    let reload_status = reload.arg("daemon-reload").status();
    match reload_status {
        Ok(s) if s.success() => {}
        Ok(s) => bail!("systemctl daemon-reload exited with {s}"),
        Err(e) => bail!("running systemctl daemon-reload: {e}"),
    }

    let mut enable = Command::new("systemctl");
    if user_scope {
        enable.arg("--user");
    }
    let enable_status = enable
        .args(["enable", SYSTEMD_SERVICE_NAME])
        .status()
        .context("running systemctl enable")?;
    if !enable_status.success() {
        bail!("systemctl enable {SYSTEMD_SERVICE_NAME} exited with {enable_status}");
    }

    let mut restart = Command::new("systemctl");
    if user_scope {
        restart.arg("--user");
    }
    let restart_status = restart
        .args(["restart", SYSTEMD_SERVICE_NAME])
        .status()
        .context("running systemctl restart")?;
    if !restart_status.success() {
        bail!("systemctl restart {SYSTEMD_SERVICE_NAME} exited with {restart_status}");
    }
    Ok(())
}

fn install_daemon(user: bool, bin: Option<PathBuf>, print: bool, no_enable: bool) -> Result<()> {
    if user {
        eprintln!(
            "{} installing user-level systemd unit (--user) without dedicated system-user isolation ({DAEMON_SYSTEM_USER} {DAEMON_SYSTEM_UID}:{DAEMON_SYSTEM_GID}); prefer hardened system install with sudo",
            "warning:".yellow()
        );
        let bin_path = resolve_user_hanzod_bin(bin);
        let unit = render_user_unit(&bin_path)?;
        if print {
            print!("{unit}");
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = no_enable;
            bail!("systemd unit installation is only supported on Linux (pass --print to inspect)");
        }
        #[cfg(target_os = "linux")]
        {
            let home =
                dirs::home_dir().context("cannot determine home directory for --user unit")?;
            let unit_path = home.join(".config/systemd/user").join(SYSTEMD_SERVICE_NAME);
            write_unit_atomically(&unit_path, &unit)?;
            println!("{} wrote {}", "✓".green(), unit_path.display());
            if !no_enable {
                if let Err(e) = reload_and_enable_systemd(true) {
                    eprintln!(
                        "{} unit written, but could not enable/start via systemctl --user: {e:#}",
                        "warning:".yellow()
                    );
                }
            }
            return Ok(());
        }
    }

    let bin_path = resolve_system_hanzod_bin(bin);
    let unit = render_hardened_system_unit(&bin_path)?;
    if print {
        print!("{unit}");
        return Ok(());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = no_enable;
        bail!("systemd unit installation is only supported on Linux (pass --print to inspect)");
    }

    #[cfg(target_os = "linux")]
    {
        if !is_effective_root() {
            bail!(
                "installing hardened system unit {SYSTEMD_UNIT_PATH} under system user {DAEMON_SYSTEM_USER} \
                 ({DAEMON_SYSTEM_UID}:{DAEMON_SYSTEM_GID}) requires root privileges; re-run with sudo, \
                 pass --print to inspect, or pass --user for user-level fallback"
            );
        }
        ensure_system_user_and_dirs()?;
        let unit_path = Path::new(SYSTEMD_UNIT_PATH);
        write_unit_atomically(unit_path, &unit)?;
        println!(
            "{} installed hardened system unit {} (user={DAEMON_SYSTEM_USER} {DAEMON_SYSTEM_UID}:{DAEMON_SYSTEM_GID}, state={DAEMON_STATE_DIR})",
            "✓".green(),
            unit_path.display()
        );
        if !no_enable {
            if Path::new("/run/systemd/system").is_dir() {
                reload_and_enable_systemd(false)?;
                println!("{} enabled and started {SYSTEMD_SERVICE_NAME}", "✓".green());
            } else {
                eprintln!(
                    "{} systemd is not PID 1 (/run/systemd/system absent); skipping systemctl enable/restart",
                    "warning:".yellow()
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn create_session_body_omits_blank_fields() {
        let b = create_session_body(Some("  ".into()), "/tmp/work", None);
        assert_eq!(b, json!({ "workspace": "/tmp/work" }));

        let full = create_session_body(Some("sprint".into()), "/tmp/work", Some("zen5-coder"));
        assert_eq!(
            full,
            json!({ "workspace": "/tmp/work", "label": "sprint", "model": "zen5-coder" })
        );

        let normalized = create_session_body(None, "/tmp/work", Some("enso-free"));
        assert_eq!(
            normalized,
            json!({ "workspace": "/tmp/work", "model": "enso-auto" })
        );
    }

    #[test]
    fn daemon_dev_parses_expanded_reasoning_effort_ladder() {
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            daemon: DaemonArgs,
        }

        for (raw, want) in [
            ("auto", hanzo_gen::ReasoningEffort::Auto),
            ("off", hanzo_gen::ReasoningEffort::Off),
            ("none", hanzo_gen::ReasoningEffort::Off),
            ("minimal", hanzo_gen::ReasoningEffort::Minimal),
            ("low", hanzo_gen::ReasoningEffort::Low),
            ("medium", hanzo_gen::ReasoningEffort::Medium),
            ("high", hanzo_gen::ReasoningEffort::High),
            ("xhigh", hanzo_gen::ReasoningEffort::XHigh),
            ("max", hanzo_gen::ReasoningEffort::Max),
        ] {
            let parsed = Cli::try_parse_from(["hanzo", "dev", "--effort", raw, "check"]).unwrap();
            match parsed.daemon.command.unwrap() {
                DaemonCommand::Dev { effort, .. } => assert_eq!(effort, Some(want), "{raw}"),
                _ => panic!("expected dev command"),
            }
        }
        let alias =
            Cli::try_parse_from(["hanzo", "dev", "--reasoning-effort", "xhigh", "check"]).unwrap();
        match alias.daemon.command.unwrap() {
            DaemonCommand::Dev { effort, .. } => {
                assert_eq!(effort, Some(hanzo_gen::ReasoningEffort::XHigh))
            }
            _ => panic!("expected dev command"),
        }
        assert!(Cli::try_parse_from(["hanzo", "dev", "--effort", "extreme", "check"]).is_err());
    }

    #[test]
    fn expect_ok_accepts_201_created_and_surfaces_error_body() {
        let ok = expect_ok(
            Reply {
                status: 201,
                body: json!({ "id": "dev_1" }),
            },
            "create",
        )
        .unwrap();
        assert_eq!(ok["id"], "dev_1");

        let err = expect_ok(
            Reply {
                status: 401,
                body: json!({ "error": "a bearer is required" }),
            },
            "create",
        )
        .unwrap_err();
        assert!(err.to_string().contains("a bearer is required"));
    }

    #[test]
    fn computer_path_defaults_to_info_and_stays_one_segment() {
        assert_eq!(computer_path(None).unwrap(), "/v1/computer/info");
        assert_eq!(computer_path(Some("  ")).unwrap(), "/v1/computer/info");
        assert_eq!(
            computer_path(Some(" list_windows ")).unwrap(),
            "/v1/computer/list_windows"
        );
        assert_eq!(
            computer_path(Some("set-failsafe_2")).unwrap(),
            "/v1/computer/set-failsafe_2"
        );
        assert!(computer_path(Some("../dev/sessions")).is_err());
        assert!(computer_path(Some("a/b")).is_err());
    }

    #[test]
    fn computer_body_merges_data_and_args() {
        let body = computer_body(
            Some(r#"{"x":1,"label":"old"}"#),
            &[
                "x=5".into(),
                "enabled=true".into(),
                "label=hello world".into(),
                r#"payload={"k":1}"#.into(),
            ],
            false,
        )
        .unwrap();
        assert_eq!(
            body,
            json!({"x": 5, "enabled": true, "label": "hello world", "payload": {"k": 1}})
        );
    }

    #[test]
    fn computer_body_rejects_bad_data_and_args() {
        assert!(computer_body(Some("[1,2]"), &[], false).is_err());
        assert!(computer_body(Some("{"), &[], false).is_err());
        assert!(computer_body(None, &["no-equals".into()], false).is_err());
        assert!(computer_body(None, &["=v".into()], false).is_err());
    }

    #[test]
    fn computer_body_approval_is_explicit_and_wins() {
        assert_eq!(computer_body(None, &[], false).unwrap(), json!({}));
        assert_eq!(
            computer_body(None, &[], true).unwrap(),
            json!({"approval": true})
        );
        let overridden = computer_body(
            Some(r#"{"approval":false}"#),
            &["approval=false".into()],
            true,
        )
        .unwrap();
        assert_eq!(overridden, json!({"approval": true}));
    }

    #[test]
    fn daemon_computer_clap_parses_action_args_and_flags() {
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            daemon: DaemonArgs,
        }

        let parsed = Cli::try_parse_from([
            "hanzo",
            "computer",
            "click",
            "--data",
            r#"{"x":1}"#,
            "--arg",
            "y=2",
            "--arg",
            "text=hi",
            "--approve",
            "--json",
        ])
        .unwrap();
        match parsed.daemon.command.unwrap() {
            DaemonCommand::Computer {
                action,
                data,
                args,
                approve,
                json,
            } => {
                assert_eq!(action.as_deref(), Some("click"));
                assert_eq!(data.as_deref(), Some(r#"{"x":1}"#));
                assert_eq!(args, ["y=2", "text=hi"]);
                assert!(approve && json);
            }
            _ => panic!("expected a computer command"),
        }
    }

    #[test]
    fn interactive_exit_recognizes_quit_commands_only() {
        for cmd in ["/exit", "/quit", ":q", "exit", "QUIT", " /Exit "] {
            assert!(is_interactive_exit(cmd), "should exit on {cmd:?}");
        }
        for prompt in ["", "Create smoke.py", "exit code 0", "/help"] {
            assert!(
                !is_interactive_exit(prompt),
                "should not exit on {prompt:?}"
            );
        }
    }

    #[test]
    fn hardened_system_unit_enforces_unprivileged_hanzo_user_and_sandbox() {
        let unit = render_hardened_system_unit(Path::new("/usr/local/bin/hanzod")).unwrap();
        validate_hardened_system_unit(&unit).unwrap();

        for required in [
            "User=hanzo",
            "Group=hanzo",
            "ExecStart=/usr/local/bin/hanzod",
            "WorkingDirectory=/var/lib/hanzo",
            "StateDirectory=hanzo",
            "RuntimeDirectory=hanzo",
            "ProtectHome=true",
            "ProtectSystem=strict",
            "PrivateTmp=true",
            "NoNewPrivileges=true",
            "CapabilityBoundingSet=",
            "RestrictSUIDSGID=true",
            "LockPersonality=true",
            "ReadWritePaths=/var/lib/hanzo /run/hanzo",
            "Environment=\"HANZO_DATA_DIR=/var/lib/hanzo\"",
            "Environment=\"HANZO_RUN_DIR=/run/hanzo\"",
            "Environment=\"HANZO_REMOTE_EXEC_REQUIRE_VM=1\"",
            "Environment=\"HANZO_RESEARCH_ALLOW_WORKSPACE=0\"",
            "WantedBy=multi-user.target",
        ] {
            assert!(
                unit.lines().any(|l| l.trim() == required),
                "missing `{required}` in unit:\n{unit}"
            );
        }

        assert!(!unit.contains("User=root"));
        assert!(!unit.contains("Group=root"));
        assert!(!unit.contains("/home/"));
        assert!(!unit.contains("/root/"));
    }

    #[test]
    fn hardened_system_unit_rejects_home_or_root_or_relative_paths() {
        for bad in [
            "/home/alice/.hanzo/bin/hanzod",
            "/home/z/work/hanzod",
            "/root/.hanzo/bin/hanzod",
            "hanzod",
            "./hanzod",
            "/usr/local/bin/hanzod\nUser=root",
        ] {
            assert!(
                render_hardened_system_unit(Path::new(bad)).is_err(),
                "expected rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn validate_hardened_system_unit_rejects_missing_or_weakened_directives() {
        let baseline = render_hardened_system_unit(Path::new("/usr/local/bin/hanzod")).unwrap();

        assert!(
            validate_hardened_system_unit(&baseline.replace("User=hanzo", "User=root")).is_err()
        );
        assert!(
            validate_hardened_system_unit(&baseline.replace("Group=hanzo", "Group=root")).is_err()
        );
        assert!(validate_hardened_system_unit(&baseline.replace(
            "WorkingDirectory=/var/lib/hanzo",
            "WorkingDirectory=/home/dev"
        ))
        .is_err());

        for required in [
            "ProtectHome=true",
            "ProtectSystem=strict",
            "PrivateTmp=true",
            "NoNewPrivileges=true",
            "CapabilityBoundingSet=",
            "RestrictSUIDSGID=true",
            "LockPersonality=true",
            "ReadWritePaths=/var/lib/hanzo /run/hanzo",
            "Environment=\"HANZO_REMOTE_EXEC_REQUIRE_VM=1\"",
            "Environment=\"HANZO_RESEARCH_ALLOW_WORKSPACE=0\"",
        ] {
            let weakened = baseline.replace(required, "# removed");
            assert!(
                validate_hardened_system_unit(&weakened).is_err(),
                "expected validation failure when removing `{required}`"
            );
        }
    }

    #[test]
    fn daemon_install_clap_parses_default_system_and_user_fallback() {
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            daemon: DaemonArgs,
        }

        let default_install = Cli::try_parse_from(["hanzo", "install"]).unwrap();
        match default_install.daemon.command.unwrap() {
            DaemonCommand::Install {
                user,
                bin,
                print,
                no_enable,
            } => {
                assert!(!user);
                assert!(bin.is_none());
                assert!(!print);
                assert!(!no_enable);
            }
            _ => panic!("expected install command"),
        }

        let user_install = Cli::try_parse_from([
            "hanzo",
            "install",
            "--user",
            "--print",
            "--no-enable",
            "--bin",
            "/usr/local/bin/hanzod",
        ])
        .unwrap();
        match user_install.daemon.command.unwrap() {
            DaemonCommand::Install {
                user,
                bin,
                print,
                no_enable,
            } => {
                assert!(user);
                assert_eq!(bin.as_deref(), Some(Path::new("/usr/local/bin/hanzod")));
                assert!(print);
                assert!(no_enable);
            }
            _ => panic!("expected install command"),
        }
    }

    #[test]
    fn user_unit_sets_isolation_env_guards_without_system_user_fields() {
        let unit = render_user_unit(Path::new("/home/alice/.hanzo/bin/hanzod")).unwrap();
        assert!(unit.contains("ExecStart=/home/alice/.hanzo/bin/hanzod"));
        assert!(unit.contains("Environment=\"HANZO_REMOTE_EXEC_REQUIRE_VM=1\""));
        assert!(unit.contains("Environment=\"HANZO_RESEARCH_ALLOW_WORKSPACE=0\""));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("WantedBy=default.target"));
        assert!(!unit.contains("User="));
        assert!(!unit.contains("Group="));
    }

    #[test]
    fn daemon_system_constants_match_isolation_spec() {
        assert_eq!(SYSTEMD_SERVICE_NAME, "hanzo.service");
        assert_eq!(SYSTEMD_UNIT_PATH, "/etc/systemd/system/hanzo.service");
        assert_eq!(DAEMON_SYSTEM_USER, "hanzo");
        assert_eq!(DAEMON_SYSTEM_GROUP, "hanzo");
        assert_eq!(DAEMON_SYSTEM_UID, 65500);
        assert_eq!(DAEMON_SYSTEM_GID, 65500);
        assert_eq!(DAEMON_SYSTEM_SHELL, "/usr/sbin/nologin");
        assert_eq!(DAEMON_STATE_DIR, "/var/lib/hanzo");
        assert_eq!(DAEMON_RUN_DIR, "/run/hanzo");
    }
}
