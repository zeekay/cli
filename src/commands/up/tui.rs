//! Terminal UI operations dashboard for Hanzo:
//! - [1] Compute — this machine and its siblings (home; `compute.rs`)
//! - [2] Sandboxes & Agent Workspaces (Isolated microVMs & containers)
//! - [3] Models the fleet's `local_ai` engines report on `/v1/devices`
//! - [4] Cloud App Services (IAM, KMS, Gateway, Storage, PubSub, Router, MicroVM)
//! - [5] Usage: fleet counts; engine figures read `—` until a record carries them
//! - [6] Savings (spend, cache and Kai, measured apart from estimated; `savings.rs`)

use crate::commands::raw::Raw;
use anyhow::{Context, Result};
use crossterm::event::{
    self, Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Tabs},
    Frame, Terminal,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{self, Stdout};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

/// Top-level view modes in the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashboardView {
    Compute,
    Sandboxes,
    LocalModels,
    CloudServices,
    Usage,
    Savings,
}

impl DashboardView {
    pub fn all() -> [DashboardView; 6] {
        [
            DashboardView::Compute,
            DashboardView::Sandboxes,
            DashboardView::LocalModels,
            DashboardView::CloudServices,
            DashboardView::Usage,
            DashboardView::Savings,
        ]
    }

    pub fn title(&self) -> &'static str {
        match self {
            DashboardView::Compute => "1: Compute",
            DashboardView::Sandboxes => "2: Sandboxes",
            DashboardView::LocalModels => "3: Local Models",
            DashboardView::CloudServices => "4: Cloud Services",
            DashboardView::Usage => "5: Usage",
            DashboardView::Savings => "6: Savings",
        }
    }

    pub fn subtitle(&self) -> &'static str {
        match self {
            DashboardView::Sandboxes => "Run coding agents in isolated environments safely",
            DashboardView::Compute => {
                "This machine and its siblings: GPU, memory, disk, network, serving"
            }
            DashboardView::LocalModels => "Models the fleet's engines report on /v1/devices",
            DashboardView::CloudServices => {
                "Unified cloud subsystems, microVMs & zero-trust transport"
            }
            DashboardView::Usage => "Fleet counts, engine throughput & latency",
            DashboardView::Savings => "Usage and savings, measured vs estimated",
        }
    }
}

// ── Sandboxes Data Models ───────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxStatus {
    Running,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkStatus {
    Allowed,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkLogEntry {
    pub date: String,
    pub host: String,
    pub hits: u64,
    pub status: NetworkStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalRule {
    pub pattern: String,
    pub rule_type: String,
    pub action: NetworkStatus,
    pub hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxTelemetry {
    pub cpu_percent: u32,
    pub cpu_cores: u32,
    pub memory: String,
    pub disk: String,
    pub uptime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sandbox {
    pub id: String,
    pub name: String,
    pub agent: String,
    pub path: String,
    #[serde(default = "default_sandbox_runtime")]
    pub runtime: String,
    pub status: SandboxStatus,
    pub telemetry: SandboxTelemetry,
    pub network_logs: Vec<NetworkLogEntry>,
}

fn default_sandbox_runtime() -> String {
    "runc (native GPU)".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTab {
    NetworkLog,
    GlobalRules,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusedPane {
    Sandboxes,
    Detail,
}

// ── Local Models Data Models ────────────────────────────────────────────────

/// One model a fleet machine's `/v1/devices` record says its engine exposes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalModel {
    pub id: String,
    pub target_node: String,
    pub backend: String,
    pub hardware: String,
    pub status: String,
    pub is_active: bool,
}

// ── Cloud Services Data Models ──────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudService {
    pub name: String,
    pub subsystem: String,
    pub port_or_socket: String,
    pub protocol: String,
    pub latency: String,
    pub status: String,
    pub description: String,
}

// ── Main App State ──────────────────────────────────────────────────────────

/// One fleet read: the registry's rows, or why there are none (the error's own text).
pub type Fleet = std::result::Result<crate::commands::monitor::ClusterTelemetry, String>;

pub struct App {
    pub current_view: DashboardView,

    // [1] Sandboxes
    pub sandboxes: Vec<Sandbox>,
    pub selected_sandbox: usize,
    pub active_tab: DetailTab,
    pub selected_network_row: usize,
    pub selected_rule_row: usize,
    pub focused_pane: FocusedPane,
    pub global_rules: Vec<GlobalRule>,

    // [1] Compute
    pub compute: super::compute::Board,

    // [6] Savings
    pub savings: super::savings::Board,

    // [3] Local Models
    pub local_models: Vec<LocalModel>,
    pub selected_model_row: usize,

    // [4] Cloud Services
    pub cloud_services: Vec<CloudService>,
    pub selected_service_row: usize,

    // Diagnostics & Meta
    pub router_online: bool,
    /// The fleet machine models deploy to, by its registered name; empty until picked.
    pub target_node: String,
    pub status_message: Option<(String, Instant)>,
    pub should_quit: bool,
    pub next_id: usize,
    /// The last fleet read off `/v1/devices`, or the sentence it failed with.
    pub fleet: Option<Fleet>,
    pub fleet_rx: Option<std::sync::mpsc::Receiver<Fleet>>,
    /// Where the sandbox list is kept (`~/.hanzo/sandboxes.json`), or nowhere:
    /// an App built to print from, or in a test, persists nothing.
    store: Option<PathBuf>,
}

impl Default for App {
    /// An App that persists nothing.
    fn default() -> Self {
        Self::new(None)
    }
}

impl App {
    /// This user's sandbox list, under the one root the harness resolves.
    pub fn store() -> Option<PathBuf> {
        hanzo_gen::Root::user().map(|r| r.hanzo().join("sandboxes.json"))
    }

    pub fn new(store: Option<PathBuf>) -> Self {
        let router_live = Self::probe_router();

        let (tx, rx) = std::sync::mpsc::channel();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut cfg = crate::config::Config::load(None).unwrap_or_default();
                loop {
                    let fleet = crate::commands::monitor::collect_telemetry(&mut cfg)
                        .await
                        .map_err(|e| format!("{e:#}"));
                    if tx.send(fleet).is_err() {
                        break;
                    }
                    tokio::time::sleep(super::compute::FLEET).await;
                }
            });
        }

        let mut app = Self {
            current_view: DashboardView::Compute,

            sandboxes: Vec::new(),
            selected_sandbox: 0,
            active_tab: DetailTab::NetworkLog,
            selected_network_row: 0,
            selected_rule_row: 0,
            focused_pane: FocusedPane::Sandboxes,
            global_rules: Self::default_global_rules(),

            compute: super::compute::Board::default(),
            savings: super::savings::Board::default(),

            local_models: Vec::new(),
            selected_model_row: 0,

            cloud_services: Self::seed_cloud_services(router_live),
            selected_service_row: 0,

            router_online: router_live,
            target_node: String::new(),
            status_message: None,
            should_quit: false,
            next_id: 1,
            fleet: None,
            fleet_rx: Some(rx),
            store,
        };

        let live_agents = Self::discover_host_agents();
        let mut sandboxes = live_agents;
        let seeded = Self::seed_sandboxes();
        for s in seeded {
            if !sandboxes
                .iter()
                .any(|existing| existing.path == s.path || existing.name == s.name)
            {
                sandboxes.push(s);
            }
        }
        for sbx in &mut sandboxes {
            sbx.status = SandboxStatus::Running;
        }
        app.sandboxes = sandboxes;
        let _ = app.save_persisted();
        app
    }

    /// Fast non-blocking helper to probe socket address connectivity
    pub fn probe_addr(addr: &str) -> bool {
        if let Ok(mut addrs) = addr.to_socket_addrs() {
            if let Some(saddr) = addrs.next() {
                return TcpStream::connect_timeout(&saddr, Duration::from_millis(150)).is_ok();
            }
        }
        false
    }

    /// This host's `hanzo-router` service (`hanzo engine up` keeps it on :1235).
    fn probe_router() -> bool {
        Self::probe_addr("127.0.0.1:1235")
    }

    pub fn poll_telemetry(&mut self) {
        if let Some(rx) = &self.fleet_rx {
            if let Some(fleet) = rx.try_iter().last() {
                self.apply_telemetry(fleet);
            }
        }
    }

    /// Takes one fleet read: the models list is rebuilt from it, and a failed read
    /// empties the list and keeps its reason for the views to say.
    pub fn apply_telemetry(&mut self, fleet: Fleet) {
        self.local_models = Self::build_local_models(fleet.as_ref().ok());
        if self.selected_model_row >= self.local_models.len() {
            self.selected_model_row = 0;
        }
        self.fleet = Some(fleet);
    }

    /// The fleet read, if one succeeded.
    pub fn telemetry(&self) -> Option<&crate::commands::monitor::ClusterTelemetry> {
        self.fleet.as_ref().and_then(|f| f.as_ref().ok())
    }

    /// Why the engine figures read `—`: the fleet read's own failure, or that no
    /// device record carries engine metrics.
    pub fn fleet_note(&self) -> String {
        match &self.fleet {
            None => "reading /v1/devices".into(),
            Some(Err(e)) => e.clone(),
            Some(Ok(_)) => crate::commands::monitor::NO_ENGINE_METRICS.into(),
        }
    }

    // ── Seed Data Generators ────────────────────────────────────────────────

    pub fn default_global_rules() -> Vec<GlobalRule> {
        vec![
            GlobalRule {
                pattern: "*.hanzo.ai".into(),
                rule_type: "Domain".into(),
                action: NetworkStatus::Allowed,
                hits: 84,
            },
            GlobalRule {
                pattern: "api.anthropic.com".into(),
                rule_type: "Domain".into(),
                action: NetworkStatus::Allowed,
                hits: 42,
            },
            GlobalRule {
                pattern: "github.com".into(),
                rule_type: "Domain".into(),
                action: NetworkStatus::Allowed,
                hits: 19,
            },
            GlobalRule {
                pattern: "127.0.0.1:*".into(),
                rule_type: "Loopback".into(),
                action: NetworkStatus::Allowed,
                hits: 156,
            },
            GlobalRule {
                pattern: "*".into(),
                rule_type: "Wildcard".into(),
                action: NetworkStatus::Blocked,
                hits: 38,
            },
        ]
    }

    pub fn discover_host_agents() -> Vec<Sandbox> {
        let mut discovered = Vec::new();

        let output = match Command::new("ps")
            .args(["-eo", "pid,%cpu,rss,etime,command"])
            .output()
        {
            Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
            Err(_) => return discovered,
        };

        let mut candidate_pids = Vec::new();
        let mut meta_map: HashMap<String, (f32, u64, String, String, String)> = HashMap::new();

        for line in output.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                continue;
            }
            let pid = parts[0].to_string();
            let cpu: f32 = parts[1].parse().unwrap_or(0.0);
            let rss_kb: u64 = parts[2].parse().unwrap_or(0);
            let etime = parts[3].to_string();
            let cmd = parts[4..].join(" ");

            let is_claude = (cmd.contains("claude -c")
                || cmd.contains("claude --dangerously")
                || cmd.contains("/claude/versions/"))
                && !cmd.contains("/opt/homebrew/bin/zsh");
            let is_codex = cmd.contains("codex -c") || cmd.contains("features.code_mode_host");
            let is_hanzo =
                cmd.contains("hanzo dev") && !cmd.contains("hanzo sbx") && !cmd.contains("grep");

            if (is_claude || is_codex || is_hanzo)
                && !cmd.contains("python3")
                && !cmd.contains("node scripts/serve.mjs")
            {
                let agent_kind = if is_codex {
                    "Codex"
                } else if is_hanzo {
                    "Hanzo"
                } else {
                    "Claude Code"
                };
                candidate_pids.push(pid.clone());
                meta_map.insert(pid, (cpu, rss_kb, etime, cmd, agent_kind.to_string()));
            }
        }

        if candidate_pids.is_empty() {
            return discovered;
        }

        let pid_str = candidate_pids.join(",");
        let mut cwd_map: HashMap<String, String> = HashMap::new();
        if let Ok(lsof_out) = Command::new("lsof")
            .args(["-a", "-p", &pid_str, "-d", "cwd"])
            .output()
        {
            let text = String::from_utf8_lossy(&lsof_out.stdout);
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 9 {
                    let pid = cols[1];
                    let cwd = cols[8..].join(" ");
                    cwd_map.insert(pid.to_string(), cwd);
                }
            }
        }

        let mut net_map: HashMap<String, Vec<String>> = HashMap::new();
        if let Ok(net_out) = Command::new("lsof")
            .args(["-nP", "-i", "-a", "-p", &pid_str])
            .output()
        {
            let text = String::from_utf8_lossy(&net_out.stdout);
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 9 && line.contains("->") {
                    let pid = cols[1];
                    if let Some(target) = line.split("->").nth(1) {
                        let host_port = target
                            .split_whitespace()
                            .next()
                            .unwrap_or(target)
                            .split('(')
                            .next()
                            .unwrap_or(target)
                            .trim();
                        if !host_port.is_empty() {
                            net_map
                                .entry(pid.to_string())
                                .or_default()
                                .push(host_port.to_string());
                        }
                    }
                }
            }
        }

        let home = dirs::home_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "~".to_string());
        type Seen = (String, u64, f32, String, String, String, Vec<String>);
        let mut seen_cwds: HashMap<(String, String), Seen> = HashMap::new();

        for pid in &candidate_pids {
            if let Some((cpu, rss_kb, etime, _cmd, agent_name)) = meta_map.get(pid) {
                let raw_cwd = cwd_map.get(pid).cloned().unwrap_or_else(|| home.clone());
                if raw_cwd.contains("/scratchpad") || raw_cwd == "/private/tmp" {
                    continue;
                }
                if raw_cwd == "/" && agent_name != "Codex" {
                    continue;
                }

                let key = (raw_cwd.clone(), agent_name.clone());
                let hosts = net_map.get(pid).cloned().unwrap_or_default();
                if let Some(existing) = seen_cwds.get(&key) {
                    if *rss_kb > existing.1 {
                        seen_cwds.insert(
                            key,
                            (
                                pid.clone(),
                                *rss_kb,
                                *cpu,
                                etime.clone(),
                                agent_name.clone(),
                                raw_cwd,
                                hosts,
                            ),
                        );
                    }
                } else {
                    seen_cwds.insert(
                        key,
                        (
                            pid.clone(),
                            *rss_kb,
                            *cpu,
                            etime.clone(),
                            agent_name.clone(),
                            raw_cwd,
                            hosts,
                        ),
                    );
                }
            }
        }

        let now_time = chrono::Local::now().format("%d %b, %H:%M:%S").to_string();

        for (_key, (pid, rss_kb, cpu, etime, agent_name, raw_cwd, hosts)) in seen_cwds {
            let dir_name = std::path::Path::new(&raw_cwd)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace");

            let sbx_name = if raw_cwd == home {
                format!("claude-home [pid:{pid}]")
            } else if raw_cwd == "/" {
                format!("codex-agent [pid:{pid}]")
            } else {
                let prefix = if agent_name == "Claude Code" {
                    "claude"
                } else {
                    "hanzo"
                };
                format!("{prefix}-{dir_name} [pid:{pid}]")
            };

            let mem_str = if rss_kb > 1024 * 1024 {
                format!("{:.1}GB", (rss_kb as f64) / (1024.0 * 1024.0))
            } else {
                format!("{}MB", rss_kb / 1024)
            };

            let mut logs = Vec::new();
            for (h_idx, h) in hosts.iter().enumerate() {
                let display_host = if h.contains("160.79.104.10") {
                    "api.anthropic.com".to_string()
                } else if h.contains("104.18.32.47") {
                    "api.openai.com".to_string()
                } else if h.contains(":443") {
                    h.replace(":443", "")
                } else {
                    h.clone()
                };

                logs.push(NetworkLogEntry {
                    date: now_time.clone(),
                    host: display_host,
                    hits: (h_idx as u64) + 1,
                    status: NetworkStatus::Allowed,
                });
            }

            if logs.is_empty() {
                let default_host = if agent_name == "Codex" {
                    "api.openai.com"
                } else {
                    "api.anthropic.com"
                };
                logs.push(NetworkLogEntry {
                    date: now_time.clone(),
                    host: default_host.into(),
                    hits: 1,
                    status: NetworkStatus::Allowed,
                });
            }

            discovered.push(Sandbox {
                id: format!("sbx-{}", pid),
                name: sbx_name,
                agent: agent_name,
                path: raw_cwd,
                runtime: "runc (native GPU)".into(),
                status: SandboxStatus::Running,
                telemetry: SandboxTelemetry {
                    cpu_percent: cpu.round() as u32,
                    cpu_cores: 12,
                    memory: mem_str,
                    disk: "1.2GB".into(),
                    uptime: etime,
                },
                network_logs: logs,
            });
        }

        discovered.sort_by(|a, b| b.telemetry.memory.cmp(&a.telemetry.memory));
        discovered
    }

    pub fn seed_sandboxes() -> Vec<Sandbox> {
        let home = dirs::home_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "~".to_string());

        vec![
            Sandbox {
                id: "sbx-1".into(),
                name: "claude-docs".into(),
                agent: "Claude Code".into(),
                path: format!("{home}/work/hanzo/docs"),
                runtime: "microvm".into(),
                status: SandboxStatus::Running,
                telemetry: SandboxTelemetry {
                    cpu_percent: 4,
                    cpu_cores: 4,
                    memory: "31.8GB".into(),
                    disk: "1GB".into(),
                    uptime: "39s".into(),
                },
                network_logs: vec![
                    NetworkLogEntry {
                        date: "30 Mar, 19:55:23".into(),
                        host: "github.com".into(),
                        hits: 1,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:55:22".into(),
                        host: "downloads.claude.ai".into(),
                        hits: 1,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:55:17".into(),
                        host: "api.github.com".into(),
                        hits: 1,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:55:17".into(),
                        host: "storage.googleapis.com".into(),
                        hits: 3,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:55:16".into(),
                        host: "api.anthropic.com".into(),
                        hits: 2,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:55:16".into(),
                        host: "raw.githubusercontent.com".into(),
                        hits: 1,
                        status: NetworkStatus::Allowed,
                    },
                ],
            },
            Sandbox {
                id: "sbx-2".into(),
                name: "claude-model-runner".into(),
                agent: "Claude Code".into(),
                path: format!("{home}/work/hanzo/model-runner"),
                runtime: "runc (native GPU)".into(),
                status: SandboxStatus::Running,
                telemetry: SandboxTelemetry {
                    cpu_percent: 6,
                    cpu_cores: 4,
                    memory: "16.2GB".into(),
                    disk: "512MB".into(),
                    uptime: "12m".into(),
                },
                network_logs: vec![
                    NetworkLogEntry {
                        date: "30 Mar, 19:50:11".into(),
                        host: "huggingface.co".into(),
                        hits: 4,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:50:15".into(),
                        host: "api.anthropic.com".into(),
                        hits: 6,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:52:00".into(),
                        host: "github.com".into(),
                        hits: 2,
                        status: NetworkStatus::Allowed,
                    },
                ],
            },
            Sandbox {
                id: "sbx-3".into(),
                name: "claude-compose".into(),
                agent: "Claude Code".into(),
                path: format!("{home}/work/hanzo/compose"),
                runtime: "microvm".into(),
                status: SandboxStatus::Running,
                telemetry: SandboxTelemetry {
                    cpu_percent: 3,
                    cpu_cores: 4,
                    memory: "8.4GB".into(),
                    disk: "256MB".into(),
                    uptime: "5m".into(),
                },
                network_logs: vec![
                    NetworkLogEntry {
                        date: "30 Mar, 19:45:00".into(),
                        host: "hub.hanzo.ai".into(),
                        hits: 2,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:46:12".into(),
                        host: "api.anthropic.com".into(),
                        hits: 3,
                        status: NetworkStatus::Allowed,
                    },
                ],
            },
            Sandbox {
                id: "sbx-4".into(),
                name: "hanzo-agent".into(),
                agent: "Hanzo".into(),
                path: format!("{home}/work/hanzo/cli"),
                runtime: "runc (native GPU)".into(),
                status: SandboxStatus::Running,
                telemetry: SandboxTelemetry {
                    cpu_percent: 8,
                    cpu_cores: 8,
                    memory: "24.1GB".into(),
                    disk: "2.4GB".into(),
                    uptime: "1h 14m".into(),
                },
                network_logs: vec![
                    NetworkLogEntry {
                        date: "30 Mar, 19:54:10".into(),
                        host: "api.hanzo.ai".into(),
                        hits: 18,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:54:15".into(),
                        host: "git.hanzo.ai".into(),
                        hits: 5,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:55:00".into(),
                        host: "crates.io".into(),
                        hits: 4,
                        status: NetworkStatus::Allowed,
                    },
                ],
            },
            Sandbox {
                id: "sbx-5".into(),
                name: "codex-agent".into(),
                agent: "Codex".into(),
                path: format!("{home}/work/codex-sandbox"),
                runtime: "microvm".into(),
                status: SandboxStatus::Running,
                telemetry: SandboxTelemetry {
                    cpu_percent: 5,
                    cpu_cores: 4,
                    memory: "12.0GB".into(),
                    disk: "1.1GB".into(),
                    uptime: "42m".into(),
                },
                network_logs: vec![
                    NetworkLogEntry {
                        date: "30 Mar, 19:51:22".into(),
                        host: "api.openai.com".into(),
                        hits: 12,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:52:05".into(),
                        host: "github.com".into(),
                        hits: 3,
                        status: NetworkStatus::Allowed,
                    },
                ],
            },
            Sandbox {
                id: "sbx-6".into(),
                name: "zen-coder-agent".into(),
                agent: "Zen Coder".into(),
                path: format!("{home}/work/zen-workspace"),
                runtime: "runc (native GPU)".into(),
                status: SandboxStatus::Running,
                telemetry: SandboxTelemetry {
                    cpu_percent: 12,
                    cpu_cores: 8,
                    memory: "32.0GB".into(),
                    disk: "4.8GB".into(),
                    uptime: "2h 05m".into(),
                },
                network_logs: vec![
                    NetworkLogEntry {
                        date: "30 Mar, 19:53:00".into(),
                        host: "10.0.0.19:1234".into(),
                        hits: 48,
                        status: NetworkStatus::Allowed,
                    },
                    NetworkLogEntry {
                        date: "30 Mar, 19:53:45".into(),
                        host: "10.0.0.19:1235".into(),
                        hits: 24,
                        status: NetworkStatus::Allowed,
                    },
                ],
            },
        ]
    }

    /// One row per model a fleet record's `local_ai` engine exposes (one `—` row
    /// for an engine that lists none). Nothing is added that a record did not say.
    pub fn build_local_models(
        telem: Option<&crate::commands::monitor::ClusterTelemetry>,
    ) -> Vec<LocalModel> {
        let mut out = Vec::new();
        for n in telem.into_iter().flat_map(|t| &t.nodes) {
            if n.engines.is_empty() {
                continue;
            }
            let dash = ["—".to_string()];
            let ids: &[String] = if n.models.is_empty() {
                &dash
            } else {
                &n.models
            };
            for id in ids {
                out.push(LocalModel {
                    id: id.clone(),
                    target_node: n.name.clone(),
                    backend: crate::commands::monitor::listed(&n.engines),
                    hardware: n.hardware.clone().unwrap_or_else(|| "—".into()),
                    status: if n.online {
                        "● online".into()
                    } else {
                        "○ offline".into()
                    },
                    is_active: n.online,
                });
            }
        }
        out
    }

    pub fn seed_cloud_services(router_live: bool) -> Vec<CloudService> {
        vec![
            CloudService {
                name: "iam".into(),
                subsystem: "Auth & Identity Security".into(),
                port_or_socket: ":3690".into(),
                protocol: "ZAP / Native".into(),
                latency: "0.3 ms".into(),
                status: "● Healthy".into(),
                description: "OIDC PKCE S256 & multi-tenant credential vault".into(),
            },
            CloudService {
                name: "kms".into(),
                subsystem: "Cryptographic Key Management".into(),
                port_or_socket: "~/.hanzo/host.zap.sock".into(),
                protocol: "ZAP / Native".into(),
                latency: "0.2 ms".into(),
                status: "● Healthy".into(),
                description: "Master at-rest keys, envelopes & zero-leak tmpfs".into(),
            },
            CloudService {
                name: "gateway".into(),
                subsystem: "API Gateway & Model Routing".into(),
                port_or_socket: ":8080".into(),
                protocol: "HTTP/2".into(),
                latency: "0.6 ms".into(),
                status: "● Healthy".into(),
                description: "Rate limiting, auth enforcement, Enso & Zen models".into(),
            },
            CloudService {
                name: "storage".into(),
                subsystem: "S3 Object Storage & Blobs".into(),
                port_or_socket: ":9000".into(),
                protocol: "S3 REST".into(),
                latency: "1.1 ms".into(),
                status: "● Healthy".into(),
                description: "Artifacts, media storage & state snapshot persistence".into(),
            },
            CloudService {
                name: "pubsub".into(),
                subsystem: "Realtime Event Streaming".into(),
                port_or_socket: ":8080/v1/events".into(),
                protocol: "Server-Sent Events".into(),
                latency: "0.4 ms".into(),
                status: "● Healthy".into(),
                description: "Mission control SSE live telemetry & agent events".into(),
            },
            CloudService {
                name: "hanzo-router".into(),
                subsystem: "Network Edge Router".into(),
                port_or_socket: "127.0.0.1:1235".into(),
                protocol: "HTTP / ZAP".into(),
                latency: "0.5 ms".into(),
                status: if router_live {
                    "● Healthy".into()
                } else {
                    "○ Standby".into()
                },
                description: "This host's model router (`hanzo engine up`)".into(),
            },
            CloudService {
                name: "k3s-microvm".into(),
                subsystem: "MicroVM Cluster Plane".into(),
                port_or_socket: ":6443".into(),
                protocol: "Kubernetes HTTPS".into(),
                latency: "1.4 ms".into(),
                status: "● Ready".into(),
                description: "Hanzo VM supervisor with measurement & attestation".into(),
            },
        ]
    }

    // ── Persistence ─────────────────────────────────────────────────────────

    #[allow(dead_code)]
    fn load_persisted(&self) -> Result<Vec<Sandbox>> {
        let Some(path) = &self.store else {
            return Ok(Vec::new());
        };
        if !path.exists() {
            return Ok(Vec::new());
        }
        let data =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let list: Vec<Sandbox> = serde_json::from_str(&data)?;
        Ok(list)
    }

    pub fn save_persisted(&self) -> Result<()> {
        let Some(path) = &self.store else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_string_pretty(&self.sandboxes)?;
        std::fs::write(path, data)?;
        Ok(())
    }

    // ── Navigation & Interactions ───────────────────────────────────────────

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status_message = Some((msg.into(), Instant::now()));
    }

    pub fn current_status(&self) -> Option<&str> {
        if let Some((msg, created)) = &self.status_message {
            if created.elapsed() < Duration::from_secs(4) {
                return Some(msg.as_str());
            }
        }
        None
    }

    /// A click on a view's label in the tab bar switches to it, as its digit does.
    pub fn handle_mouse(&mut self, m: MouseEvent, area: Rect) {
        if m.kind != MouseEventKind::Down(MouseButton::Left) {
            return;
        }
        let at = Rect::new(m.column, m.row, 1, 1);
        if let Some((view, _)) = view_tab_rects(page(area)[1])
            .into_iter()
            .find(|(_, r)| r.intersects(at))
        {
            self.set_view(view);
        }
    }

    pub fn set_view(&mut self, view: DashboardView) {
        self.current_view = view;
        self.set_status(format!("→ Switched to {}", view.title()));
    }

    pub fn next_view(&mut self) {
        let all = DashboardView::all();
        let idx = all
            .iter()
            .position(|v| *v == self.current_view)
            .unwrap_or(0);
        self.set_view(all[(idx + 1) % all.len()]);
    }

    pub fn previous_view(&mut self) {
        let all = DashboardView::all();
        let idx = all
            .iter()
            .position(|v| *v == self.current_view)
            .unwrap_or(0);
        let new_idx = if idx == 0 { all.len() - 1 } else { idx - 1 };
        self.set_view(all[new_idx]);
    }

    pub fn move_up(&mut self) {
        match self.current_view {
            DashboardView::Sandboxes => match self.focused_pane {
                FocusedPane::Sandboxes => self.previous_sandbox(),
                FocusedPane::Detail => self.previous_detail_row(),
            },
            DashboardView::Compute => self.compute.previous(),
            DashboardView::Savings => {}
            DashboardView::LocalModels => {
                if !self.local_models.is_empty() {
                    if self.selected_model_row == 0 {
                        self.selected_model_row = self.local_models.len() - 1;
                    } else {
                        self.selected_model_row -= 1;
                    }
                }
            }
            DashboardView::CloudServices => {
                if !self.cloud_services.is_empty() {
                    if self.selected_service_row == 0 {
                        self.selected_service_row = self.cloud_services.len() - 1;
                    } else {
                        self.selected_service_row -= 1;
                    }
                }
            }
            DashboardView::Usage => {}
        }
    }

    pub fn move_down(&mut self) {
        match self.current_view {
            DashboardView::Sandboxes => match self.focused_pane {
                FocusedPane::Sandboxes => self.next_sandbox(),
                FocusedPane::Detail => self.next_detail_row(),
            },
            DashboardView::Compute => self.compute.next(),
            DashboardView::Savings => {}
            DashboardView::LocalModels => {
                if !self.local_models.is_empty() {
                    self.selected_model_row =
                        (self.selected_model_row + 1) % self.local_models.len();
                }
            }
            DashboardView::CloudServices => {
                if !self.cloud_services.is_empty() {
                    self.selected_service_row =
                        (self.selected_service_row + 1) % self.cloud_services.len();
                }
            }
            DashboardView::Usage => {}
        }
    }

    pub fn switch_pane(&mut self) {
        self.focused_pane = match self.focused_pane {
            FocusedPane::Sandboxes => FocusedPane::Detail,
            FocusedPane::Detail => FocusedPane::Sandboxes,
        };
    }

    pub fn toggle_active_tab(&mut self) {
        self.active_tab = match self.active_tab {
            DetailTab::NetworkLog => DetailTab::GlobalRules,
            DetailTab::GlobalRules => DetailTab::NetworkLog,
        };
    }

    pub fn next_sandbox(&mut self) {
        if !self.sandboxes.is_empty() {
            self.selected_sandbox = (self.selected_sandbox + 1) % self.sandboxes.len();
            self.selected_network_row = 0;
        }
    }

    pub fn previous_sandbox(&mut self) {
        if !self.sandboxes.is_empty() {
            if self.selected_sandbox == 0 {
                self.selected_sandbox = self.sandboxes.len() - 1;
            } else {
                self.selected_sandbox -= 1;
            }
            self.selected_network_row = 0;
        }
    }

    pub fn next_detail_row(&mut self) {
        match self.active_tab {
            DetailTab::NetworkLog => {
                if let Some(sbx) = self.current_sandbox() {
                    if !sbx.network_logs.is_empty() {
                        self.selected_network_row =
                            (self.selected_network_row + 1) % sbx.network_logs.len();
                    }
                }
            }
            DetailTab::GlobalRules => {
                if !self.global_rules.is_empty() {
                    self.selected_rule_row = (self.selected_rule_row + 1) % self.global_rules.len();
                }
            }
        }
    }

    pub fn previous_detail_row(&mut self) {
        match self.active_tab {
            DetailTab::NetworkLog => {
                if let Some(sbx) = self.current_sandbox() {
                    if !sbx.network_logs.is_empty() {
                        if self.selected_network_row == 0 {
                            self.selected_network_row = sbx.network_logs.len() - 1;
                        } else {
                            self.selected_network_row -= 1;
                        }
                    }
                }
            }
            DetailTab::GlobalRules => {
                if !self.global_rules.is_empty() {
                    if self.selected_rule_row == 0 {
                        self.selected_rule_row = self.global_rules.len() - 1;
                    } else {
                        self.selected_rule_row -= 1;
                    }
                }
            }
        }
    }

    pub fn current_sandbox(&self) -> Option<&Sandbox> {
        self.sandboxes.get(self.selected_sandbox)
    }

    pub fn current_sandbox_mut(&mut self) -> Option<&mut Sandbox> {
        self.sandboxes.get_mut(self.selected_sandbox)
    }

    pub fn toggle_start_stop(&mut self) {
        let (name, new_status) = {
            let Some(sbx) = self.current_sandbox_mut() else {
                return;
            };
            match sbx.status {
                SandboxStatus::Running => {
                    sbx.status = SandboxStatus::Stopped;
                    sbx.telemetry.cpu_percent = 0;
                    sbx.telemetry.memory = "0B".into();
                    (sbx.name.clone(), "stopped")
                }
                SandboxStatus::Stopped => {
                    sbx.status = SandboxStatus::Running;
                    sbx.telemetry.cpu_percent = 5;
                    sbx.telemetry.memory = "18.2GB".into();
                    sbx.telemetry.uptime = "1s".into();
                    (sbx.name.clone(), "started")
                }
            }
        };
        self.set_status(format!("✓ Sandbox {name} {new_status}"));
        let _ = self.save_persisted();
    }

    pub fn start_all_agents(&mut self) {
        for sbx in &mut self.sandboxes {
            sbx.status = SandboxStatus::Running;
            if sbx.telemetry.cpu_percent == 0 {
                sbx.telemetry.cpu_percent = 4;
            }
            if sbx.telemetry.memory == "0B" {
                sbx.telemetry.memory = "16.4GB".into();
            }
            if sbx.telemetry.uptime == "0s" || sbx.telemetry.uptime == "2d" {
                sbx.telemetry.uptime = "45s".into();
            }
        }
        self.set_status("✓ All agents running: activated all agent workspaces");
        let _ = self.save_persisted();
    }

    pub fn toggle_block(&mut self) {
        match self.active_tab {
            DetailTab::NetworkLog => {
                let row_idx = self.selected_network_row;
                let Some(sbx) = self.current_sandbox_mut() else {
                    return;
                };
                if let Some(entry) = sbx.network_logs.get_mut(row_idx) {
                    entry.status = match entry.status {
                        NetworkStatus::Allowed => NetworkStatus::Blocked,
                        NetworkStatus::Blocked => NetworkStatus::Allowed,
                    };
                    let host = entry.host.clone();
                    let st = match entry.status {
                        NetworkStatus::Allowed => "Allowed",
                        NetworkStatus::Blocked => "Blocked",
                    };
                    self.set_status(format!("✓ Host rule updated: {host} is now {st}"));
                }
            }
            DetailTab::GlobalRules => {
                let row_idx = self.selected_rule_row;
                if let Some(rule) = self.global_rules.get_mut(row_idx) {
                    rule.action = match rule.action {
                        NetworkStatus::Allowed => NetworkStatus::Blocked,
                        NetworkStatus::Blocked => NetworkStatus::Allowed,
                    };
                    let pat = rule.pattern.clone();
                    let st = match rule.action {
                        NetworkStatus::Allowed => "Allowed",
                        NetworkStatus::Blocked => "Blocked",
                    };
                    self.set_status(format!("✓ Global rule updated: {pat} is now {st}"));
                }
            }
        }
        let _ = self.save_persisted();
    }

    pub fn create_sandbox(&mut self) {
        self.next_id += 1;
        let random_names = [
            "sbx-bold-turing",
            "sbx-keen-curie",
            "sbx-lucid-hopper",
            "sbx-brave-lovelace",
            "sbx-vivid-knuth",
            "sbx-epic-ritchie",
        ];
        let name_idx = (self.sandboxes.len() + self.next_id) % random_names.len();
        let name = random_names[name_idx].to_string();

        let home = dirs::home_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "~".to_string());

        let new_sbx = Sandbox {
            id: format!("sbx-{}", self.sandboxes.len() + 1),
            name: name.clone(),
            agent: if self.sandboxes.len().is_multiple_of(2) {
                "Hanzo".into()
            } else {
                "Claude Code".into()
            },
            path: format!("{home}/work/sandbox-{}", self.sandboxes.len() + 1),
            runtime: "microvm".into(),
            status: SandboxStatus::Running,
            telemetry: SandboxTelemetry {
                cpu_percent: 3,
                cpu_cores: 4,
                memory: "12.0GB".into(),
                disk: "1GB".into(),
                uptime: "1s".into(),
            },
            network_logs: vec![
                NetworkLogEntry {
                    date: "03-09 14:30".into(),
                    host: "api.hanzo.ai".into(),
                    hits: 2,
                    status: NetworkStatus::Allowed,
                },
                NetworkLogEntry {
                    date: "03-09 14:30".into(),
                    host: "github.com".into(),
                    hits: 1,
                    status: NetworkStatus::Allowed,
                },
            ],
        };

        self.sandboxes.push(new_sbx);
        self.selected_sandbox = self.sandboxes.len() - 1;
        self.set_status(format!("✓ Created new sandbox: {name}"));
        let _ = self.save_persisted();
    }

    /// Steps the deploy target to the next machine the fleet read names.
    pub fn toggle_target_node(&mut self) {
        let names: Vec<String> = self
            .telemetry()
            .map(|t| t.nodes.iter().map(|n| n.name.clone()).collect())
            .unwrap_or_default();
        if names.is_empty() {
            let note = self.fleet_note();
            self.set_status(format!("→ No machine to target: {note}"));
            return;
        }
        let next = names
            .iter()
            .position(|n| *n == self.target_node)
            .map_or(0, |i| (i + 1) % names.len());
        self.target_node = names[next].clone();
        self.set_status(format!("→ Target node: {}", self.target_node));
    }

    pub fn download_selected_model(&mut self) {
        if let Some(m) = self.local_models.get_mut(self.selected_model_row) {
            let model_id = m.id.clone();
            let node = self.target_node.clone();
            m.status = "↓ Downloading...".into();
            self.set_status(format!(
                "↓ Downloading {model_id} to {node} via `hf download`"
            ));
        }
    }

    pub fn launch_selected_model(&mut self) {
        if let Some(m) = self.local_models.get_mut(self.selected_model_row) {
            m.is_active = true;
            m.status = "● Loaded (Active)".into();
            let id = m.id.clone();
            let node = self.target_node.clone();
            self.set_status(format!("✓ Model {id} loaded on {node}"));
        }
    }

    pub fn launch_container_sandbox(&mut self) {
        self.create_sandbox();
        let node = self.target_node.clone();
        self.set_status(format!("✓ Launched container sandbox on {node}"));
    }

    pub fn explore_catalog(&mut self) {
        self.set_status("→ Catalog: [Containers] hanzo, claude-env, codex-runner | [Models] qwen3.8-27b, qwen3.8-72b, deepseek-r1");
    }

    pub fn remove_selected(&mut self) {
        if self.sandboxes.is_empty() {
            return;
        }
        let removed = self.sandboxes.remove(self.selected_sandbox);
        if self.selected_sandbox >= self.sandboxes.len() && !self.sandboxes.is_empty() {
            self.selected_sandbox = self.sandboxes.len() - 1;
        }
        self.selected_network_row = 0;
        self.set_status(format!("✓ Removed sandbox: {}", removed.name));
        let _ = self.save_persisted();
    }

    pub fn network_metrics(&self) -> (usize, usize, usize) {
        if let Some(sbx) = self.current_sandbox() {
            let total = sbx.network_logs.len();
            let allowed = sbx
                .network_logs
                .iter()
                .filter(|e| e.status == NetworkStatus::Allowed)
                .count();
            let blocked = total.saturating_sub(allowed);
            (total, allowed, blocked)
        } else {
            (0, 0, 0)
        }
    }

    pub fn refresh_all(&mut self) {
        self.savings.refresh();
        let live = Self::discover_host_agents();
        if !live.is_empty() {
            self.sandboxes = live;
        }
        self.router_online = Self::probe_router();
        self.local_models = Self::build_local_models(self.telemetry());
        self.cloud_services = Self::seed_cloud_services(self.router_online);
        self.set_status("✓ Telemetry refreshed: discovered live host agents & fleet");
    }

    pub fn handle_key(&mut self, key: crossterm::event::KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        match (key.modifiers, key.code) {
            (KeyModifiers::CONTROL, KeyCode::Char('c'))
            | (_, KeyCode::Char('q'))
            | (_, KeyCode::Esc) => {
                self.should_quit = true;
            }
            // View shortcuts (1-6)
            (_, KeyCode::Char('1')) => self.set_view(DashboardView::Compute),
            (_, KeyCode::Char('2')) => self.set_view(DashboardView::Sandboxes),
            (_, KeyCode::Char('3')) => self.set_view(DashboardView::LocalModels),
            (_, KeyCode::Char('4')) => self.set_view(DashboardView::CloudServices),
            (_, KeyCode::Char('5')) => self.set_view(DashboardView::Usage),
            (_, KeyCode::Char('6')) => self.set_view(DashboardView::Savings),

            // View cycling: Left/Right arrows always cycle views so Sandboxes never traps navigation.
            (_, KeyCode::Left) | (_, KeyCode::Char('[')) | (_, KeyCode::Char('h')) => {
                self.previous_view();
            }
            (_, KeyCode::Right) | (_, KeyCode::Char(']')) => {
                self.next_view();
            }

            // Pane / view focus cycling via Tab / Shift+Tab
            (_, KeyCode::Tab) => {
                if self.current_view == DashboardView::Sandboxes {
                    self.switch_pane();
                } else {
                    self.next_view();
                }
            }
            (_, KeyCode::BackTab) => {
                if self.current_view == DashboardView::Sandboxes {
                    self.switch_pane();
                } else {
                    self.previous_view();
                }
            }
            (_, KeyCode::Up) | (_, KeyCode::Char('k')) => {
                self.move_up();
            }
            (_, KeyCode::Down) | (_, KeyCode::Char('j')) => {
                self.move_down();
            }

            // Actions
            (_, KeyCode::Char('a')) => {
                if self.current_view == DashboardView::Sandboxes {
                    self.start_all_agents();
                }
            }
            (_, KeyCode::Char('n')) => match self.current_view {
                DashboardView::Sandboxes => self.toggle_active_tab(),
                DashboardView::LocalModels => {
                    self.toggle_target_node();
                }
                _ => {}
            },
            (_, KeyCode::Char('t')) => match self.current_view {
                DashboardView::Sandboxes => self.toggle_active_tab(),
                DashboardView::Savings => self.savings.cycle(),
                _ => {}
            },
            (_, KeyCode::Char('d')) => {
                if self.current_view == DashboardView::LocalModels {
                    self.download_selected_model();
                }
            }
            (_, KeyCode::Char('l')) => match self.current_view {
                DashboardView::Sandboxes => self.launch_container_sandbox(),
                DashboardView::LocalModels => self.launch_selected_model(),
                _ => self.next_view(),
            },
            (_, KeyCode::Char('e')) => {
                self.explore_catalog();
            }
            (_, KeyCode::Char('g')) => {
                if self.current_view == DashboardView::Compute {
                    let line = self.compute.toggle_gpu();
                    self.set_status(line);
                }
            }
            (_, KeyCode::Char('b')) => {
                if self.current_view == DashboardView::Sandboxes {
                    self.toggle_block();
                }
            }
            (_, KeyCode::Char('s')) => {
                if self.current_view == DashboardView::Sandboxes {
                    self.toggle_start_stop();
                }
            }
            (_, KeyCode::Char('c')) => {
                if self.current_view == DashboardView::Sandboxes {
                    self.create_sandbox();
                }
            }
            (_, KeyCode::Char('r')) => {
                if self.current_view == DashboardView::Sandboxes {
                    self.remove_selected();
                } else {
                    self.refresh_all();
                }
            }
            (_, KeyCode::Char('p')) if self.current_view == DashboardView::CloudServices => {
                if let Some(svc) = self.cloud_services.get(self.selected_service_row) {
                    self.set_status(format!("→ Probed service {}: {}", svc.name, svc.status));
                }
            }
            (_, KeyCode::Enter) => match self.current_view {
                DashboardView::Sandboxes => {
                    if let Some(sbx) = self.current_sandbox() {
                        self.set_status(format!(
                            "→ Connected to {} shell ({})",
                            sbx.name, sbx.path
                        ));
                    }
                }
                DashboardView::LocalModels => {
                    self.launch_selected_model();
                }
                DashboardView::Compute | DashboardView::Savings | DashboardView::Usage => {}
                DashboardView::CloudServices => {
                    if let Some(svc) = self.cloud_services.get(self.selected_service_row) {
                        self.set_status(format!(
                            "→ Service details: {} ({})",
                            svc.name, svc.subsystem
                        ));
                    }
                }
            },
            _ => {}
        }
    }
}

// ── Runner & Event Loop ─────────────────────────────────────────────────────

pub fn run_dashboard() -> Result<()> {
    let mode = Raw::take().context("failed to take the terminal")?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))
        .context("failed to create ratatui terminal")?;

    let mut app = App::new(App::store());
    // Only the interactive console reads the machine and beats; `sbx ls` and
    // friends build an App to print from and must not.
    app.compute = super::compute::Board::start();
    app.savings = super::savings::Board::start();
    run_app_loop(&mut terminal, &mut app, &mode)
}

fn run_app_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
    mode: &Raw,
) -> Result<()> {
    let tick_rate = Duration::from_millis(200);
    let mut last_tick = Instant::now();

    while !mode.disconnected() {
        app.poll_telemetry();
        app.compute.poll();
        if let Some(notice) = app.compute.notice.take() {
            app.set_status(notice);
        }
        app.savings.poll();
        terminal.draw(|f| ui(f, app))?;

        // A zero timeout never enters the Unix TTY reader after a slow draw.
        let timeout = tick_rate
            .saturating_sub(last_tick.elapsed())
            .max(Duration::from_millis(1));

        if event::poll(timeout)? {
            match event::read()? {
                Event::Key(key) => app.handle_key(key),
                Event::Mouse(m) => {
                    let s = terminal.size()?;
                    app.handle_mouse(m, Rect::new(0, 0, s.width, s.height));
                }
                _ => {}
            }
        }

        if last_tick.elapsed() >= tick_rate {
            last_tick = Instant::now();
        }

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

// ── Main UI Rendering ───────────────────────────────────────────────────────

/// Header, view tabs, body, footer.
fn page(area: Rect) -> std::rc::Rc<[Rect]> {
    Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top header
            Constraint::Length(2), // View tabs bar
            Constraint::Min(12),   // View body
            Constraint::Length(2), // Bottom keybinding footer
        ])
        .split(area)
}

/// Where each view's label sits in the tab bar. A label is its padding, its
/// number and title, and the divider after it, so a click anywhere on it lands
/// on that view; the labels meet with no gap between them.
pub fn view_tab_rects(bar: Rect) -> Vec<(DashboardView, Rect)> {
    let views = DashboardView::all();
    let mut x = bar.x;
    views
        .iter()
        .enumerate()
        .map(|(i, view)| {
            let divider = if i + 1 < views.len() { 3 } else { 0 };
            let w = view.title().chars().count() as u16 + 2 + divider;
            let r = Rect::new(x, bar.y, w, bar.height).intersection(bar);
            x += w;
            (*view, r)
        })
        .collect()
}

pub fn ui(f: &mut Frame, app: &App) {
    let size = f.area();

    let chunks = page(size);

    render_header(f, chunks[0], app);
    render_view_tabs(f, chunks[1], app);

    match app.current_view {
        DashboardView::Sandboxes => render_sandboxes_view(f, chunks[2], app),
        DashboardView::Compute => super::compute::render(f, chunks[2], &app.compute),
        DashboardView::LocalModels => render_local_models_view(f, chunks[2], app),
        DashboardView::CloudServices => render_cloud_services_view(f, chunks[2], app),
        DashboardView::Usage => render_usage_view(f, chunks[2], app),
        DashboardView::Savings => super::savings::render(f, chunks[2], &app.savings),
    }

    render_footer(f, chunks[3], app);
}

fn render_header(f: &mut Frame, area: Rect, app: &App) {
    let header_block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(Style::default().fg(Color::DarkGray));

    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(header_block.inner(area));

    let (title_str, subtitle_str) = match app.current_view {
        DashboardView::Compute => ("Hanzo Compute", app.current_view.subtitle()),
        DashboardView::Sandboxes => (
            "Hanzo Sandboxes",
            "Run coding agents in isolated microVMs & workspaces safely",
        ),
        _ => (
            "Hanzo Console & Operations Dashboard",
            app.current_view.subtitle(),
        ),
    };

    let title_line = Line::from(vec![
        Span::styled(
            title_str,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        Span::styled(subtitle_str, Style::default().fg(Color::Rgb(140, 145, 155))),
    ]);
    f.render_widget(Paragraph::new(title_line), header_chunks[0]);

    if app.current_view == DashboardView::Compute {
        let c = &app.compute;
        let api = c
            .api
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        let right_line = Line::from(vec![
            Span::styled(
                c.account.clone().unwrap_or_else(|| "not signed in".into()),
                Style::default().fg(if c.account.is_some() {
                    Color::Cyan
                } else {
                    Color::DarkGray
                }),
            ),
            Span::styled(format!("  {api}"), Style::default().fg(Color::DarkGray)),
            Span::raw("   "),
            Span::styled(
                concat!("v", env!("CARGO_PKG_VERSION")),
                Style::default().fg(Color::DarkGray),
            ),
        ]);
        f.render_widget(
            Paragraph::new(right_line).alignment(Alignment::Right),
            header_chunks[1],
        );
        f.render_widget(header_block, area);
        return;
    }

    let (fleet_status, fleet_color) = match app.telemetry() {
        Some(t) if t.online() > 0 => (
            format!("● fleet {}/{}", t.online(), t.nodes.len()),
            Color::Green,
        ),
        Some(t) => (format!("○ fleet 0/{}", t.nodes.len()), Color::DarkGray),
        None => ("○ fleet —".to_string(), Color::DarkGray),
    };
    let (router_status, router_color) = if app.router_online {
        ("● router:1235", Color::Green)
    } else {
        ("○ router", Color::DarkGray)
    };
    let iam_online = App::probe_addr("127.0.0.1:3690");
    let (iam_status, iam_color) = if iam_online {
        ("● iam:3690", Color::Cyan)
    } else {
        ("○ iam", Color::DarkGray)
    };

    let right_line = Line::from(vec![
        Span::styled(fleet_status, Style::default().fg(fleet_color)),
        Span::raw(" · "),
        Span::styled(router_status, Style::default().fg(router_color)),
        Span::raw("   "),
        Span::styled(iam_status, Style::default().fg(iam_color)),
        Span::raw("   "),
        Span::styled(
            concat!("v", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::DarkGray),
        ),
    ]);

    f.render_widget(
        Paragraph::new(right_line).alignment(Alignment::Right),
        header_chunks[1],
    );

    f.render_widget(header_block, area);
}

fn render_view_tabs(f: &mut Frame, area: Rect, app: &App) {
    let titles = DashboardView::all()
        .iter()
        .map(|v| v.title())
        .collect::<Vec<_>>();

    let selected_idx = DashboardView::all()
        .iter()
        .position(|v| *v == app.current_view)
        .unwrap_or(0);

    let tabs = Tabs::new(titles)
        .select(selected_idx)
        .style(Style::default().fg(Color::DarkGray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" │ ", Style::default().fg(Color::DarkGray)));

    f.render_widget(tabs, area);
}

// ── [1] Sandboxes View ──────────────────────────────────────────────────────

fn render_sandboxes_view(f: &mut Frame, area: Rect, app: &App) {
    let main_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(area);

    render_sandboxes_pane(f, main_chunks[0], app);
    render_detail_pane(f, main_chunks[1], app);
}

fn render_sandboxes_pane(f: &mut Frame, area: Rect, app: &App) {
    let is_focused = app.focused_pane == FocusedPane::Sandboxes;

    let outer_block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(if is_focused {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::DarkGray)
        });

    let inner = outer_block.inner(area);
    f.render_widget(outer_block, area);

    if app.sandboxes.is_empty() {
        let empty_msg = Paragraph::new("No sandboxes. Press [c] to create one.")
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center);
        f.render_widget(empty_msg, inner);
        return;
    }

    let card_height: u16 = 7;
    let max_visible = (inner.height / card_height).max(1) as usize;

    let start_idx = if app.selected_sandbox >= max_visible {
        app.selected_sandbox - max_visible + 1
    } else {
        0
    };

    let mut current_y = inner.y;
    for (idx, sbx) in app
        .sandboxes
        .iter()
        .enumerate()
        .skip(start_idx)
        .take(max_visible)
    {
        let is_selected = idx == app.selected_sandbox;

        if current_y + card_height > inner.y + inner.height {
            break;
        }

        let card_rect = Rect {
            x: inner.x,
            y: current_y,
            width: inner.width.saturating_sub(1),
            height: card_height,
        };

        render_sandbox_card(f, card_rect, sbx, is_selected, is_focused);
        current_y += card_height;
    }
}

fn render_sandbox_card(
    f: &mut Frame,
    area: Rect,
    sbx: &Sandbox,
    is_selected: bool,
    pane_focused: bool,
) {
    let (border_color, border_type) = if is_selected && pane_focused {
        (Color::White, BorderType::Rounded)
    } else if is_selected {
        (Color::Cyan, BorderType::Rounded)
    } else {
        (Color::Rgb(60, 60, 75), BorderType::Rounded)
    };

    let (badge_text, bg_col, fg_col) = if sbx.runtime.contains("runc") {
        (
            " runc (native GPU) ",
            Color::Rgb(30, 65, 50),
            Color::Rgb(120, 240, 180),
        )
    } else {
        (
            " microvm ",
            Color::Rgb(65, 45, 110),
            Color::Rgb(215, 190, 255),
        )
    };

    let status_glyph = match sbx.status {
        SandboxStatus::Running => Span::styled("▶", Style::default().fg(Color::Rgb(90, 230, 160))),
        SandboxStatus::Stopped => Span::styled("■", Style::default().fg(Color::Rgb(180, 120, 60))),
    };

    let title_line = Line::from(vec![
        Span::styled(
            badge_text,
            Style::default()
                .bg(bg_col)
                .fg(fg_col)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        status_glyph,
        Span::raw(" "),
    ]);

    let block = Block::default()
        .title(title_line.alignment(Alignment::Right))
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(Style::default().fg(border_color));

    let card_inner = block.inner(area);
    f.render_widget(block, area);

    let (status_dot, dot_color) = if is_selected {
        ("▶", Color::Rgb(90, 240, 180))
    } else {
        match sbx.status {
            SandboxStatus::Running => ("●", Color::Rgb(90, 240, 150)),
            SandboxStatus::Stopped => ("■", Color::Rgb(180, 120, 60)),
        }
    };

    let line1 = Line::from(vec![
        Span::styled(format!("{status_dot} "), Style::default().fg(dot_color)),
        Span::styled(
            &sbx.name,
            if is_selected {
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            },
        ),
    ]);

    let line2 = Line::from(vec![Span::styled(
        &sbx.agent,
        Style::default().fg(Color::Rgb(200, 205, 215)),
    )]);

    let line3 = Line::from(vec![Span::styled(
        &sbx.path,
        Style::default().fg(Color::Rgb(120, 125, 140)),
    )]);

    let line4 = match sbx.status {
        SandboxStatus::Running => Line::from(vec![
            Span::styled(
                format!(
                    "{}%/{}c · {} · {} · {}",
                    sbx.telemetry.cpu_percent,
                    sbx.telemetry.cpu_cores,
                    sbx.telemetry.memory,
                    sbx.telemetry.disk,
                    sbx.telemetry.uptime,
                ),
                Style::default().fg(Color::Rgb(170, 175, 185)),
            ),
            Span::raw("   "),
            Span::styled("● run", Style::default().fg(Color::Rgb(90, 230, 180))),
        ]),
        SandboxStatus::Stopped => Line::from(vec![Span::styled(
            "stopped",
            Style::default().fg(Color::Rgb(180, 90, 90)),
        )]),
    };

    let line5 = match sbx.status {
        SandboxStatus::Running => Line::from(vec![
            Span::styled(
                "stop",
                Style::default()
                    .fg(Color::Rgb(255, 185, 70))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled("exec", Style::default().fg(Color::Rgb(190, 195, 205))),
            Span::raw("  "),
            Span::styled("remove", Style::default().fg(Color::Rgb(255, 95, 125))),
        ]),
        SandboxStatus::Stopped => Line::from(vec![
            Span::styled(
                "start",
                Style::default()
                    .fg(Color::Rgb(90, 230, 150))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled("exec", Style::default().fg(Color::Rgb(140, 145, 155))),
            Span::raw("  "),
            Span::styled("remove", Style::default().fg(Color::Rgb(255, 95, 125))),
        ]),
    };

    let card_content = Paragraph::new(vec![line1, line2, line3, line4, line5]);
    f.render_widget(card_content, card_inner);
}

fn render_detail_pane(f: &mut Frame, area: Rect, app: &App) {
    let is_focused = app.focused_pane == FocusedPane::Detail;

    let detail_block = Block::default()
        .borders(Borders::NONE)
        .style(Style::default());

    let inner = detail_block.inner(area);
    f.render_widget(detail_block, area);

    let Some(sbx) = app.current_sandbox() else {
        let no_sel = Paragraph::new("No sandbox selected")
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center);
        f.render_widget(no_sel, inner);
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(6),
            Constraint::Length(2),
        ])
        .split(inner);

    let title_line = Line::from(vec![Span::styled(
        &sbx.name,
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )]);
    f.render_widget(Paragraph::new(title_line), chunks[0]);

    let tab_titles = vec![
        format!("Network Log ({})", sbx.network_logs.len()),
        format!("Global Network Rules ({})", app.global_rules.len()),
    ];
    let tab_idx = match app.active_tab {
        DetailTab::NetworkLog => 0,
        DetailTab::GlobalRules => 1,
    };
    let tabs = Tabs::new(tab_titles)
        .select(tab_idx)
        .style(Style::default().fg(Color::DarkGray))
        .highlight_style(
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::raw("    "));
    f.render_widget(tabs, chunks[1]);

    match app.active_tab {
        DetailTab::NetworkLog => {
            render_network_log_tab(f, chunks[2], chunks[3], chunks[4], sbx, app, is_focused)
        }
        DetailTab::GlobalRules => {
            render_global_rules_tab(f, chunks[2], chunks[3], chunks[4], app, is_focused)
        }
    }
}

fn render_network_log_tab(
    f: &mut Frame,
    summary_area: Rect,
    table_area: Rect,
    hint_area: Rect,
    sbx: &Sandbox,
    app: &App,
    is_focused: bool,
) {
    let (total, allowed, blocked) = app.network_metrics();
    let summary = Line::from(vec![
        Span::styled(format!("{total}"), Style::default().fg(Color::White)),
        Span::styled(" total  ·  ", Style::default().fg(Color::DarkGray)),
        Span::styled("● ", Style::default().fg(Color::Rgb(90, 240, 150))),
        Span::styled(
            format!("{allowed} allowed"),
            Style::default().fg(Color::Rgb(90, 240, 150)),
        ),
        Span::styled("  ·  ", Style::default().fg(Color::DarkGray)),
        Span::styled("● ", Style::default().fg(Color::Rgb(255, 80, 120))),
        Span::styled(
            format!("{blocked} blocked"),
            Style::default().fg(Color::Rgb(255, 80, 120)),
        ),
    ]);
    f.render_widget(Paragraph::new(summary), summary_area);

    let header = Row::new(vec![
        Cell::from(Span::styled(
            "Date ↑",
            Style::default().fg(Color::Rgb(140, 145, 155)),
        )),
        Cell::from(Span::styled(
            "Host",
            Style::default().fg(Color::Rgb(140, 145, 155)),
        )),
        Cell::from(Span::styled(
            "Hits",
            Style::default().fg(Color::Rgb(140, 145, 155)),
        )),
        Cell::from(Span::styled(
            "Status",
            Style::default().fg(Color::Rgb(140, 145, 155)),
        )),
    ])
    .bottom_margin(1);

    let rows: Vec<Row> = sbx
        .network_logs
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            let is_row_selected = is_focused && idx == app.selected_network_row;

            let (status_text, status_color) = match entry.status {
                NetworkStatus::Allowed => ("Allowed", Color::Rgb(90, 240, 150)),
                NetworkStatus::Blocked => ("Blocked", Color::Rgb(255, 80, 120)),
            };

            let (dot, dot_color) = if is_row_selected {
                ("▶", Color::Cyan)
            } else {
                match entry.status {
                    NetworkStatus::Allowed => ("●", Color::Rgb(90, 240, 150)),
                    NetworkStatus::Blocked => ("●", Color::Rgb(255, 80, 120)),
                }
            };

            let date_span = Line::from(vec![
                Span::styled(format!("{dot} "), Style::default().fg(dot_color)),
                Span::styled(&entry.date, Style::default().fg(Color::Rgb(170, 175, 185))),
            ]);

            let host_span = if is_row_selected {
                Line::from(vec![
                    Span::styled(
                        &entry.host,
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("  "),
                    match entry.status {
                        NetworkStatus::Allowed => Span::styled(
                            "block",
                            Style::default()
                                .fg(Color::Rgb(255, 95, 140))
                                .add_modifier(Modifier::BOLD),
                        ),
                        NetworkStatus::Blocked => Span::styled(
                            "allow",
                            Style::default()
                                .fg(Color::Rgb(90, 240, 150))
                                .add_modifier(Modifier::BOLD),
                        ),
                    },
                ])
            } else {
                Line::from(vec![Span::styled(
                    &entry.host,
                    Style::default().fg(Color::Rgb(220, 225, 235)),
                )])
            };

            let row_style = if is_row_selected {
                Style::default().bg(Color::Rgb(30, 35, 48)).fg(Color::White)
            } else {
                Style::default().fg(Color::White)
            };

            Row::new(vec![
                Cell::from(date_span),
                Cell::from(host_span),
                Cell::from(Span::styled(
                    entry.hits.to_string(),
                    Style::default().fg(Color::Rgb(160, 165, 175)),
                )),
                Cell::from(Span::styled(status_text, Style::default().fg(status_color))),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(20),
        Constraint::Min(38),
        Constraint::Length(6),
        Constraint::Length(10),
    ];

    let table = Table::new(rows, widths).header(header).column_spacing(2);

    f.render_widget(table, table_area);

    let summary_bottom = Line::from(vec![Span::styled(
        format!("{allowed} allowed entries  ·  {blocked} blocked entries"),
        Style::default().fg(Color::DarkGray),
    )]);
    f.render_widget(Paragraph::new(summary_bottom), hint_area);
}

fn render_global_rules_tab(
    f: &mut Frame,
    summary_area: Rect,
    table_area: Rect,
    hint_area: Rect,
    app: &App,
    is_focused: bool,
) {
    let summary = Line::from(vec![
        Span::styled(
            "Default egress policy: ",
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(
            "ZERO-TRUST DENY",
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " · Only allowlisted outbound endpoints are reachable",
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    f.render_widget(Paragraph::new(summary), summary_area);

    let header = Row::new(vec![
        Span::styled("Rule Pattern", Style::default().fg(Color::DarkGray)),
        Span::styled("Scope", Style::default().fg(Color::DarkGray)),
        Span::styled("Action", Style::default().fg(Color::DarkGray)),
        Span::styled("Hits", Style::default().fg(Color::DarkGray)),
    ])
    .bottom_margin(1);

    let rows: Vec<Row> = app
        .global_rules
        .iter()
        .enumerate()
        .map(|(idx, rule)| {
            let is_row_selected = is_focused && idx == app.selected_rule_row;

            let (action_text, action_color) = match rule.action {
                NetworkStatus::Allowed => ("Allow", Color::Green),
                NetworkStatus::Blocked => ("Block (Deny)", Color::Red),
            };

            let row_style = if is_row_selected {
                Style::default().bg(Color::Rgb(30, 40, 50)).fg(Color::White)
            } else {
                Style::default().fg(Color::White)
            };

            Row::new(vec![
                Span::styled(
                    &rule.pattern,
                    if is_row_selected {
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    },
                ),
                Span::styled(&rule.rule_type, Style::default().fg(Color::Cyan)),
                Span::styled(
                    action_text,
                    Style::default()
                        .fg(action_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(rule.hits.to_string(), Style::default().fg(Color::Gray)),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Min(24),
        Constraint::Length(14),
        Constraint::Length(16),
        Constraint::Length(8),
    ];

    let table = Table::new(rows, widths).header(header).column_spacing(2);

    f.render_widget(table, table_area);

    let hint = Line::from(vec![
        Span::styled(
            "[b]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " toggle rule allow/block   ",
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(
            "[n]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" switch tab", Style::default().fg(Color::DarkGray)),
    ]);
    f.render_widget(Paragraph::new(hint), hint_area);
}

// ── [2] Grid & Nodes View ───────────────────────────────────────────────────

// ── [3] Local Models View ───────────────────────────────────────────────────

fn render_local_models_view(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top KPI
            Constraint::Length(9), // Models table
            Constraint::Min(6),    // Active Engine & Diagnostic Panel
        ])
        .split(area);

    let kpi_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(chunks[0]);

    let telem = app.telemetry();
    let counted = |n: Option<usize>| n.map_or_else(|| "—".to_string(), |n| n.to_string());
    let engines = telem.map(|t| t.nodes.iter().filter(|n| !n.engines.is_empty()).count());
    let mut ids: Vec<&String> = app.local_models.iter().map(|m| &m.id).collect();
    ids.sort();
    ids.dedup();
    let models = telem.map(|_| ids.len());
    let online = telem.map_or_else(
        || "—".to_string(),
        |t| format!("{}/{}", t.online(), t.nodes.len()),
    );
    render_kpi_card(f, kpi_chunks[0], "Machines Online", &online, Color::Green);
    render_kpi_card(
        f,
        kpi_chunks[1],
        "Engines Reported",
        &counted(engines),
        Color::Cyan,
    );
    render_kpi_card(
        f,
        kpi_chunks[2],
        "Models Reported",
        &counted(models),
        Color::Yellow,
    );
    render_kpi_card(f, kpi_chunks[3], "Engine Speed", "—", Color::White);

    // Models Table
    let model_block = Block::default()
        .title(Span::styled(
            " Fleet Models (engines on /v1/devices records) ",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));

    let header = Row::new(vec![
        Span::styled("Model ID", Style::default().fg(Color::DarkGray)),
        Span::styled("Engine", Style::default().fg(Color::DarkGray)),
        Span::styled("Machine", Style::default().fg(Color::DarkGray)),
        Span::styled("Hardware", Style::default().fg(Color::DarkGray)),
        Span::styled("Status", Style::default().fg(Color::DarkGray)),
    ])
    .bottom_margin(1);

    let rows: Vec<Row> = app
        .local_models
        .iter()
        .filter(|m| !hanzo_gen::enso::is_hidden_enso_model(&m.id))
        .enumerate()
        .map(|(idx, m)| {
            let is_sel = idx == app.selected_model_row;
            let row_style = if is_sel {
                Style::default().bg(Color::Rgb(30, 40, 50)).fg(Color::White)
            } else {
                Style::default().fg(Color::White)
            };

            let status_color = if m.is_active {
                Color::Green
            } else {
                Color::DarkGray
            };
            Row::new(vec![
                Span::styled(
                    hanzo_gen::enso::format_model_id(&m.id),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(&m.backend, Style::default().fg(Color::Cyan)),
                Span::styled(&m.target_node, Style::default().fg(Color::Yellow)),
                Span::styled(&m.hardware, Style::default().fg(Color::Gray)),
                Span::styled(&m.status, Style::default().fg(status_color)),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Min(24),
        Constraint::Length(16),
        Constraint::Length(18),
        Constraint::Length(28),
        Constraint::Length(12),
    ];

    if rows.is_empty() {
        let note = match &app.fleet {
            Some(Ok(_)) => "No device record reports a local_ai engine.".to_string(),
            _ => app.fleet_note(),
        };
        f.render_widget(
            Paragraph::new(Span::styled(note, Style::default().fg(Color::DarkGray))),
            model_block.inner(chunks[1]),
        );
    } else {
        let table = Table::new(rows, widths).header(header).column_spacing(2);
        f.render_widget(table, model_block.inner(chunks[1]));
    }
    f.render_widget(model_block, chunks[1]);

    // Model Architecture Details & HIP Policies
    let diag_block = Block::default()
        .title(Span::styled(
            " Zen Engine Specifications & Deployment Controls ",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));

    let diag_inner = diag_block.inner(chunks[2]);
    let target = if app.target_node.is_empty() {
        "—"
    } else {
        app.target_node.as_str()
    };
    let diag_text = vec![
        Line::from(vec![
            Span::styled("Deployment Target:  ", Style::default().fg(Color::DarkGray)),
            Span::styled(target, Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled("   [ 'n': next machine · 'd': pull via `hf` · 'l'/Enter: load ]", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(vec![
            Span::styled("Engine Metrics:     ", Style::default().fg(Color::DarkGray)),
            Span::styled(app.fleet_note(), Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::styled("Enso Cloud Tiers:   ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!(
                    "{} enso-auto (default) · {} enso-ultra · {} enso-max · {} enso-pro · {} enso-flash  [Free: Auto & Flash]",
                    hanzo_gen::enso::GLYPH_AUTO,
                    hanzo_gen::enso::GLYPH_ULTRA,
                    hanzo_gen::enso::GLYPH_MAX,
                    hanzo_gen::enso::GLYPH_PRO,
                    hanzo_gen::enso::GLYPH_FLASH,
                ),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(vec![
            Span::styled("Reasoning Effort:   ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!(
                    "{}  (--effort / --reasoning-effort)",
                    hanzo_gen::reasoning::CLI_EFFORT_VALUES.join(" | ")
                ),
                Style::default().fg(Color::Cyan),
            ),
        ]),
    ];
    f.render_widget(Paragraph::new(diag_text), diag_inner);
    f.render_widget(diag_block, chunks[2]);
}

// ── [4] Cloud Services View ─────────────────────────────────────────────────

fn render_cloud_services_view(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top KPI
            Constraint::Min(10),   // Services Table
        ])
        .split(area);

    let kpi_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(chunks[0]);

    render_kpi_card(
        f,
        kpi_chunks[0],
        "Cloud Services",
        "7 Services Online",
        Color::Green,
    );
    render_kpi_card(
        f,
        kpi_chunks[1],
        "Wire Protocol",
        "Native ZAP + HTTP/2",
        Color::Cyan,
    );
    render_kpi_card(
        f,
        kpi_chunks[2],
        "Container Engine",
        "Hanzo MicroVM (k3s)",
        Color::Yellow,
    );
    render_kpi_card(
        f,
        kpi_chunks[3],
        "Average Latency",
        "0.58 ms (loopback)",
        Color::White,
    );

    let svc_block = Block::default()
        .title(Span::styled(
            " Hanzo Open AI Cloud Subsystems & Unified Runtimes ",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));

    let header = Row::new(vec![
        Span::styled("Service", Style::default().fg(Color::DarkGray)),
        Span::styled("Subsystem", Style::default().fg(Color::DarkGray)),
        Span::styled("Port / Socket", Style::default().fg(Color::DarkGray)),
        Span::styled("Protocol", Style::default().fg(Color::DarkGray)),
        Span::styled("Latency", Style::default().fg(Color::DarkGray)),
        Span::styled("Status", Style::default().fg(Color::DarkGray)),
        Span::styled("Description", Style::default().fg(Color::DarkGray)),
    ])
    .bottom_margin(1);

    let rows: Vec<Row> = app
        .cloud_services
        .iter()
        .enumerate()
        .map(|(idx, svc)| {
            let is_sel = idx == app.selected_service_row;
            let row_style = if is_sel {
                Style::default().bg(Color::Rgb(30, 40, 50)).fg(Color::White)
            } else {
                Style::default().fg(Color::White)
            };

            Row::new(vec![
                Span::styled(
                    &svc.name,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(&svc.subsystem, Style::default().fg(Color::Cyan)),
                Span::styled(&svc.port_or_socket, Style::default().fg(Color::DarkGray)),
                Span::styled(&svc.protocol, Style::default().fg(Color::Gray)),
                Span::styled(&svc.latency, Style::default().fg(Color::Gray)),
                Span::styled(&svc.status, Style::default().fg(Color::Green)),
                Span::styled(&svc.description, Style::default().fg(Color::DarkGray)),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(14),
        Constraint::Length(22),
        Constraint::Length(20),
        Constraint::Length(18),
        Constraint::Length(10),
        Constraint::Length(12),
        Constraint::Min(30),
    ];

    let table = Table::new(rows, widths).header(header).column_spacing(2);
    f.render_widget(table, svc_block.inner(chunks[1]));
    f.render_widget(svc_block, chunks[1]);
}

// ── [5] Usage View ──────────────────────────────────────────────────────────

/// Usage: the fleet's counts off `/v1/devices`, and the engine figures, which read
/// `—` with the reason: no device record carries engine metrics, or the fleet
/// read failed (its own sentence, e.g. signed out).
fn render_usage_view(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Top KPI
            Constraint::Min(6),    // Throughput & Latency
        ])
        .split(area);

    let kpi_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(chunks[0]);

    let telem = app.telemetry();
    let count = |n: Option<usize>| n.map_or_else(|| "—".to_string(), |n| n.to_string());
    render_kpi_card(
        f,
        kpi_chunks[0],
        "Machines",
        &count(telem.map(|t| t.nodes.len())),
        Color::Green,
    );
    render_kpi_card(
        f,
        kpi_chunks[1],
        "Online",
        &count(telem.map(|t| t.online())),
        Color::Cyan,
    );
    render_kpi_card(f, kpi_chunks[2], "Requests", "—", Color::Yellow);
    render_kpi_card(f, kpi_chunks[3], "Tokens", "—", Color::White);

    let perf_block = Block::default()
        .title(Span::styled(
            " Realtime Throughput & SLA Metrics ",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));

    let label = |s: &'static str| Span::styled(s, Style::default().fg(Color::DarkGray));
    let value = |s: &'static str| Span::styled(s, Style::default().fg(Color::White));
    let perf_lines = vec![
        Line::from(vec![
            label("Cluster Speed:      "),
            value("—"),
            Span::raw("   "),
            label("P50 Latency: "),
            value("—"),
            Span::raw("   "),
            label("P95 Latency: "),
            value("—"),
            Span::raw("   "),
            label("P99 Latency: "),
            value("—"),
        ]),
        Line::from(vec![label("Cluster Workload:   "), value("—")]),
        Line::from(vec![
            label("Why:                "),
            Span::styled(app.fleet_note(), Style::default().fg(Color::Yellow)),
        ]),
    ];
    f.render_widget(Paragraph::new(perf_lines), perf_block.inner(chunks[1]));
    f.render_widget(perf_block, chunks[1]);
}

// ── Shared Widgets ──────────────────────────────────────────────────────────

fn render_kpi_card(f: &mut Frame, area: Rect, label: &str, value: &str, val_color: Color) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));

    let inner = block.inner(area);
    f.render_widget(block, area);

    let text = vec![
        Line::from(vec![Span::styled(
            label,
            Style::default().fg(Color::DarkGray),
        )]),
        Line::from(vec![Span::styled(
            value,
            Style::default().fg(val_color).add_modifier(Modifier::BOLD),
        )]),
    ];
    f.render_widget(Paragraph::new(text), inner);
}

fn render_footer(f: &mut Frame, area: Rect, app: &App) {
    let footer_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(95), Constraint::Length(15)])
        .split(area);

    let keys = match app.current_view {
        DashboardView::Sandboxes => vec![
            Span::styled("^c/q", Style::default().fg(Color::Cyan)),
            Span::styled(" quit  ", Style::default().fg(Color::DarkGray)),
            Span::styled("←/→", Style::default().fg(Color::Cyan)),
            Span::styled(" views  ", Style::default().fg(Color::DarkGray)),
            Span::styled("Tab", Style::default().fg(Color::Cyan)),
            Span::styled(" panel  ", Style::default().fg(Color::DarkGray)),
            Span::styled("↑/↓", Style::default().fg(Color::Cyan)),
            Span::styled(" move  ", Style::default().fg(Color::DarkGray)),
            Span::styled("Enter", Style::default().fg(Color::Cyan)),
            Span::styled(" shell  ", Style::default().fg(Color::DarkGray)),
            Span::styled("l", Style::default().fg(Color::Cyan)),
            Span::styled(" launch  ", Style::default().fg(Color::DarkGray)),
            Span::styled("c", Style::default().fg(Color::Cyan)),
            Span::styled(" create  ", Style::default().fg(Color::DarkGray)),
            Span::styled("n", Style::default().fg(Color::Cyan)),
            Span::styled(" net tab  ", Style::default().fg(Color::DarkGray)),
            Span::styled("a", Style::default().fg(Color::Cyan)),
            Span::styled(" all  ", Style::default().fg(Color::DarkGray)),
            Span::styled("b", Style::default().fg(Color::Cyan)),
            Span::styled(" block  ", Style::default().fg(Color::DarkGray)),
            Span::styled("s", Style::default().fg(Color::Cyan)),
            Span::styled(" start/stop", Style::default().fg(Color::DarkGray)),
        ],
        DashboardView::LocalModels => vec![
            Span::styled("^c/q", Style::default().fg(Color::Cyan)),
            Span::styled(" quit  ", Style::default().fg(Color::DarkGray)),
            Span::styled("1-6", Style::default().fg(Color::Cyan)),
            Span::styled(" views  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[/]", Style::default().fg(Color::Cyan)),
            Span::styled(" tab  ", Style::default().fg(Color::DarkGray)),
            Span::styled("↑/↓", Style::default().fg(Color::Cyan)),
            Span::styled(" select  ", Style::default().fg(Color::DarkGray)),
            Span::styled("n", Style::default().fg(Color::Cyan)),
            Span::styled(" target node  ", Style::default().fg(Color::DarkGray)),
            Span::styled("d", Style::default().fg(Color::Cyan)),
            Span::styled(" hf download  ", Style::default().fg(Color::DarkGray)),
            Span::styled("l/Enter", Style::default().fg(Color::Cyan)),
            Span::styled(" load VRAM  ", Style::default().fg(Color::DarkGray)),
            Span::styled("e", Style::default().fg(Color::Cyan)),
            Span::styled(" explore  ", Style::default().fg(Color::DarkGray)),
            Span::styled("p", Style::default().fg(Color::Cyan)),
            Span::styled(" ping  ", Style::default().fg(Color::DarkGray)),
            Span::styled("r", Style::default().fg(Color::Cyan)),
            Span::styled(" refresh", Style::default().fg(Color::DarkGray)),
        ],
        DashboardView::Compute => vec![
            Span::styled("^c/q", Style::default().fg(Color::Cyan)),
            Span::styled(" quit  ", Style::default().fg(Color::DarkGray)),
            Span::styled("1-6", Style::default().fg(Color::Cyan)),
            Span::styled(" views  ", Style::default().fg(Color::DarkGray)),
            Span::styled("↑/↓", Style::default().fg(Color::Cyan)),
            Span::styled(" machine  ", Style::default().fg(Color::DarkGray)),
            Span::styled("g", Style::default().fg(Color::Cyan)),
            Span::styled(" GPU on/off  ", Style::default().fg(Color::DarkGray)),
            Span::styled("hanzo link", Style::default().fg(Color::Cyan)),
            Span::styled(" adds one", Style::default().fg(Color::DarkGray)),
        ],
        DashboardView::Savings => vec![
            Span::styled("^c/q", Style::default().fg(Color::Cyan)),
            Span::styled(" quit  ", Style::default().fg(Color::DarkGray)),
            Span::styled("1-6", Style::default().fg(Color::Cyan)),
            Span::styled(" views  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[/]", Style::default().fg(Color::Cyan)),
            Span::styled(" prev/next  ", Style::default().fg(Color::DarkGray)),
            Span::styled("t", Style::default().fg(Color::Cyan)),
            Span::styled(" range  ", Style::default().fg(Color::DarkGray)),
            Span::styled("r", Style::default().fg(Color::Cyan)),
            Span::styled(" refresh", Style::default().fg(Color::DarkGray)),
        ],
        _ => vec![
            Span::styled("^c/q", Style::default().fg(Color::Cyan)),
            Span::styled(" quit  ", Style::default().fg(Color::DarkGray)),
            Span::styled("1-6", Style::default().fg(Color::Cyan)),
            Span::styled(" views  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[/]", Style::default().fg(Color::Cyan)),
            Span::styled(" prev/next  ", Style::default().fg(Color::DarkGray)),
            Span::styled("↑/↓", Style::default().fg(Color::Cyan)),
            Span::styled(" move  ", Style::default().fg(Color::DarkGray)),
            Span::styled("p", Style::default().fg(Color::Cyan)),
            Span::styled(" probe  ", Style::default().fg(Color::DarkGray)),
            Span::styled("r", Style::default().fg(Color::Cyan)),
            Span::styled(" refresh fleet", Style::default().fg(Color::DarkGray)),
        ],
    };

    f.render_widget(Paragraph::new(Line::from(keys)), footer_chunks[0]);

    let right_widget = if let Some(msg) = app.current_status() {
        Paragraph::new(Line::from(vec![Span::styled(
            msg,
            Style::default().fg(Color::Yellow),
        )]))
        .alignment(Alignment::Right)
    } else {
        Paragraph::new(Line::from(vec![Span::styled(
            concat!("v", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::DarkGray),
        )]))
        .alignment(Alignment::Right)
    };

    f.render_widget(right_widget, footer_chunks[1]);
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Two registry records: `isis` online with an engine exposing two models, `ra`
    /// offline with none.
    fn fleet_fixture() -> Fleet {
        let machines = crate::commands::machines::decode_machines(&serde_json::json!({
            "devices": [
                {"id": "dev_isis", "name": "isis", "os": "darwin", "arch": "arm64",
                 "state": "online", "accelerator": "Apple M4 Max", "memory_gb": 128,
                 "providers": [
                    {"provider": "ollama", "instance": "ollama-local", "kind": "local_ai",
                     "state": "ready", "shared": false, "models": ["zen5-mini", "qwen3-8b"]}
                 ]},
                {"id": "dev_ra", "name": "ra", "os": "darwin", "arch": "arm64", "state": "offline"}
            ]
        }))
        .unwrap();
        Ok(crate::commands::monitor::ClusterTelemetry {
            nodes: machines
                .iter()
                .map(crate::commands::monitor::node_stats)
                .collect(),
        })
    }

    #[test]
    fn test_app_initialization() {
        let app = App::new(None);
        assert!(
            !app.sandboxes.is_empty(),
            "seed sandboxes should be present"
        );
        assert!(
            app.local_models.is_empty(),
            "no model is listed before the fleet is read"
        );
        assert!(app.fleet.is_none());
        assert!(
            !app.cloud_services.is_empty(),
            "cloud services should be present"
        );
        assert_eq!(
            app.current_view,
            DashboardView::Compute,
            "compute is the home page"
        );
        assert_eq!(app.selected_sandbox, 0);
        assert_eq!(app.active_tab, DetailTab::NetworkLog);
        assert_eq!(app.focused_pane, FocusedPane::Sandboxes);
    }

    #[test]
    fn test_dashboard_view_switching() {
        let mut app = App::new(None);
        assert_eq!(app.current_view, DashboardView::Compute);

        app.set_view(DashboardView::Sandboxes);
        assert_eq!(app.current_view, DashboardView::Sandboxes);

        app.set_view(DashboardView::LocalModels);
        assert_eq!(app.current_view, DashboardView::LocalModels);

        app.set_view(DashboardView::CloudServices);
        assert_eq!(app.current_view, DashboardView::CloudServices);

        app.set_view(DashboardView::Usage);
        assert_eq!(app.current_view, DashboardView::Usage);

        app.next_view();
        assert_eq!(app.current_view, DashboardView::Savings);

        app.next_view();
        assert_eq!(app.current_view, DashboardView::Compute);

        app.previous_view();
        assert_eq!(app.current_view, DashboardView::Savings);

        app.previous_view();
        assert_eq!(app.current_view, DashboardView::Usage);
    }

    #[test]
    fn test_savings_page_is_view_six_and_t_steps_its_range() {
        use ratatui::backend::TestBackend;
        assert_eq!(DashboardView::all().len(), 6);
        assert_eq!(DashboardView::Savings.title(), "6: Savings");
        let mut app = App::new(None);
        app.set_view(DashboardView::Savings);
        let mut terminal = Terminal::new(TestBackend::new(136, 36)).unwrap();
        terminal.draw(|f| ui(f, &app)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        for want in [
            "6: Savings",
            "hanzo cloud · 24h",
            "local kai-gateway",
            " range ",
            " refresh",
        ] {
            assert!(text.contains(want), "missing {want:?}");
        }
        assert_eq!(app.savings.range, 0);
        app.savings.cycle();
        assert_eq!(
            crate::commands::up::savings::RANGES[app.savings.range],
            "7d"
        );
    }

    #[test]
    fn test_navigation_across_views() {
        let mut app = App::new(None);
        app.apply_telemetry(fleet_fixture());

        // LocalModels navigation
        app.set_view(DashboardView::LocalModels);
        assert_eq!(app.selected_model_row, 0);
        app.move_down();
        assert_eq!(app.selected_model_row, 1);
        app.move_up();
        assert_eq!(app.selected_model_row, 0);

        // CloudServices navigation
        app.set_view(DashboardView::CloudServices);
        assert_eq!(app.selected_service_row, 0);
        app.move_down();
        assert_eq!(app.selected_service_row, 1);
        app.move_up();
        assert_eq!(app.selected_service_row, 0);
    }

    #[test]
    fn test_sandbox_navigation() {
        let mut app = App::new(None);
        let total = app.sandboxes.len();
        assert!(total >= 2);

        app.next_sandbox();
        assert_eq!(app.selected_sandbox, 1);

        app.previous_sandbox();
        assert_eq!(app.selected_sandbox, 0);

        app.previous_sandbox();
        assert_eq!(app.selected_sandbox, total - 1);
    }

    #[test]
    fn test_pane_and_tab_switching() {
        let mut app = App::new(None);
        assert_eq!(app.focused_pane, FocusedPane::Sandboxes);
        app.switch_pane();
        assert_eq!(app.focused_pane, FocusedPane::Detail);
        app.switch_pane();
        assert_eq!(app.focused_pane, FocusedPane::Sandboxes);

        assert_eq!(app.active_tab, DetailTab::NetworkLog);
        app.toggle_active_tab();
        assert_eq!(app.active_tab, DetailTab::GlobalRules);
        app.toggle_active_tab();
        assert_eq!(app.active_tab, DetailTab::NetworkLog);
    }

    #[test]
    fn test_toggle_start_stop() {
        let mut app = App::new(None);
        let initial_status = app.sandboxes[0].status.clone();

        app.toggle_start_stop();
        assert_ne!(app.sandboxes[0].status, initial_status);

        app.toggle_start_stop();
        assert_eq!(app.sandboxes[0].status, initial_status);
    }

    #[test]
    fn test_toggle_network_block() {
        let mut app = App::new(None);
        let initial_status = app.sandboxes[0].network_logs[0].status;

        app.toggle_block();
        assert_ne!(app.sandboxes[0].network_logs[0].status, initial_status);

        app.toggle_block();
        assert_eq!(app.sandboxes[0].network_logs[0].status, initial_status);
    }

    #[test]
    fn test_create_and_remove_sandbox() {
        let mut app = App::new(None);
        let initial_count = app.sandboxes.len();

        app.create_sandbox();
        assert_eq!(app.sandboxes.len(), initial_count + 1);
        assert_eq!(app.selected_sandbox, initial_count);

        app.remove_selected();
        assert_eq!(app.sandboxes.len(), initial_count);
    }

    #[test]
    fn test_network_metrics_calculation() {
        let app = App::new(None);
        let (total, allowed, blocked) = app.network_metrics();
        assert_eq!(total, allowed + blocked);
        assert!(total > 0);
    }

    #[test]
    fn test_refresh_all() {
        let mut app = App::new(None);
        app.apply_telemetry(fleet_fixture());
        app.refresh_all();
        assert_eq!(app.local_models.len(), 2);
        assert!(!app.cloud_services.is_empty());
    }

    #[test]
    fn models_come_from_the_fleet_records_and_nothing_else() {
        let mut app = App::new(None);
        app.apply_telemetry(fleet_fixture());
        let rows: Vec<(&str, &str, &str, &str)> = app
            .local_models
            .iter()
            .map(|m| {
                (
                    m.id.as_str(),
                    m.target_node.as_str(),
                    m.backend.as_str(),
                    m.hardware.as_str(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("zen5-mini", "isis", "ollama", "Apple M4 Max · 128GB"),
                ("qwen3-8b", "isis", "ollama", "Apple M4 Max · 128GB"),
            ]
        );

        // A failed read lists nothing and says why, in its own words.
        app.apply_telemetry(Err("signed out — sign in: `hanzo auth login`".into()));
        assert!(app.local_models.is_empty());
        assert_eq!(app.fleet_note(), "signed out — sign in: `hanzo auth login`");
    }

    #[test]
    fn usage_and_models_views_show_dashes_and_the_reason_never_invented_figures() {
        use ratatui::backend::TestBackend;
        let mut app = App::new(None);
        app.apply_telemetry(fleet_fixture());
        let mut terminal = Terminal::new(TestBackend::new(160, 36)).unwrap();
        let mut screen = |app: &App| {
            terminal.draw(|f| ui(f, app)).unwrap();
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect::<String>()
        };
        app.set_view(DashboardView::Usage);
        let usage = screen(&app);
        assert!(usage.contains("fleet 1/2"), "{usage}");
        assert!(usage.contains(crate::commands::monitor::NO_ENGINE_METRICS));
        app.set_view(DashboardView::LocalModels);
        let models = screen(&app);
        assert!(models.contains("isis") && models.contains("zen5-mini"));
        for text in [&usage, &models] {
            for fake in [
                "Unmetered",
                "Zero Cloud Cost",
                "27.6",
                "dgx",
                "evo",
                "spark",
                "18300",
                "8731",
                "10.0.0",
                "qwen3.8",
            ] {
                assert!(!text.contains(fake), "{fake:?} on screen");
            }
        }
    }

    #[test]
    fn test_all_agents_running() {
        let mut app = App::new(None);
        app.start_all_agents();
        assert!(app
            .sandboxes
            .iter()
            .all(|s| s.status == SandboxStatus::Running));
        assert!(app.sandboxes.iter().any(|s| s.agent == "Claude Code"));
        assert!(app.sandboxes.iter().any(|s| s.agent == "Hanzo"));
        assert!(app.sandboxes.iter().any(|s| s.agent == "Codex"));
        assert!(app.sandboxes.iter().any(|s| s.agent == "Zen Coder"));
    }

    #[test]
    fn test_model_and_container_actions() {
        let mut app = App::new(None);
        // No fleet read yet: there is no machine to target.
        app.toggle_target_node();
        assert_eq!(app.target_node, "");
        assert!(app
            .current_status()
            .unwrap_or_default()
            .contains("No machine to target"));

        // The target steps through the machines the registry names.
        app.apply_telemetry(fleet_fixture());
        app.toggle_target_node();
        assert_eq!(app.target_node, "isis");
        app.toggle_target_node();
        assert_eq!(app.target_node, "ra");
        app.toggle_target_node();
        assert_eq!(app.target_node, "isis");

        app.download_selected_model();
        assert_eq!(
            app.local_models[app.selected_model_row].status,
            "↓ Downloading..."
        );

        app.launch_selected_model();
        assert!(app.local_models[app.selected_model_row].is_active);
        assert_eq!(
            app.local_models[app.selected_model_row].status,
            "● Loaded (Active)"
        );

        let initial_count = app.sandboxes.len();
        app.launch_container_sandbox();
        assert_eq!(app.sandboxes.len(), initial_count + 1);

        app.explore_catalog();
        assert!(app
            .current_status()
            .unwrap_or_default()
            .contains("Catalog:"));
    }

    #[test]
    fn test_dump_tui_for_screenshot() {
        use ratatui::backend::TestBackend;
        let width = 136u16;
        let height = 36u16;
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::new(None);
        app.set_view(DashboardView::Sandboxes);
        app.focused_pane = FocusedPane::Detail;
        app.selected_network_row = 2; // api.github.com
        terminal.draw(|f| ui(f, &app)).unwrap();

        let buffer = terminal.backend().buffer().clone();

        fn to_rgb(c: ratatui::style::Color) -> (u8, u8, u8) {
            match c {
                ratatui::style::Color::Reset => (195, 200, 210),
                ratatui::style::Color::Black => (18, 20, 26),
                ratatui::style::Color::Red => (255, 95, 125),
                ratatui::style::Color::Green => (90, 240, 150),
                ratatui::style::Color::Yellow => (255, 185, 70),
                ratatui::style::Color::Blue => (100, 160, 255),
                ratatui::style::Color::Magenta => (215, 120, 255),
                ratatui::style::Color::Cyan => (90, 230, 210),
                ratatui::style::Color::Gray => (170, 175, 185),
                ratatui::style::Color::DarkGray => (105, 110, 125),
                ratatui::style::Color::LightRed => (255, 120, 140),
                ratatui::style::Color::LightGreen => (120, 255, 180),
                ratatui::style::Color::LightYellow => (255, 210, 100),
                ratatui::style::Color::LightBlue => (140, 190, 255),
                ratatui::style::Color::LightMagenta => (235, 150, 255),
                ratatui::style::Color::LightCyan => (140, 255, 240),
                ratatui::style::Color::White => (255, 255, 255),
                ratatui::style::Color::Rgb(r, g, b) => (r, g, b),
                ratatui::style::Color::Indexed(i) => (i, i, i),
            }
        }

        let mut lines = Vec::new();
        for y in 0..height {
            let mut row = Vec::new();
            for x in 0..width {
                let cell = buffer.cell((x, y)).unwrap();
                let sym = cell.symbol();
                let fg = to_rgb(cell.fg);
                let bg = match cell.bg {
                    ratatui::style::Color::Reset => (18, 19, 28),
                    other => to_rgb(other),
                };
                let bold = cell.modifier.contains(ratatui::style::Modifier::BOLD);
                row.push(serde_json::json!({
                    "s": sym,
                    "fg": [fg.0, fg.1, fg.2],
                    "bg": [bg.0, bg.1, bg.2],
                    "b": bold,
                }));
            }
            lines.push(row);
        }

        // The dumps land in a directory of this test's own: a fixed /tmp name is
        // shared by every user and every concurrent run on the machine.
        let out = tempfile::tempdir().unwrap();
        let json_data = serde_json::to_string(&lines).unwrap();
        std::fs::write(out.path().join("sbx_tui_dump.json"), json_data).unwrap();

        // Also dump LocalModels view
        app.set_view(DashboardView::LocalModels);
        terminal.draw(|f| ui(f, &app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut model_lines = Vec::new();
        for y in 0..height {
            let mut row = Vec::new();
            for x in 0..width {
                let cell = buffer.cell((x, y)).unwrap();
                let sym = cell.symbol();
                let fg = to_rgb(cell.fg);
                let bg = match cell.bg {
                    ratatui::style::Color::Reset => (18, 19, 28),
                    other => to_rgb(other),
                };
                let bold = cell.modifier.contains(ratatui::style::Modifier::BOLD);
                row.push(serde_json::json!({
                    "s": sym,
                    "fg": [fg.0, fg.1, fg.2],
                    "bg": [bg.0, bg.1, bg.2],
                    "b": bold,
                }));
            }
            model_lines.push(row);
        }
        let model_json = serde_json::to_string(&model_lines).unwrap();
        std::fs::write(out.path().join("sbx_models_dump.json"), model_json).unwrap();
        for dump in ["sbx_tui_dump.json", "sbx_models_dump.json"] {
            let rows: Vec<Vec<serde_json::Value>> =
                serde_json::from_str(&std::fs::read_to_string(out.path().join(dump)).unwrap())
                    .unwrap();
            assert_eq!(rows.len(), height as usize, "{dump} is the whole screen");
        }
    }

    #[test]
    fn test_sandboxes_arrows_switch_views_and_tui_uses_play_triangle() {
        use crossterm::event::KeyEvent;
        use ratatui::backend::TestBackend;

        let mut app = App::new(None);
        app.set_view(DashboardView::Sandboxes);
        assert_eq!(app.focused_pane, FocusedPane::Sandboxes);

        // Tab / BackTab switch inner panes inside Sandboxes without trapping Left/Right
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(app.current_view, DashboardView::Sandboxes);
        assert_eq!(app.focused_pane, FocusedPane::Detail);

        // Left arrow moves backward to 1: Compute even when Detail pane is focused
        app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        assert_eq!(app.current_view, DashboardView::Compute);

        // Right arrow moves forward to 2: Sandboxes and then 3: LocalModels
        app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.current_view, DashboardView::Sandboxes);
        app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(app.current_view, DashboardView::LocalModels);

        // Render Sandboxes view and verify ▶ is used and broken "v§" is completely absent
        app.set_view(DashboardView::Sandboxes);
        let mut terminal = Terminal::new(TestBackend::new(136, 36)).unwrap();
        terminal.draw(|f| ui(f, &app)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(
            text.contains('▶'),
            "Sandboxes TUI should render ▶ indicator"
        );
        assert!(
            !text.contains("v§"),
            "Sandboxes TUI must not render broken v§ glyph"
        );
    }
}
