//! The console's home: compute, the way sparkDash shows a DGX Spark.
//!
//! One data model for every machine on the page. This machine is read locally
//! every two seconds by a [`Sampler`]; its siblings are the org's run-targets
//! (`GET /v1/agent/targets`), each carrying the SAME `spec` + `metrics` its own
//! heartbeat sent — the rows platform.hanzo.ai draws — and every other machine
//! the person has linked (`GET /v1/devices`), which has no reading but is on
//! the page, online or not. Networks are the org's zero-trust overlay
//! (`GET /v1/network`); accounts are the identities this CLI holds. While the
//! console is open the machine beats, so it is on the platform too.
//!
//! Graphs follow sparkDash: the last 30 samples, GPU util and temperature, CPU
//! temperature, memory, decode and prefill tokens/s. A reading nobody gave is
//! `—`, never 0.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph},
    Frame,
};
use serde::Deserialize;

mod panels;
use panels::{render_machines, render_models, render_top, row_rects};

#[cfg(test)]
pub(crate) mod tests;

use crate::commands::console::lens::{narrow, Entry, Ledger, Lens, Slice};
use crate::commands::product::Seam;
use crate::commands::{machines, network, status};
use crate::config::{Config, ConsoleLayout};
use crate::iam::{paths, store};
use hanzo_gen::context::{self, Gpu, Machine, Metrics, Spec};
use hanzo_gen::sample::Sampler;
use hanzo_gen::{target, Root};

/// How often this machine's local CPU/GPU gauges sample in-memory.
const TICK: Duration = Duration::from_secs(2);
/// Slow cloud reconcile interval (local state + mesh peers push via hanzod SSE).
pub(crate) const FLEET: Duration = Duration::from_secs(30);
const NET_EVERY: u64 = 3;
/// How often `nvidia-smi` is asked about each GPU.
const GPU_EVERY: Duration = Duration::from_secs(3);
/// How long one cloud read may take before the page says so.
const PATIENCE: Duration = Duration::from_secs(10);
/// Points kept per series: twenty minutes of this machine at one every two seconds.
const POINTS: usize = 600;
/// Points an inline sparkline draws.
const TAIL: usize = 16;

/// A run-target as `GET /v1/agent/targets` answers it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Target {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub status: String,
    pub host: String,
    pub spec: Spec,
    pub metrics: Metrics,
    pub metrics_at: Option<String>,
    /// The `/v1/devices` record this target beats for, when the cloud states it
    /// (`deviceId`); the only way a heartbeat joins a registry record.
    pub device_id: Option<String>,
}

/// One zero-trust network as `GET /v1/network` answers it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Network {
    pub id: String,
    pub name: String,
    pub status: String,
    pub nodes: i64,
}

/// One linked machine as `GET /v1/devices` answers it (a device the person
/// linked, whether or not it beats as a run-target), or a hanzod mesh card or
/// k3s node in the same shape.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Linked {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub state: String,
    pub os: String,
    pub arch: String,
    #[serde(alias = "accelerator")]
    pub gpu_model: Option<String>,
    pub last_seen: Option<String>,
}

/// Normalizes `(os, arch)` deterministically into canonical OCI/Go labels so
/// Rust (`macos`/`aarch64`, `linux`/`x86_64`) and Go/k3s (`darwin`/`arm64`,
/// `linux`/`amd64`) sources always match.
pub(crate) fn canonical_os_arch(os: &str, arch: &str) -> (String, String) {
    let norm_os = match os.trim().to_ascii_lowercase().as_str() {
        "macos" | "osx" | "darwin" => "darwin".to_string(),
        "linux" => "linux".to_string(),
        "windows" | "win32" => "windows".to_string(),
        other => other.to_string(),
    };
    let norm_arch = match arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64".to_string(),
        "x86_64" | "amd64" => "amd64".to_string(),
        other => other.to_string(),
    };
    (norm_os, norm_arch)
}

/// One local inference model (either currently loaded in a local server or
/// available on disk in `hanzod`'s catalog).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ModelRow {
    pub id: String,
    pub loaded: bool,
    pub port: Option<u16>,
    pub size_gib: Option<f64>,
}

/// Counts a machine has or may schedule, as its hanzod's mesh card states them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Capacity {
    pub gpus: u64,
    pub cpus: u64,
    pub memory_bytes: u64,
}

/// Where a machine's hanzod answers, what its capacity policy lets
/// schedulers use now (`effective`), and the machine as detected (`physical`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Caps {
    pub host: String,
    pub effective: Capacity,
    pub physical: Capacity,
}

impl Caps {
    /// True while the policy holds back a GPU the machine has.
    pub fn gpu_off(&self) -> bool {
        self.physical.gpus > 0 && self.effective.gpus == 0
    }

    /// What the policy holds back, as `cpu 8/16` and `mem 48/128G`; `full` when nothing.
    pub fn held(&self) -> String {
        let (e, p) = (self.effective, self.physical);
        let mut parts = Vec::new();
        if e.cpus < p.cpus {
            parts.push(format!("cpu {}/{}", e.cpus, p.cpus));
        }
        if e.memory_bytes < p.memory_bytes {
            parts.push(format!(
                "mem {}/{}G",
                e.memory_bytes >> 30,
                p.memory_bytes >> 30
            ));
        }
        if parts.is_empty() {
            "full".into()
        } else {
            parts.join(" ")
        }
    }
}

/// What the background reader sends the page.
pub enum Update {
    Local(Box<Machine>),
    Fleet(Result<Vec<Target>, String>),
    Linked(Result<Vec<Linked>, String>),
    ClusterNodes(Vec<Linked>),
    /// Every mesh card's capacity, by lowercase hostname.
    Caps(HashMap<String, Caps>),
    /// The answer to a GPU toggle: the machine's capacity after it and whether
    /// the GPU is now available, or why it did not change.
    Gpu {
        key: String,
        label: String,
        result: Result<(Caps, bool), String>,
    },
    Models(Vec<ModelRow>),
    /// This machine's GPUs one by one, as `nvidia-smi` reports them.
    Gpus(Box<Gpus>),
    /// What each sibling's own hanzod says of it, by lowercase hostname.
    Peers(HashMap<String, PeerState>),
    Networks(Result<Vec<Network>, String>),
    /// This machine's own `/v1/devices` id, as a link at start answered it, or
    /// why the link failed.
    Device(Result<String, String>),
    Accounts {
        active: Option<String>,
        all: Vec<String>,
        api: String,
    },
}

/// One machine on the page: this one, or a sibling.
#[derive(Debug, Clone, Default)]
pub struct Unit {
    pub key: String,
    /// The name the machine is registered under now.
    pub label: String,
    /// The id of the `/v1/devices` record this row is; `None` for an
    /// unregistered host.
    pub record: Option<String>,
    /// The name its operating system gives it, which k3s nodes, pods and mesh
    /// cards are filed under; it may differ from `label` once a machine is renamed.
    pub host: String,
    pub local: bool,
    pub online: bool,
    /// Unix seconds of the reading; `None` for this machine (it is now).
    pub at: Option<i64>,
    pub spec: Spec,
    pub metrics: Metrics,
    /// Each GPU's own readings: known for this machine only, where `nvidia-smi`
    /// answers. A sibling's heartbeat carries one set for all of its GPUs.
    pub gpus: Gpus,
    /// Why there is no reading of it, when there is none.
    pub reason: Option<&'static str>,
    /// It sent a full reading (this machine's own, or a heartbeat): load, CPU and
    /// GPU figures are known. Without one they are unknown, never zero.
    pub beat: bool,
}

/// The series sparkDash draws, newest last.
#[derive(Debug, Clone, Default)]
pub struct History {
    last: Option<i64>,
    pub gpu: VecDeque<f64>,
    pub gpu_temp: VecDeque<f64>,
    pub cpu_temp: VecDeque<f64>,
    pub mem: VecDeque<f64>,
}

impl History {
    fn push(&mut self, spec: &Spec, m: &Metrics) {
        let put = |q: &mut VecDeque<f64>, v: Option<f64>| {
            if let Some(v) = v.filter(|v| v.is_finite()) {
                q.push_back(v);
                while q.len() > POINTS {
                    q.pop_front();
                }
            }
        };
        put(
            &mut self.gpu,
            (!spec.gpus.is_empty()).then_some(m.gpu_util * 100.0),
        );
        put(&mut self.gpu_temp, m.gpu_temp);
        put(&mut self.cpu_temp, m.cpu_temp);
        put(&mut self.mem, mem_pct(spec, m));
    }
}

/// Where a cloud read stands.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Reading {
    #[default]
    Pending,
    Ok,
    Failed(String),
}

/// The lists on the machines page, in the order focus walks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Pane {
    #[default]
    Machines,
    Models,
    Workloads,
}

impl Pane {
    pub const ALL: [Pane; 3] = [Pane::Machines, Pane::Models, Pane::Workloads];

    pub fn label(self) -> &'static str {
        match self {
            Pane::Machines => "machines",
            Pane::Models => "models",
            Pane::Workloads => "workloads",
        }
    }
}

/// Where the cloud stands for the machines list: reading, or why it is not. Three
/// different things, each with its own short message and never the raw error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cloud {
    Ok,
    /// No account is held.
    SignedOut,
    /// An account is held but its session has ended.
    Expired,
    /// The cloud did not answer.
    Unreachable,
}

impl Cloud {
    /// What a read's failure means: an ended session, or a cloud that did not answer.
    pub fn of_error(err: &str) -> Cloud {
        let low = err.to_ascii_lowercase();
        if [
            "invalid_grant",
            "session has ended",
            "400 bad request",
            "401",
            "unauthorized",
            "not signed in",
            status::SIGNED_OUT,
        ]
        .iter()
        .any(|k| low.contains(k))
        {
            Cloud::Expired
        } else {
            Cloud::Unreachable
        }
    }

    /// The line that says it, or `None` when there is nothing to say.
    pub fn message(self) -> Option<&'static str> {
        match self {
            Cloud::Ok => None,
            Cloud::SignedOut | Cloud::Expired => Some(status::SIGNED_OUT),
            Cloud::Unreachable => Some("cloud not reachable"),
        }
    }

    /// Whether a click on its message starts a sign-in.
    pub fn signs_in(self) -> bool {
        matches!(self, Cloud::SignedOut | Cloud::Expired)
    }
}

/// The compute page's state.
#[derive(Default)]
pub struct Board {
    pub host: String,
    pub local: Option<Machine>,
    pub targets: Vec<Target>,
    pub fleet: Reading,
    /// The `/v1/devices` records, `None` until the registry first answers.
    pub linked: Option<Vec<Linked>>,
    pub links: Reading,
    /// This machine's own `/v1/devices` id, as its last link answered it.
    pub device: Option<String>,
    pub cluster_nodes: Vec<Linked>,
    pub caps: HashMap<String, Caps>,
    /// A line for the status bar, taken by the page once shown.
    pub notice: Option<String>,
    pub models: Vec<ModelRow>,
    pub models_state: Reading,
    pub networks: Vec<Network>,
    pub net: Reading,
    pub account: Option<String>,
    pub accounts: Vec<String>,
    pub api: String,
    pub history: HashMap<String, History>,
    /// The machine in focus: everything below it follows.
    pub selected: usize,
    /// The list that takes the keys.
    pub pane: Pane,
    /// The model and the workload under the cursor, in their filtered lists.
    pub model: usize,
    pub work: usize,
    /// This machine's GPUs one by one.
    pub local_gpus: Gpus,
    /// What each sibling's own hanzod last said, for machines the cloud has no
    /// reading of.
    pub peers: HashMap<String, PeerState>,
    /// The focused machine's GPUs are listed one to a row under its readings.
    pub gpus_open: bool,
    pub panes: Panes,
    /// How each list is narrowed, by `Pane`: the search, facets, sort and history
    /// of that list only.
    pub lens: [Lens; 3],
    /// What runs on this host, pods first among equals; the page ranks it by CPU.
    /// What stopped running stays here, marked done, until the history lets it go.
    pub top: Ledger<TopRow>,
    /// The moment the page reads at; `None` is now. A test sets it.
    pub at: Option<std::time::Instant>,
    rx: Option<Receiver<Update>>,
    tx: Option<Sender<Update>>,
}

/// One running thing in the workloads panel under the machines.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TopRow {
    pub name: String,
    pub kind: String,
    pub host: String,
    pub status: String,
    pub cpu: f32,
    pub mem: f32,
    pub bad: bool,
}

/// What the person has sized by hand: the page's split, as shares of the screen,
/// and the border being dragged.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Panes {
    pub layout: ConsoleLayout,
    drag: Option<Handle>,
}

/// The two borders of the machines page.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Handle {
    /// Between the left column and the workloads.
    Cols,
    /// Between the machines and the models.
    Rows,
}

/// The right column's share of `hanzo up`'s width.
const SIDE_PCT: u16 = 32;
/// The least a pane can be squeezed to on the machines page.
const MIN_W: u16 = 24;
const MIN_H: u16 = 5;
/// Below this many columns the machines page shows one pane at a time.
const COMPACT_W: u16 = 90;

/// Where `hanzo up`'s parts land for an area and a board.
pub struct Grid {
    pub unit: Rect,
    pub cores: Rect,
    pub machines: Rect,
    pub top: Rect,
    pub side: Rect,
    pub per_row: usize,
}

pub fn grid(area: Rect, board: &Board, units: &[Unit]) -> Grid {
    let selected = units.get(board.selected);
    let cores = selected
        .and_then(|u| u.metrics.cores.as_ref())
        .map(|c| c.len())
        .unwrap_or(0);
    let per_row = (area.width.saturating_sub(2) as usize / CORE_CELL).max(1);
    let cores_h = if cores == 0 {
        0
    } else {
        cores.div_ceil(per_row) as u16 + 2
    };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(unit_height(selected, board.gpus_open)),
            Constraint::Length(cores_h),
            Constraint::Min(5),
        ])
        .split(area);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(100 - SIDE_PCT),
            Constraint::Percentage(SIDE_PCT),
        ])
        .split(rows[2]);
    // Machines take the rows they need, with the line under them that says why
    // they are not fresh; the workloads panel takes the rest when there is room
    // for it, otherwise the table keeps the whole column.
    let left = cols[0];
    let (machines, top) = if left.height >= 12 {
        let want = (board.visible(units).len() as u16 + 4).clamp(5, left.height - 5);
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(want), Constraint::Min(5)])
            .split(left);
        (parts[0], parts[1])
    } else {
        (left, Rect::new(left.x, left.bottom(), left.width, 0))
    };
    Grid {
        unit: rows[0],
        cores: rows[1],
        machines,
        top,
        side: cols[1],
        per_row,
    }
}

/// Where the machines page puts its parts: the focused machine's readings as a
/// heading, then the machines over the models in the left column and the
/// workloads down the whole right column. Too narrow for that, one list shows at
/// a time under a strip that picks it; the others have no area.
pub struct Page {
    pub unit: Rect,
    pub machines: Rect,
    pub models: Rect,
    pub workloads: Rect,
    /// The strip that picks the list in the one-list layout.
    pub strip: Option<Rect>,
}

pub fn page(area: Rect, board: &Board, units: &[Unit]) -> Page {
    let unit_h = unit_height(units.get(board.selected), board.gpus_open)
        .min(area.height.saturating_sub(MIN_H));
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(unit_h), Constraint::Min(MIN_H)])
        .split(area);
    let (unit, rest) = (rows[0], rows[1]);
    let none = Rect::new(rest.x, rest.y, 0, 0);
    if rest.width < COMPACT_W || rest.height < 2 * MIN_H {
        let strip = Rect::new(rest.x, rest.y, rest.width, 1);
        let list = Rect::new(
            rest.x,
            rest.y + 1,
            rest.width,
            rest.height.saturating_sub(1),
        );
        let of = |p: Pane| if board.pane == p { list } else { none };
        return Page {
            unit,
            machines: of(Pane::Machines),
            models: of(Pane::Models),
            workloads: of(Pane::Workloads),
            strip: Some(strip),
        };
    }
    let l = board.panes.layout.clamped();
    let left_w = (rest.width as u32 * l.cols as u32 / 100) as u16;
    let left_w = left_w.clamp(MIN_W, rest.width - MIN_W);
    let machines_h = (rest.height as u32 * l.rows as u32 / 100) as u16;
    let machines_h = machines_h.clamp(MIN_H, rest.height - MIN_H);
    Page {
        unit,
        machines: Rect::new(rest.x, rest.y, left_w, machines_h),
        models: Rect::new(
            rest.x,
            rest.y + machines_h,
            left_w,
            rest.height - machines_h,
        ),
        workloads: Rect::new(rest.x + left_w, rest.y, rest.width - left_w, rest.height),
        strip: None,
    }
}

/// Where each list's label sits in the strip of the one-list layout: the labels
/// meet, so a press anywhere on one lands on it.
pub fn strip_cells(strip: Rect) -> Vec<(Pane, Rect)> {
    let mut x = strip.x;
    Pane::ALL
        .iter()
        .map(|&p| {
            let w = p.label().chars().count() as u16 + 2;
            let r = Rect::new(x, strip.y, w, 1).intersection(strip);
            x += w;
            (p, r)
        })
        .collect()
}

impl Board {
    /// A board fed by a background reader on the current tokio runtime. Without a
    /// runtime (a unit test) it is a board nobody feeds.
    pub fn start() -> Board {
        let (tx, rx) = channel();
        let answers = tx.clone();
        let device = Config::load(None).ok().and_then(|c| c.device.id);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if device.is_none() {
                // An install linked before config kept `[device] id` learns it
                // from a link, which prints nothing over the page.
                let found = tx.clone();
                handle.spawn(async move {
                    let mut cfg = Config::load(None).unwrap_or_default();
                    if let Some(id) = machines::host::device_id(&mut cfg).await {
                        let _ = found.send(Update::Device(id.map_err(|e| format!("{e:#}"))));
                    }
                });
            }
            let local = tx.clone();
            handle.spawn(async move {
                let mut sampler = Sampler::new();
                while local
                    .send(Update::Local(Box::new(sampler.machine().await)))
                    .is_ok()
                {
                    tokio::time::sleep(TICK).await;
                }
            });
            let local_probe = tx.clone();
            handle.spawn(async move {
                // Subscribe to hanzod's coalesced SSE stream (`GET /v1/events`) for
                // instant model + mesh peer updates with zero polling. Falls back to
                // bounded probing only if an older hanzod does not expose /v1/events.
                stream_hanzod_events(local_probe).await;
            });
            let peer_probe = tx.clone();
            handle.spawn(async move {
                // Each sibling's own hanzod, for the machines the cloud has no reading of.
                let mut known = HashMap::new();
                loop {
                    let mesh = probe_mesh().await.unwrap_or_default();
                    let hosts: Vec<(String, String)> = parse_mesh_caps(&mesh)
                        .into_iter()
                        .filter(|(_, c)| c.host != "127.0.0.1")
                        .map(|(name, c)| {
                            (name, format!("http://{}", authority(&c.host, HANZOD_PORT)))
                        })
                        .collect();
                    known = probe_peers(&hosts, &known).await;
                    if peer_probe.send(Update::Peers(known.clone())).is_err() {
                        break;
                    }
                    tokio::time::sleep(PEER_EVERY).await;
                }
            });
            let gpu_probe = tx.clone();
            handle.spawn(async move {
                // Each GPU's own readings, where this machine has `nvidia-smi`.
                // The driver and CUDA versions do not change while it runs.
                let versions = probe_versions().await;
                loop {
                    let rows = match probe_gpus().await {
                        GpuProbe::Live(rows) | GpuProbe::Cached(rows) => rows,
                        GpuProbe::Busy => Vec::new(),
                        GpuProbe::Unavailable => break,
                    };
                    let gpus = Gpus {
                        rows,
                        driver: versions.0.clone(),
                        cuda: versions.1.clone(),
                    };
                    if gpu_probe.send(Update::Gpus(Box::new(gpus))).is_err() {
                        break;
                    }
                    tokio::time::sleep(GPU_EVERY).await;
                }
            });
            handle.spawn(async move {
                let mut cfg = Config::load(None).unwrap_or_default();
                let held = store::live(&cfg, paths::DEFAULT_BRAND);
                let active =
                    store::active(&cfg, paths::DEFAULT_BRAND).filter(|id| held.contains(id));
                let api = network::active(&cfg).api.trim_end_matches('/').to_string();
                let _ = tx.send(Update::Accounts {
                    active: active.as_ref().map(|i| format!("{}/{}", i.owner, i.name)),
                    all: held
                        .iter()
                        .map(|i| format!("{}/{}", i.owner, i.name))
                        .collect(),
                    api: api.clone(),
                });
                let root = Root::user();
                let _beat = root.as_ref().filter(|_| active.is_some()).map(|root| {
                    target::beat(
                        crate::commands::dev::Store::host(cfg.clone()),
                        root,
                        paths::DEFAULT_BRAND,
                        &api,
                        &context::machine_id(root),
                        &context::hostname(root),
                    )
                });
                for tick in 0u64.. {
                    if tick % NET_EVERY == 0
                        && tx.send(Update::Networks(networks(&mut cfg).await)).is_err()
                    {
                        break;
                    }
                    if tx.send(Update::Fleet(fleet(&mut cfg).await)).is_err()
                        || tx.send(Update::Linked(linked(&mut cfg).await)).is_err()
                    {
                        break;
                    }
                    tokio::time::sleep(FLEET).await;
                }
            });
        }
        let host = Root::user()
            .map(|r| context::hostname(&r))
            .unwrap_or_default();
        Board {
            host,
            device,
            rx: Some(rx),
            tx: Some(answers),
            ..Default::default()
        }
    }

    /// Take everything the reader has sent since the last frame.
    pub fn poll(&mut self) {
        let updates: Vec<Update> = match &self.rx {
            Some(rx) => rx.try_iter().collect(),
            None => return,
        };
        for u in updates {
            self.apply(u);
        }
    }

    pub fn apply(&mut self, update: Update) {
        match update {
            Update::Local(m) => {
                self.history
                    .entry("local".into())
                    .or_default()
                    .push(&m.spec, &m.metrics);
                self.local = Some(*m);
            }
            Update::Fleet(Ok(targets)) => {
                for t in &targets {
                    let at = seen(t);
                    let h = self.history.entry(t.id.clone()).or_default();
                    if at.is_some() && at != h.last {
                        h.last = at;
                        h.push(&t.spec, &t.metrics);
                    }
                }
                self.targets = targets;
                self.fleet = Reading::Ok;
            }
            Update::Fleet(Err(e)) => self.fleet = Reading::Failed(e),
            Update::Linked(Ok(l)) => {
                self.linked = Some(l);
                self.links = Reading::Ok;
            }
            Update::Linked(Err(e)) => self.links = Reading::Failed(e),
            Update::ClusterNodes(nodes) => self.cluster_nodes = nodes,
            Update::Caps(caps) => self.caps = caps,
            Update::Gpu { key, label, result } => match result {
                Ok((caps, on)) => {
                    self.caps.insert(key, caps);
                    let state = if on { "available" } else { "offline" };
                    self.notice = Some(format!("✓ {label}: GPU {state}"));
                }
                Err(e) => self.notice = Some(format!("✗ {label}: {e}")),
            },
            Update::Models(models) => {
                self.models = models;
                self.models_state = Reading::Ok;
            }
            Update::Gpus(gpus) => self.local_gpus = *gpus,
            Update::Peers(peers) => self.peers = peers,
            Update::Networks(Ok(n)) => {
                self.networks = n;
                self.net = Reading::Ok;
            }
            Update::Networks(Err(e)) => self.net = Reading::Failed(e),
            Update::Device(Ok(id)) => self.device = Some(id),
            Update::Device(Err(e)) => self.notice = Some(format!("✗ this machine: {e}")),
            Update::Accounts { active, all, api } => {
                self.account = active;
                self.accounts = all;
                self.api = api;
            }
        }
        // A refusal outranks the vault: an identity the cloud will not hear is not
        // signed in, whatever the file still holds, and is not listed as an account.
        if self.refused() {
            if let Some(gone) = self.account.take() {
                self.accounts.retain(|a| *a != gone);
            }
        }
        self.selected = self.selected.min(self.units().len().saturating_sub(1));
    }

    /// Whether the cloud answered a read with the refusal of a signed-out identity.
    fn refused(&self) -> bool {
        [&self.fleet, &self.links, &self.models_state, &self.net]
            .into_iter()
            .any(|r| matches!(r, Reading::Failed(e) if e == status::SIGNED_OUT))
    }

    /// A sibling the cloud has no reading of is read off its own hanzod: the memory
    /// it holds and the models it has loaded, with the age of the answer. What no
    /// source gave stays unknown, and a machine with no reading says why.
    fn fill_from_peers(&self, units: &mut [Unit]) {
        let cloud = self.cloud();
        for u in units.iter_mut().filter(|u| !u.beat) {
            let state = self.peers.get(&u.host.to_lowercase());
            if let Some(peer) = state.and_then(|s| s.last.as_ref()) {
                u.metrics.mem_used = peer.ram_used.unwrap_or(0);
                if u.spec.memory == 0 {
                    u.spec.memory = peer.ram_total.unwrap_or(0);
                }
                if u.metrics.model.is_none() && !peer.loaded.is_empty() {
                    u.metrics.model = Some(
                        peer.loaded
                            .iter()
                            .map(|m| m.id.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                    );
                }
                u.at = u.at.max(Some(peer.at));
                u.online |= state.is_some_and(|s| s.reachable);
            }
            u.reason = Some(match (state, cloud) {
                (Some(s), _) if !s.reachable => "not reachable",
                (_, Cloud::SignedOut) => "signed out",
                _ => "no heartbeat",
            });
        }
    }

    /// Every machine, this one first, then the online ones, GPU machines before
    /// the rest. A machine is a `/v1/devices` record and carries the record's
    /// name. What reports a host without naming a record (this machine's own
    /// reading, a heartbeat, a hanzod mesh card, a k3s node) is grouped by the host
    /// name it reports. A group joins a record only by an id this CLI or cloud
    /// vouches for, most trusted first: this machine's own `[device] id`, then
    /// each heartbeat's `deviceId`, newest heartbeat first. A group joins one
    /// record at most and a record one group; a group that joins none is
    /// `unregistered <host>`. Until the registry answers, and while signed out,
    /// the page lists this machine alone, as `this machine`.
    pub fn units(&self) -> Vec<Unit> {
        let mut groups: Vec<Group> = Vec::new();
        let mut claims: Vec<(usize, &str)> = Vec::new();
        if self.local.is_some() {
            let i = group(&mut groups, &self.host);
            groups[i].local = true;
            claims.extend(self.device.as_deref().map(|id| (i, id)));
        }
        let mut beats: Vec<(Option<i64>, usize, &str)> = Vec::new();
        for t in &self.targets {
            let i = group(&mut groups, if t.host.is_empty() { &t.id } else { &t.host });
            let g = &mut groups[i];
            if g.target.is_none_or(|n| seen(n) < seen(t)) {
                g.target = Some(t);
            }
            beats.extend(t.device_id.as_deref().map(|id| (seen(t), i, id)));
        }
        beats.sort_by_key(|&(at, _, _)| std::cmp::Reverse(at));
        claims.extend(beats.into_iter().map(|(_, i, id)| (i, id)));
        for n in &self.cluster_nodes {
            let i = group(&mut groups, &n.name);
            groups[i].nodes.push(n);
        }
        let Some(records) = self.linked.as_deref().filter(|_| !self.cloud().signs_in()) else {
            return groups
                .iter()
                .filter(|g| g.local)
                .map(|g| self.unit(THIS_MACHINE.into(), None, Some(g)))
                .collect();
        };
        let mut joined: Vec<Option<&Linked>> = vec![None; groups.len()];
        for (i, id) in claims {
            if joined[i].is_none() && !joined.iter().flatten().any(|r| r.id == id) {
                joined[i] = records.iter().find(|r| r.id == id);
            }
        }
        // Pass 2: join authenticated Cloud heartbeats (`g.target`) and this
        // machine (`g.local`) to matching records by normalized short hostname
        // when `/v1/agent/targets` omits `device_id` (preferring online records
        // first). Unsigned mesh cards (`ClusterNodes` alone) are never joined
        // by hostname, so a spoofed card cannot claim a linked record.
        let host_key = |s: &str| {
            s.trim()
                .split('.')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        };
        for (i, g) in groups.iter().enumerate() {
            if joined[i].is_some() || (!g.local && g.target.is_none()) {
                continue;
            }
            let key = host_key(&g.host);
            if key.is_empty() {
                continue;
            }
            let best = records
                .iter()
                .filter(|r| !joined.iter().flatten().any(|j| j.id == r.id))
                .filter(|r| host_key(&r.name) == key)
                .max_by_key(|r| {
                    (
                        r.state.eq_ignore_ascii_case("online"),
                        r.last_seen.as_deref(),
                    )
                });
            joined[i] = best;
        }
        let mut live_hosts: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut out: Vec<Unit> = groups
            .iter()
            .zip(&joined)
            .map(|(g, record)| {
                let label = match record {
                    Some(r) => record_name(r),
                    None => g.host.clone(),
                };
                if record.is_some() || g.local || g.target.is_some() {
                    let k = host_key(&g.host);
                    if !k.is_empty() {
                        live_hosts.insert(k);
                    }
                }
                self.unit(label, *record, Some(g))
            })
            .collect();
        // Skip stale offline records whose hostname is already represented by a
        // live authenticated group above; keep distinct offline records visible.
        for r in records
            .iter()
            .filter(|r| !joined.iter().flatten().any(|j| j.id == r.id))
        {
            let name = record_name(r);
            let k = host_key(&name);
            let online = r.state.eq_ignore_ascii_case("online");
            if !online && !k.is_empty() && live_hosts.contains(&k) {
                continue;
            }
            out.push(self.unit(name, Some(r), None));
        }
        let (mut out, mut rest): (Vec<Unit>, Vec<Unit>) = out.into_iter().partition(|u| u.local);
        self.fill_from_peers(&mut rest);
        rest.sort_by(|a, b| {
            (
                !a.online,
                a.spec.gpus.is_empty(),
                a.label.as_str(),
                std::cmp::Reverse(a.at),
            )
                .cmp(&(
                    !b.online,
                    b.spec.gpus.is_empty(),
                    b.label.as_str(),
                    std::cmp::Reverse(b.at),
                ))
        });
        out.extend(rest);
        out
    }

    /// One row: a registry record, what reported its host, or both. This
    /// machine's own reading outranks its heartbeat; a sibling's newest heartbeat
    /// is its reading; the record, then the mesh and k3s, fill what that left
    /// blank.
    fn unit(&self, label: String, record: Option<&Linked>, seen_as: Option<&Group>) -> Unit {
        let none = Group::default();
        let g = seen_as.unwrap_or(&none);
        let local = self.local.as_ref().filter(|_| g.local);
        let (mut spec, metrics) = match (local, g.target) {
            (Some(m), _) => (m.spec.clone(), m.metrics.clone()),
            (None, Some(t)) => (t.spec.clone(), t.metrics.clone()),
            (None, None) => Default::default(),
        };
        let others: Vec<&Linked> = record.into_iter().chain(g.nodes.iter().copied()).collect();
        for l in &others {
            if spec.os.is_empty() {
                spec.os = l.os.clone();
            }
            if spec.arch.is_empty() {
                spec.arch = l.arch.clone();
            }
            if spec.gpus.is_empty() {
                if let Some(model) = l.gpu_model.as_deref().filter(|s| !s.trim().is_empty()) {
                    spec.gpus.push(Gpu {
                        vendor: String::new(),
                        model: model.to_string(),
                        memory: 0,
                    });
                }
            }
        }
        (spec.os, spec.arch) = canonical_os_arch(&spec.os, &spec.arch);
        let key = if local.is_some() {
            "local".to_string()
        } else {
            g.target
                .map(|t| t.id.clone())
                .or_else(|| record.map(|r| r.id.clone()))
                .or_else(|| g.nodes.first().map(|n| n.id.clone()))
                .unwrap_or_default()
        };
        Unit {
            key,
            label,
            record: record.map(|r| r.id.clone()),
            host: g.host.clone(),
            local: local.is_some(),
            online: local.is_some()
                || g.target.is_some_and(|t| t.status == "online")
                || others.iter().any(|l| l.state == "online"),
            at: if local.is_some() {
                None
            } else {
                others
                    .iter()
                    .map(|l| linked_at(l))
                    .chain(g.target.map(seen))
                    .max()
                    .flatten()
            },
            spec,
            metrics,
            gpus: if local.is_some() {
                self.local_gpus.clone()
            } else {
                Gpus::default()
            },
            reason: None,
            beat: local.is_some() || g.target.is_some_and(|t| t.metrics_at.is_some()),
        }
    }

    /// `g`: flips this machine's GPU between available and offline on its own
    /// hanzod, on loopback (see [`flip_gpu`]). A sibling is refused: its address
    /// comes from a mesh card nobody signed, and the PUT carries the person's
    /// bearer. Returns the line to show now; the answer arrives as a notice.
    pub fn toggle_gpu(&mut self) -> String {
        let units = self.units();
        match units.get(self.selected) {
            Some(u) => self.toggle_gpu_of(u),
            None => "no machine selected".into(),
        }
    }

    /// The same for a machine that was chosen, which is not always the one the
    /// cursor is on: a dialog asked about this one.
    pub fn toggle_gpu_of(&mut self, u: &Unit) -> String {
        let label = u.label.clone();
        if !u.local {
            return format!("{label}: GPU toggle is local only until hanzod signs its cards");
        }
        let key = u.host.to_lowercase();
        let Some(caps) = self.caps.get(&key).filter(|c| loopback(&c.host)).cloned() else {
            return format!("{label}: not on the hanzod mesh");
        };
        if caps.physical.gpus == 0 {
            return format!("{label}: no GPU");
        }
        let (Some(tx), Ok(rt)) = (self.tx.clone(), tokio::runtime::Handle::try_current()) else {
            return format!("{label}: the console is not reading machines");
        };
        let line = format!("→ {label}: switching GPU…");
        rt.spawn(async move {
            let mut cfg = Config::load(None).unwrap_or_default();
            let bearer = crate::commands::daemon::bearer(&mut cfg)
                .await
                .unwrap_or_default();
            let url = format!(
                "http://{}/v1/node/capacity",
                authority(&caps.host, HANZOD_PORT)
            );
            let result = flip_gpu(&url, &bearer)
                .await
                .map(|(effective, physical, on)| {
                    (
                        Caps {
                            host: caps.host,
                            effective,
                            physical,
                        },
                        on,
                    )
                });
            let _ = tx.send(Update::Gpu { key, label, result });
        });
        line
    }

    /// The moment the lists are read at.
    pub fn now(&self) -> std::time::Instant {
        self.at.unwrap_or_else(std::time::Instant::now)
    }

    /// Takes what runs now; what stopped stays as done.
    pub fn set_top(&mut self, rows: Vec<TopRow>) {
        let now = self.now();
        self.top.observe(now, rows);
    }

    /// The machines the machines list's lens leaves, best first. The words of its
    /// search are matched fuzzily, except `gpu:5090`, which matches a GPU by name,
    /// and `mem:discrete` (or `unified`, `none`), which matches how its GPUs hold
    /// memory.
    pub fn slice_units(&self, units: &[Unit]) -> Slice {
        let lens = &self.lens[Pane::Machines as usize];
        let (special, plain): (Vec<&str>, Vec<&str>) = lens
            .query
            .split_whitespace()
            .partition(|w| w.starts_with("gpu:") || w.starts_with("mem:"));
        let keep: Vec<usize> = (0..units.len())
            .filter(|&i| {
                special
                    .iter()
                    .all(|w| units[i].special(&w.to_ascii_lowercase()))
            })
            .collect();
        let narrowed = Lens {
            query: plain.join(" "),
            ..lens.clone()
        };
        let s = narrow(
            keep.iter().map(|&i| (&units[i], None)),
            &narrowed,
            self.now(),
        );
        Slice {
            ids: s.ids.iter().map(|&k| keep[k]).collect(),
            ..s
        }
    }

    /// Indices of the machines the lens leaves, in the order to list them.
    pub fn visible(&self, units: &[Unit]) -> Vec<usize> {
        self.slice_units(units).ids
    }

    /// Where the cloud stands: signed out, session ended, not answering, or well.
    pub fn cloud(&self) -> Cloud {
        // The accounts are read once at the start; until then there is nothing to say.
        if !self.api.is_empty() && self.account.is_none() {
            return Cloud::SignedOut;
        }
        match (&self.fleet, &self.links) {
            (Reading::Failed(e), _) | (_, Reading::Failed(e)) => Cloud::of_error(e),
            _ => Cloud::Ok,
        }
    }

    /// The machine in focus.
    pub fn machine(&self) -> Option<Unit> {
        self.units().into_iter().nth(self.selected)
    }

    /// Keeps the cursors where the lists have rows: a filter that hides the
    /// machine in focus moves focus to the first one it shows.
    pub fn settle(&mut self) {
        let units = self.units();
        let vis = self.visible(&units);
        if let Some(&i) = vis.first().filter(|_| !vis.contains(&self.selected)) {
            self.select(i);
        }
        let u = units.get(self.selected);
        let models = u.map_or(0, |u| self.shown_models(u).len());
        self.model = self.model.min(models.saturating_sub(1));
        self.work = self.work.min(self.workloads(u).len().saturating_sub(1));
    }

    /// Puts a machine in focus; the lists under it start from their top.
    pub fn select(&mut self, i: usize) {
        if self.selected != i {
            self.selected = i;
            self.model = 0;
            self.work = 0;
        }
    }

    /// What `u` serves and holds: this machine's catalog, with the model its
    /// engine reports if the catalog lacks it; a sibling has only the model it
    /// reports. Each row says whether it is loaded.
    pub fn models_of(&self, u: &Unit) -> Vec<ModelRow> {
        let mut rows = if u.local {
            self.models.clone()
        } else {
            Vec::new()
        };
        if let Some(id) = u.metrics.model.as_deref().map(canonical_model_id) {
            if !rows.iter().any(|m| m.id.eq_ignore_ascii_case(&id)) {
                rows.insert(
                    0,
                    ModelRow {
                        id,
                        loaded: true,
                        port: None,
                        size_gib: None,
                    },
                );
            }
        }
        rows
    }

    /// `models_of`, narrowed by the models list's lens, with what it left.
    pub fn slice_models(&self, u: &Unit) -> (Vec<ModelRow>, Slice) {
        let rows = self.models_of(u);
        let s = narrow(
            rows.iter().map(|r| (r, None)),
            &self.lens[Pane::Models as usize],
            self.now(),
        );
        (s.ids.iter().map(|&i| rows[i].clone()).collect(), s)
    }

    pub fn shown_models(&self, u: &Unit) -> Vec<ModelRow> {
        self.slice_models(u).0
    }

    /// What runs on `u` (everything when no machine is in focus), narrowed by the
    /// workloads list's lens; ranked by CPU unless it is sorted another way.
    pub fn slice_work(&self, u: Option<&Unit>) -> (Vec<&TopRow>, Slice) {
        let mut entries: Vec<&Entry<TopRow>> = self
            .top
            .entries
            .iter()
            .filter(|e| u.is_none_or(|u| u.runs(&e.row.host)))
            .collect();
        entries.sort_by(|a, b| {
            b.row
                .cpu
                .partial_cmp(&a.row.cpu)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.row.name.cmp(&b.row.name))
        });
        let s = narrow(
            entries.iter().map(|e| (&e.row, e.done_since)),
            &self.lens[Pane::Workloads as usize],
            self.now(),
        );
        (s.ids.iter().map(|&i| &entries[i].row).collect(), s)
    }

    pub fn workloads(&self, u: Option<&Unit>) -> Vec<&TopRow> {
        self.slice_work(u).0
    }

    /// How many rows the focused list has, and the row its cursor is on.
    fn cursor(&self, units: &[Unit]) -> (usize, Option<usize>) {
        let u = units.get(self.selected);
        match self.pane {
            Pane::Machines => {
                let vis = self.visible(units);
                (vis.len(), vis.iter().position(|&i| i == self.selected))
            }
            Pane::Models => (
                u.map_or(0, |u| self.shown_models(u).len()),
                Some(self.model),
            ),
            Pane::Workloads => (self.workloads(u).len(), Some(self.work)),
        }
    }

    /// Moves the focused list's cursor `by` rows, wrapping.
    pub fn step(&mut self, by: isize) {
        self.walk(by, true);
    }

    /// Moves the focused list's cursor `by` rows; at an end it wraps or stops.
    pub fn walk(&mut self, by: isize, wrap: bool) {
        let units = self.units();
        let (len, at) = self.cursor(&units);
        if len == 0 {
            return;
        }
        let to = match at {
            Some(p) if wrap => (p as isize + by).rem_euclid(len as isize) as usize,
            Some(p) => (p as isize + by).clamp(0, len as isize - 1) as usize,
            None => 0,
        };
        self.go(&units, to);
    }

    /// Puts the focused list's cursor on its `to`th row.
    fn go(&mut self, units: &[Unit], to: usize) {
        match self.pane {
            Pane::Machines => {
                if let Some(&i) = self.visible(units).get(to) {
                    self.select(i);
                }
            }
            Pane::Models => self.model = to,
            Pane::Workloads => self.work = to,
        }
    }

    pub fn next(&mut self) {
        self.step(1);
    }

    pub fn previous(&mut self) {
        self.step(-1);
    }

    pub fn first(&mut self) {
        let units = self.units();
        self.go(&units, 0);
    }

    pub fn last(&mut self) {
        let units = self.units();
        let (len, _) = self.cursor(&units);
        self.go(&units, len.saturating_sub(1));
    }

    /// Focus moves to the next list (`by` 1) or the one before (`by` -1).
    pub fn focus(&mut self, by: isize) {
        let at = Pane::ALL.iter().position(|&p| p == self.pane).unwrap_or(0) as isize;
        self.pane = Pane::ALL[(at + by).rem_euclid(Pane::ALL.len() as isize) as usize];
    }

    /// Resizes the focused list by keyboard, in steps of five percent of the
    /// screen: `dx` widens it (negative narrows), `dy` makes it taller. The
    /// workloads fill their column, so only their width moves.
    pub fn resize(&mut self, dx: i16, dy: i16) {
        let l = &mut self.panes.layout;
        let (cols, rows) = match self.pane {
            Pane::Machines => (dx, dy),
            Pane::Models => (dx, -dy),
            Pane::Workloads => (-dx, 0),
        };
        l.cols = (l.cols as i16 + cols * 5).max(0) as u16;
        l.rows = (l.rows as i16 + rows * 5).max(0) as u16;
        *l = l.clamped();
    }

    /// The split the person sized, to keep.
    pub fn layout(&self) -> ConsoleLayout {
        self.panes.layout
    }

    /// Puts the split back to what it was kept as, or to the default.
    pub fn set_layout(&mut self, layout: ConsoleLayout) {
        self.panes.layout = layout.clamped();
    }

    /// Every row the machines page draws, by the cell it sits in, then each
    /// list's frame. A row's number is the machine's place among all machines, or
    /// the model's or workload's place in its list.
    pub fn hits(&self, area: Rect) -> Vec<(Rect, Pane, Option<usize>)> {
        let units = self.units();
        let g = page(area, self, &units);
        let unit = units.get(self.selected);
        let vis = self.visible(&units);
        let pos = vis.iter().position(|&i| i == self.selected).unwrap_or(0);
        let models: Vec<usize> = (0..unit.map_or(0, |u| self.shown_models(u).len())).collect();
        let work: Vec<usize> = (0..self.workloads(unit).len()).collect();
        let mut out: Vec<(Rect, Pane, Option<usize>)> = g
            .strip
            .map(|r| {
                strip_cells(r)
                    .into_iter()
                    .map(|(p, r)| (r, p, None))
                    .collect()
            })
            .unwrap_or_default();
        for (pane, panel, head, ids, at) in [
            (Pane::Machines, g.machines, 1, vis, pos),
            (Pane::Models, g.models, 0, models, self.model),
            (Pane::Workloads, g.workloads, 1, work, self.work),
        ] {
            out.extend(
                row_rects(panel, head, &ids, at)
                    .into_iter()
                    .map(|(r, id)| (r, pane, Some(id))),
            );
        }
        out.extend(
            [
                (g.machines, Pane::Machines, None),
                (g.models, Pane::Models, None),
                (g.workloads, Pane::Workloads, None),
            ]
            .into_iter()
            .filter(|(r, ..)| r.area() > 0),
        );
        out
    }

    /// The two GPU lines of the focused machine's heading, when it has several:
    /// a press on them opens or closes the list of GPUs.
    pub fn gpus_hit(&self, area: Rect) -> Option<Rect> {
        let units = self.units();
        let u = units.get(self.selected)?;
        if u.gpu_rows().len() < 2 {
            return None;
        }
        let g = page(area, self, &units);
        let inner = Rect::new(
            g.unit.x + 1,
            g.unit.y + 1,
            g.unit.width.saturating_sub(2),
            g.unit.height.saturating_sub(2),
        );
        Some(Rect::new(
            inner.x,
            inner.y,
            inner.width / 2,
            2.min(inner.height),
        ))
    }

    /// A press on a row puts the cursor on it (on a machine, the whole page goes
    /// to it); a press on a frame only gives that list the keys.
    pub fn press(&mut self, pane: Pane, row: Option<usize>) {
        self.pane = pane;
        match (pane, row) {
            (Pane::Machines, Some(i)) => self.select(i),
            (Pane::Models, Some(i)) => self.model = i,
            (Pane::Workloads, Some(i)) => self.work = i,
            _ => {}
        }
    }

    /// The two borders of the page are handles: a press on a border or on the cell
    /// beside it holds it, a drag moves it, and the ratio follows live. It says
    /// what `m` was to a drag, so the caller can keep the split on release.
    pub fn drag(&mut self, m: MouseEvent, area: Rect) -> Drag {
        let units = self.units();
        let g = page(area, self, &units);
        let (x, y) = (m.column, m.row);
        let rest = Rect::new(
            area.x,
            g.unit.bottom(),
            area.width,
            area.height.saturating_sub(g.unit.height),
        );
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) if g.strip.is_none() => {
                let side = (g.workloads.x.saturating_sub(1)..=g.workloads.x).contains(&x)
                    && (rest.y..rest.bottom()).contains(&y);
                let between = (g.models.y.saturating_sub(1)..=g.models.y).contains(&y)
                    && (g.machines.x..g.machines.right()).contains(&x);
                self.panes.drag = if side {
                    Some(Handle::Cols)
                } else if between {
                    Some(Handle::Rows)
                } else {
                    None
                };
                if self.panes.drag.is_some() {
                    Drag::Held
                } else {
                    Drag::None
                }
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                let Some(handle) = self.panes.drag else {
                    return Drag::None;
                };
                let share = |at: u16, from: u16, of: u16| {
                    (at.saturating_sub(from) as u32 * 100 / of.max(1) as u32) as u16
                };
                match handle {
                    Handle::Cols => self.panes.layout.cols = share(x, rest.x, rest.width),
                    Handle::Rows => self.panes.layout.rows = share(y, rest.y, rest.height),
                }
                self.panes.layout = self.panes.layout.clamped();
                Drag::Held
            }
            MouseEventKind::Up(_) if self.panes.drag.take().is_some() => Drag::Released,
            _ => Drag::None,
        }
    }
}

/// What a mouse event was to a border drag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drag {
    /// Not part of one.
    None,
    /// A border is held: pressed, or moving.
    Held,
    /// The border was let go: the split is final.
    Released,
}

impl Unit {
    /// Whether one `gpu:` or `mem:` word (lowercase) of a search matches this machine.
    fn special(&self, word: &str) -> bool {
        let has = |text: &str| {
            text.to_ascii_lowercase()
                .contains(word.split_once(':').map_or(word, |w| w.1))
        };
        match word.split_once(':') {
            Some(("gpu", _)) => {
                has(&gpu_name(&self.spec)) || self.gpus.rows.iter().any(|g| has(&g.name))
            }
            Some(("mem", kind)) => {
                let is = match self.memory_kind() {
                    Some(MemoryKind::Discrete) => "discrete",
                    Some(MemoryKind::Unified) => "unified",
                    None => "none",
                };
                is == kind
            }
            _ => true,
        }
    }

    /// Tokens a second this machine decodes for `model`, while it is the one it serves.
    pub fn rate(&self, model: &str) -> Option<f64> {
        self.metrics
            .model
            .as_deref()
            .map(canonical_model_id)
            .filter(|id| id == model)
            .and(self.metrics.decode)
            .filter(|d| *d > 0.0)
    }

    /// Whether something filed under `host` (a k3s node, a pod's node, a mesh
    /// card) runs on this machine: the host name it reported, never its label.
    pub fn runs(&self, host: &str) -> bool {
        !self.host.is_empty() && host.eq_ignore_ascii_case(&self.host)
    }

    /// Whether `--machine <want>` picks this row: its label, case aside, or the
    /// id of its `/v1/devices` record.
    pub fn named(&self, want: &str) -> bool {
        want.eq_ignore_ascii_case(&self.label) || self.record.as_deref() == Some(want)
    }
}

/// What this machine is called while no registry record names it.
pub const THIS_MACHINE: &str = "this machine";

/// What reported one host name: this machine's own reading, its newest
/// heartbeat, its mesh cards and k3s nodes.
#[derive(Default)]
struct Group<'a> {
    host: String,
    local: bool,
    target: Option<&'a Target>,
    nodes: Vec<&'a Linked>,
}

/// The index of the group filed under `host`, case aside; a new one when there
/// is none.
fn group(groups: &mut Vec<Group>, host: &str) -> usize {
    match groups
        .iter()
        .position(|g| g.host.eq_ignore_ascii_case(host))
    {
        Some(i) => i,
        None => {
            groups.push(Group {
                host: host.to_string(),
                ..Default::default()
            });
            groups.len() - 1
        }
    }
}

/// A record's name, or its id when it was linked with none.
fn record_name(r: &Linked) -> String {
    if r.name.trim().is_empty() {
        r.id.clone()
    } else {
        r.name.clone()
    }
}

/// When a target's reading was taken, from the server-stamped `metricsAt`.
fn seen(t: &Target) -> Option<i64> {
    t.metrics_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.timestamp())
}

/// When a linked machine was last seen, from the server-stamped `last_seen`.
fn linked_at(l: &Linked) -> Option<i64> {
    l.last_seen
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.timestamp())
}

async fn linked(cfg: &mut Config) -> Result<Vec<Linked>, String> {
    let rows = read(cfg, "/v1/devices", "devices").await?;
    Ok(rows
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect())
}

async fn fleet(cfg: &mut Config) -> Result<Vec<Target>, String> {
    let rows = read(cfg, "/v1/agent/targets", "targets").await?;
    Ok(rows
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect())
}

async fn networks(cfg: &mut Config) -> Result<Vec<Network>, String> {
    let rows = read(cfg, "/v1/network", "networks").await?;
    Ok(rows
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect())
}

/// Normalizes model display IDs to the canonical hyphenated `family-version`
/// convention (`zen-7`, `kai-2`, `enso-1`).
pub(crate) fn canonical_model_id(raw: &str) -> String {
    let name = raw.trim().rsplit('/').next().unwrap_or("").trim();
    let name = name
        .strip_suffix(".gguf")
        .unwrap_or(name)
        .to_ascii_lowercase();
    if name == "zen7" {
        return "zen-7".to_string();
    }
    if let Some(rest) = name.strip_prefix("zen7-") {
        return format!("zen-7-{rest}");
    }
    // One name per family generation: `kai-2.0`, `kai-1.14` and `zkai-2` are kai-2, kai-1, kai-2.
    if let Some(rest) = name
        .strip_prefix("zkai-")
        .or_else(|| name.strip_prefix("kai-"))
    {
        let major: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if !major.is_empty()
            && rest[major.len()..]
                .chars()
                .all(|c| c == '.' || c.is_ascii_digit())
        {
            return format!("kai-{major}");
        }
    }
    name
}

/// Directories `hanzod` scans under the models root that hold no model.
fn is_catalog_noise(id: &str) -> bool {
    matches!(
        id,
        "patches" | "hf" | "lmstudio" | "quarantine" | "speech" | "studio"
    )
}

/// Parses an OpenAI-compatible `/v1/models` payload, dropping the `"default"`
/// alias, normalizing `"zen7"` → `"zen-7"`, mapping Kai's `"kai"` alias and
/// `"zkai-2"` to canonical `"kai-2"`, and collapsing Enso
/// routing tiers (`enso-flash`, `enso-pro`, `enso-max`, `enso-ultra`) into a
/// single `"enso-1"`.
pub(super) fn parse_model_ids(source: &str, body: &serde_json::Value) -> Vec<String> {
    let Some(arr) = body.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = arr
        .iter()
        .filter_map(|item| item.get("id").and_then(|v| v.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    ids.retain(|id| !id.eq_ignore_ascii_case("default"));
    if source == "enso"
        && !ids.is_empty()
        && ids.iter().all(|id| id == "enso" || id.starts_with("enso-"))
    {
        return vec!["enso-1".to_string()];
    }
    for id in &mut ids {
        if source == "kai" && id == "kai" {
            *id = "kai-2".to_string();
        } else {
            *id = canonical_model_id(id);
        }
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Probes local inference ports (`:36900` Zen7, `:8082` Kai, `:8080` Enso) for
/// loaded models plus `hanzod` (`:3690/v1/ai/models`) for available models on disk.
async fn probe_local_models() -> Vec<ModelRow> {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_millis(450))
        .build()
    {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };

    let mut rows: Vec<ModelRow> = Vec::new();
    let mut loaded_ids: HashSet<String> = HashSet::new();

    for (port, src) in [(36900u16, "engine"), (8082u16, "kai"), (8080u16, "enso")] {
        let url = format!("http://127.0.0.1:{port}/v1/models");
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    for id in parse_model_ids(src, &val) {
                        if loaded_ids.insert(id.to_lowercase()) {
                            rows.push(ModelRow {
                                id,
                                loaded: true,
                                port: Some(port),
                                size_gib: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // Available models on disk + any hanzod-managed loaded model.
    if let Ok(resp) = client
        .get("http://127.0.0.1:3690/v1/ai/models")
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
                    let mut disk: Vec<ModelRow> = Vec::new();
                    for item in arr {
                        let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
                        if id.is_empty()
                            || id.starts_with("adapters/")
                            || item
                                .get("is_drafter")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                        {
                            continue;
                        }
                        let title = canonical_model_id(id);
                        if is_catalog_noise(&title) {
                            continue;
                        }
                        let canon_id = title.clone();
                        if loaded_ids.contains(&id.to_lowercase())
                            || loaded_ids.contains(&canon_id.to_lowercase())
                        {
                            continue;
                        }
                        let loaded = item
                            .get("loaded")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let size_gib = item
                            .get("size_bytes")
                            .and_then(|v| v.as_u64())
                            .filter(|&b| b > 0)
                            .map(|b| b as f64 / (1024.0 * 1024.0 * 1024.0));
                        disk.push(ModelRow {
                            id: title,
                            loaded,
                            port: if loaded { Some(3690) } else { None },
                            size_gib,
                        });
                    }
                    disk.sort_by(|a, b| {
                        (!a.loaded)
                            .cmp(&(!b.loaded))
                            .then_with(|| {
                                b.size_gib
                                    .unwrap_or(0.0)
                                    .partial_cmp(&a.size_gib.unwrap_or(0.0))
                                    .unwrap_or(std::cmp::Ordering::Equal)
                            })
                            .then_with(|| a.id.cmp(&b.id))
                    });
                    for m in disk {
                        if loaded_ids.insert(m.id.to_lowercase()) {
                            rows.push(m);
                        }
                    }
                }
            }
        }
    }

    rows
}

/// How a mesh peer ranks against another report of the same host.
type PeerRank = (bool, bool, u64, u64);

/// Parses `hanzod`'s `/v1/mesh` peer list into one `Linked` row per host name,
/// the best-ranked card of each (mesh port, GPU, memory, then freshness). A card
/// is unsigned, so its `device_id` is not read: a row fills in the machine whose
/// host name it reports and never names a `/v1/devices` record.
pub(super) fn parse_mesh_peers(val: &serde_json::Value) -> Vec<Linked> {
    let Some(peers) = val.get("peers").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut best: HashMap<String, (PeerRank, Linked)> = HashMap::new();
    for p in peers {
        let hostname = p
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if hostname.is_empty() {
            continue;
        }
        let addr = p.get("mesh_addr").and_then(|v| v.as_str()).unwrap_or("");
        let mem = p.get("memory_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
        let seen_ms = p.get("last_seen_ms").and_then(|v| v.as_u64()).unwrap_or(0);
        let (os, arch) = canonical_os_arch(
            p.get("os").and_then(|v| v.as_str()).unwrap_or(""),
            p.get("arch").and_then(|v| v.as_str()).unwrap_or(""),
        );
        let gpu_model = p
            .get("gpu_model")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let state = match p.get("state").and_then(|v| v.as_str()).unwrap_or("") {
            "healthy" | "online" | "active" => "online",
            _ => "offline",
        };
        let last_seen = if seen_ms > 0 {
            chrono::DateTime::<chrono::Utc>::from_timestamp_millis(seen_ms as i64)
                .map(|dt| dt.to_rfc3339())
        } else {
            None
        };
        let score = (addr.contains(":3691"), gpu_model.is_some(), mem, seen_ms);
        let key = hostname.to_lowercase();
        if best.get(&key).is_none_or(|(prev, _)| score > *prev) {
            best.insert(
                key,
                (
                    score,
                    Linked {
                        id: format!("mesh:{hostname}"),
                        name: hostname.to_string(),
                        kind: "mesh".into(),
                        state: state.into(),
                        os,
                        arch,
                        gpu_model,
                        last_seen,
                    },
                ),
            );
        }
    }
    let mut out: Vec<Linked> = best.into_values().map(|(_, l)| l).collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Reads local `hanzod`'s mesh (`/v1/mesh`, zero cloud auth required): its own
/// card and its live LAN peers'.
async fn probe_mesh() -> Option<serde_json::Value> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .ok()?;
    let resp = client
        .get("http://127.0.0.1:3690/v1/mesh")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<serde_json::Value>().await.ok()
}

/// hanzod's HTTP port on every machine.
const HANZOD_PORT: u16 = 3690;

/// Whether `host` is a loopback IP: this machine's own hanzod, the only one
/// the person's bearer is sent to.
fn loopback(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// `host:port`, with an IPv6 host in brackets.
fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Every mesh card (its own and its peers') on hanzod's `/v1/mesh` (`self`) or a
/// `/v1/events` snapshot (`self_card`), as capacity by lowercase hostname. A peer
/// seen at several addresses keeps the card on the mesh port, then the newest;
/// this machine's hanzod answers on loopback.
pub(super) fn parse_mesh_caps(val: &serde_json::Value) -> HashMap<String, Caps> {
    let peers = val
        .get("peers")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .map(|p| (p, false));
    let own = val.get("self").or_else(|| val.get("self_card"));
    let cards = peers.chain(own.filter(|c| c.is_object()).map(|c| (c, true)));
    let mut best: HashMap<String, ((bool, bool, u64), Caps)> = HashMap::new();
    for (card, local) in cards {
        let name = card
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if name.is_empty() {
            continue;
        }
        let addr = card.get("mesh_addr").and_then(|v| v.as_str()).unwrap_or("");
        let host = if local {
            "127.0.0.1".to_string()
        } else {
            match addr.parse::<std::net::SocketAddr>() {
                Ok(a) => a.ip().to_string(),
                Err(_) => addr.rsplit_once(':').map_or(addr, |(h, _)| h).to_string(),
            }
        };
        if host.is_empty() {
            continue;
        }
        let effective: Capacity = serde_json::from_value(card.clone()).unwrap_or_default();
        let physical = card
            .get("physical")
            .and_then(|p| serde_json::from_value(p.clone()).ok())
            .unwrap_or(effective);
        let rank = (
            local,
            addr.contains(":3691"),
            card.get("last_seen_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        );
        if best.get(&name).is_none_or(|(r, _)| rank > *r) {
            best.insert(
                name,
                (
                    rank,
                    Caps {
                        host,
                        effective,
                        physical,
                    },
                ),
            );
        }
    }
    best.into_iter().map(|(k, (_, c))| (k, c)).collect()
}

/// Flips a machine's GPU between available and offline: reads its hanzod's
/// capacity policy (`GET`), sets the policy's own `gpu`, and puts the whole
/// policy back (`PUT`, which needs the person's bearer, attached only when `url`
/// names a loopback IP). A window still overrides it while active. Returns the
/// capacity after the change and whether the policy now has the GPU available.
pub(super) async fn flip_gpu(
    url: &str,
    bearer: &str,
) -> Result<(Capacity, Capacity, bool), String> {
    // Straight to hanzod: an `HTTP_PROXY` would otherwise receive the bearer.
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;
    let unreachable = |e: reqwest::Error| {
        if e.is_connect() || e.is_timeout() {
            "its hanzod does not answer on :3690 (hanzod serves HTTP on loopback unless http_addr says otherwise)".to_string()
        } else {
            e.to_string()
        }
    };
    let cur: serde_json::Value = client
        .get(url)
        .send()
        .await
        .map_err(unreachable)?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if let Some(e) = cur.get("error").and_then(|v| v.as_str()) {
        return Err(format!("its stored policy does not parse ({e})"));
    }
    let mut policy = cur
        .get("policy")
        .filter(|p| p.is_object())
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let on = policy.get("gpu").and_then(|v| v.as_bool()) != Some(false);
    policy["gpu"] = serde_json::json!(!on);
    let mut put = client.put(url).json(&policy);
    let to_self = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(loopback))
        .unwrap_or(false);
    if to_self && !bearer.is_empty() {
        put = put.bearer_auth(bearer);
    }
    let resp = put.send().await.map_err(unreachable)?;
    let status = resp.status();
    let doc: serde_json::Value = resp.json().await.unwrap_or_default();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Err("not signed in for it — `hanzo auth login`".into());
    }
    if !status.is_success() {
        let why = doc.get("error").and_then(|v| v.as_str()).unwrap_or("");
        return Err(format!("{status} {why}").trim().to_string());
    }
    let read = |k: &str| -> Capacity {
        doc.get(k)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    };
    Ok((read("effective"), read("physical"), !on))
}

/// Extracts `(models, peers)` from a `hanzod` `GET /v1/events` SSE snapshot payload.
pub(crate) fn parse_event_snapshot(val: &serde_json::Value) -> (Vec<ModelRow>, Vec<Linked>) {
    let mut rows: Vec<ModelRow> = Vec::new();
    let mut seen_models: HashSet<String> = HashSet::new();

    if let Some(arr) = val.get("loaded").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item
                .get("id")
                .and_then(|v| v.as_str())
                .map(canonical_model_id)
                .unwrap_or_default();
            if id.is_empty() || id == "default" || !seen_models.insert(id.to_lowercase()) {
                continue;
            }
            let port = item.get("port").and_then(|v| v.as_u64()).map(|p| p as u16);
            rows.push(ModelRow {
                id,
                loaded: true,
                port,
                size_gib: None,
            });
        }
    }

    if let Some(arr) = val.get("disk_models").and_then(|v| v.as_array()) {
        for item in arr {
            let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let title = canonical_model_id(id);
            if title.is_empty()
                || is_catalog_noise(&title)
                || !seen_models.insert(title.to_lowercase())
            {
                continue;
            }
            let size_gib = item
                .get("size_gib")
                .and_then(|v| v.as_f64())
                .filter(|&g| g > 0.0);
            rows.push(ModelRow {
                id: title,
                loaded: false,
                port: None,
                size_gib,
            });
        }
    }

    let peers = parse_mesh_peers(val);
    (rows, peers)
}

/// Incrementally parses SSE frames from a text buffer, returning complete
/// `(id, event, data)` triples. Ignores SSE comments (`: keepalive`).
pub(crate) fn drain_sse_frames(buf: &mut String) -> Vec<(Option<String>, String, String)> {
    let mut frames = Vec::new();
    while let Some(pos) = buf.find("\n\n").or_else(|| buf.find("\r\n\r\n")) {
        let sep_len = if buf[pos..].starts_with("\r\n\r\n") {
            4
        } else {
            2
        };
        let block = buf[..pos].to_string();
        buf.drain(..pos + sep_len);

        let mut id: Option<String> = None;
        let mut event = "message".to_string();
        let mut data_lines: Vec<String> = Vec::new();
        for raw_line in block.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            if let Some(v) = line.strip_prefix("id:") {
                id = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("event:") {
                event = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("data:") {
                data_lines.push(v.trim_start().to_string());
            }
        }
        if !data_lines.is_empty() {
            frames.push((id, event, data_lines.join("\n")));
        }
    }
    frames
}

/// Persistent SSE consumer for `http://127.0.0.1:3690/v1/events` with exponential
/// backoff reconnect and fallback to bounded probing only on older `hanzod` builds.
async fn stream_hanzod_events(tx: std::sync::mpsc::Sender<Update>) {
    let sse_client = match reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    // One-shot initial k3s node snapshot (never polled repeatedly when SSE is active).
    let k3s_nodes = probe_cluster_nodes().await;
    let merge_k3s = |mut peers: Vec<Linked>, k3s: &[Linked]| -> Vec<Linked> {
        let seen_mesh: HashSet<String> = peers.iter().map(|n| n.name.to_lowercase()).collect();
        for n in k3s {
            if !seen_mesh.contains(&n.name.to_lowercase()) {
                peers.push(n.clone());
            }
        }
        peers
    };

    let mut last_event_id: Option<String> = None;
    let mut backoff_secs: u64 = 1;

    loop {
        let mut req = sse_client
            .get("http://127.0.0.1:3690/v1/events")
            .header("Accept", "text/event-stream");
        if let Some(ref id) = last_event_id {
            req = req.header("Last-Event-ID", id);
        }

        match req.send().await {
            Ok(mut resp) if resp.status().is_success() => {
                backoff_secs = 1;
                let mut buf = String::new();
                while let Ok(Some(chunk)) = resp.chunk().await {
                    buf.push_str(&String::from_utf8_lossy(&chunk));
                    for (id, event, data) in drain_sse_frames(&mut buf) {
                        if let Some(i) = id {
                            last_event_id = Some(i);
                        }
                        if event == "snapshot" || event == "message" {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&data) {
                                let (models, peers) = parse_event_snapshot(&val);
                                let merged = merge_k3s(peers, &k3s_nodes);
                                if tx.send(Update::Models(models)).is_err()
                                    || tx.send(Update::Caps(parse_mesh_caps(&val))).is_err()
                                    || tx.send(Update::ClusterNodes(merged)).is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                // Fallback for older hanzod daemons without /v1/events or temporary restarts.
                let models = probe_local_models().await;
                let mesh = probe_mesh().await.unwrap_or_default();
                let peers = merge_k3s(parse_mesh_peers(&mesh), &k3s_nodes);
                if tx.send(Update::Models(models)).is_err()
                    || tx.send(Update::Caps(parse_mesh_caps(&mesh))).is_err()
                    || tx.send(Update::ClusterNodes(peers)).is_err()
                {
                    return;
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(15);
    }
}

/// Parses `kubectl get nodes -o json` output into `Linked` LAN cluster rows.
pub(super) fn parse_k3s_nodes(val: &serde_json::Value) -> Vec<Linked> {
    let Some(items) = val.get("items").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|n| {
            let name = n
                .pointer("/metadata/name")
                .and_then(|v| v.as_str())?
                .trim()
                .to_string();
            if name.is_empty() {
                return None;
            }
            let os = n
                .pointer("/status/nodeInfo/operatingSystem")
                .and_then(|v| v.as_str())
                .unwrap_or("linux")
                .to_string();
            let arch = n
                .pointer("/status/nodeInfo/architecture")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let ready = n
                .pointer("/status/conditions")
                .and_then(|v| v.as_array())
                .map(|conds| {
                    conds.iter().any(|c| {
                        c.get("type").and_then(|v| v.as_str()) == Some("Ready")
                            && c.get("status").and_then(|v| v.as_str()) == Some("True")
                    })
                })
                .unwrap_or(false);
            let (os, arch) = canonical_os_arch(&os, &arch);
            Some(Linked {
                id: format!("k3s:{name}"),
                name,
                kind: "k3s".into(),
                state: if ready { "online" } else { "offline" }.into(),
                os,
                arch,
                gpu_model: None,
                last_seen: None,
            })
        })
        .collect()
}

/// Reads local k3s cluster nodes (zero cloud auth required) so the cluster's
/// nodes appear in `machines`.
async fn probe_cluster_nodes() -> Vec<Linked> {
    let call = tokio::process::Command::new("kubectl")
        .args(["get", "nodes", "-o", "json"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(2), call).await else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .map(|v| parse_k3s_nodes(&v))
        .unwrap_or_default()
}

/// One list off the cloud through the one authenticated seam `hanzo status` reads by.
async fn read(cfg: &mut Config, path: &str, key: &str) -> Result<Vec<serde_json::Value>, String> {
    let call = async {
        let seam = Seam::open(cfg, paths::DEFAULT_BRAND)
            .await
            .map_err(|e| status::opened(&e))?;
        status::read(&seam, path, key).await
    };
    tokio::time::timeout(PATIENCE, call)
        .await
        .unwrap_or_else(|_| Err(format!("no answer in {}s", PATIENCE.as_secs())))
}

// ---- values -----------------------------------------------------------------

/// Memory in use as a percentage of the machine's RAM.
pub(crate) fn mem_pct(spec: &Spec, m: &Metrics) -> Option<f64> {
    (spec.memory > 0 && m.mem_used > 0).then(|| m.mem_used as f64 * 100.0 / spec.memory as f64)
}

pub fn gib(bytes: i64) -> String {
    let g = bytes as f64 / (1u64 << 30) as f64;
    if g >= 1024.0 {
        format!("{:.1} TiB", g / 1024.0)
    } else {
        format!("{g:.1} GiB")
    }
}

/// GiB as a bare number, for a list whose last entry names the unit.
fn num(bytes: i64) -> String {
    format!("{:.1}", bytes as f64 / (1u64 << 30) as f64)
}

pub fn rate(bps: f64) -> String {
    const UNITS: [&str; 4] = ["B/s", "KiB/s", "MiB/s", "GiB/s"];
    let mut v = bps;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn tokens(t: f64) -> String {
    if t >= 1000.0 {
        format!("{:.1}k", t / 1000.0)
    } else {
        format!("{t:.1}")
    }
}

pub fn seconds(s: f64) -> String {
    if s < 1.0 {
        format!("{:.0} ms", s * 1000.0)
    } else {
        format!("{s:.2} s")
    }
}

pub fn age(secs: i64) -> String {
    match secs.max(0) {
        s if s < 90 => "now".into(),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

/// The accelerator a row is named by: "NVIDIA GB10", "AMD Radeon 8060S Strix Halo",
/// "2× NVIDIA RTX 6000".
pub fn gpu_name(spec: &Spec) -> String {
    format_gpu_groups(spec, true, true)
}

/// What one GPU is called: canonical `Manufacturer Model [Family]`.
fn gpu_label(g: &Gpu) -> String {
    parse_gpu_parts(g).format_with(true, true)
}

fn format_gpu_groups(spec: &Spec, include_vendor: bool, include_family: bool) -> String {
    let mut groups: Vec<(String, usize)> = Vec::new();
    for g in &spec.gpus {
        let name = parse_gpu_parts(g).format_with(include_vendor, include_family);
        match groups.iter_mut().find(|(n, _)| *n == name) {
            Some(group) => group.1 += 1,
            None => groups.push((name, 1)),
        }
    }
    match groups.as_slice() {
        [] => "—".into(),
        [(name, 1)] => name.clone(),
        many => many
            .iter()
            .map(|(name, n)| format!("{n}× {name}"))
            .collect::<Vec<_>>()
            .join(" + "),
    }
}

/// Formats the machine's GPU summary to fit `max_width` cells:
/// order is `Manufacturer Model Family` (`AMD Radeon 8060S Strix Halo`); when
/// narrow, drops manufacturer first (`Radeon 8060S Strix Halo`), then family
/// (`AMD Radeon 8060S`), then manufacturer again (`Radeon 8060S`) so the model
/// name always outranks the family name.
pub fn gpu_display(spec: &Spec, max_width: usize) -> String {
    const TIERS: [(bool, bool); 4] = [(true, true), (false, true), (true, false), (false, false)];
    for (include_vendor, include_family) in TIERS {
        let candidate = format_gpu_groups(spec, include_vendor, include_family);
        if candidate.chars().count() <= max_width {
            return candidate;
        }
    }
    format_gpu_groups(spec, false, false)
        .chars()
        .take(max_width)
        .collect()
}

/// What a sibling's own hanzod says of it (`GET /v1/events/snapshot`): the memory
/// it holds and the models it has loaded. It has no load, GPU or token rates; those
/// stay unknown (`—`) until the machine's heartbeat or hanzod carries them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Peer {
    /// Unix seconds the answer arrived.
    pub at: i64,
    pub ram_used: Option<i64>,
    pub ram_total: Option<i64>,
    pub loaded: Vec<ModelRow>,
}

/// A sibling as last probed: what it last said, and whether it answered just now.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PeerState {
    pub last: Option<Peer>,
    pub reachable: bool,
}

/// Reads a hanzod snapshot (`ram_used_gib`, `ram_total_gib`, `loaded[{id, port}]`).
pub fn parse_peer_snapshot(val: &serde_json::Value, at: i64) -> Peer {
    let gib = |k: &str| {
        val.get(k)
            .and_then(|v| v.as_f64())
            .filter(|g| *g > 0.0)
            .map(|g| (g * (1u64 << 30) as f64) as i64)
    };
    let loaded = val
        .get("loaded")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|m| {
            let id = canonical_model_id(m.get("id")?.as_str()?);
            (!id.is_empty() && id != "default").then(|| ModelRow {
                id,
                loaded: true,
                port: m.get("port").and_then(|p| p.as_u64()).map(|p| p as u16),
                size_gib: None,
            })
        })
        .collect();
    Peer {
        at,
        ram_used: gib("ram_used_gib"),
        ram_total: gib("ram_total_gib"),
        loaded,
    }
}

/// How long one sibling has to answer before the page goes on without it.
const PEER_PATIENCE: Duration = Duration::from_millis(1500);
/// How often the siblings are asked.
const PEER_EVERY: Duration = Duration::from_secs(5);

fn peer_client(is_loopback: bool) -> Option<&'static reqwest::Client> {
    if is_loopback {
        static LOOPBACK: OnceLock<Option<reqwest::Client>> = OnceLock::new();
        LOOPBACK
            .get_or_init(|| {
                reqwest::Client::builder()
                    .no_proxy()
                    .timeout(PEER_PATIENCE)
                    .build()
                    .ok()
            })
            .as_ref()
    } else {
        static REMOTE: OnceLock<Option<reqwest::Client>> = OnceLock::new();
        REMOTE
            .get_or_init(|| {
                reqwest::Client::builder()
                    .timeout(PEER_PATIENCE)
                    .build()
                    .ok()
            })
            .as_ref()
    }
}

/// Asks one sibling's hanzod about itself (`GET /v1/events/snapshot`, which
/// hanzod answers without a bearer). The address comes from a mesh card nobody
/// signed, so no credential is sent.
pub async fn probe_peer(base: &str) -> Option<Peer> {
    let is_loopback = reqwest::Url::parse(base)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| loopback(h) || h.eq_ignore_ascii_case("localhost"))
        })
        .unwrap_or(false);
    let client = peer_client(is_loopback)?;
    let resp = client
        .get(format!("{}/v1/events/snapshot", base.trim_end_matches('/')))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let val: serde_json::Value = resp.json().await.ok()?;
    Some(parse_peer_snapshot(&val, now()))
}

/// Asks every sibling at once; each answers within `PEER_PATIENCE` or is left out.
/// What a sibling said before stays, so a silent one shows its last values and age.
pub async fn probe_peers(
    hosts: &[(String, String)],
    known: &HashMap<String, PeerState>,
) -> HashMap<String, PeerState> {
    let mut set = tokio::task::JoinSet::new();
    for (name, base) in hosts.iter().cloned() {
        set.spawn(async move { (name, probe_peer(&base).await) });
    }
    let mut out: HashMap<String, PeerState> = hosts
        .iter()
        .map(|(n, _)| {
            (
                n.clone(),
                PeerState {
                    last: known.get(n).and_then(|k| k.last.clone()),
                    reachable: false,
                },
            )
        })
        .collect();
    while let Some(Ok((name, answer))) = set.join_next().await {
        if let (Some(peer), Some(state)) = (answer, out.get_mut(&name)) {
            *state = PeerState {
                last: Some(peer),
                reachable: true,
            };
        }
    }
    out
}

/// One GPU as `nvidia-smi` reports it. A figure it answers `[N/A]` for is `None`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpuLive {
    pub index: usize,
    pub name: String,
    /// Percent busy.
    pub util: Option<f64>,
    /// Bytes of VRAM held and in all.
    pub mem_used: Option<i64>,
    pub mem_total: Option<i64>,
    /// °C.
    pub temp: Option<f64>,
    /// Watts drawn and allowed.
    pub power: Option<f64>,
    pub power_limit: Option<f64>,
    /// The PCIe link as negotiated now: generation and lanes.
    pub pcie_gen: Option<u32>,
    pub pcie_width: Option<u32>,
    /// Percent of the fan's top speed.
    pub fan: Option<f64>,
    /// Why the clocks are held down, when something other than idling is doing it.
    pub throttle: Option<String>,
    /// The model it serves, where that is known.
    pub model: Option<String>,
    /// It shares the system's memory pool: there is no VRAM to give.
    pub unified: bool,
}

/// Every GPU of this machine, and the driver they run under.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Gpus {
    pub rows: Vec<GpuLive>,
    pub driver: Option<String>,
    pub cuda: Option<String>,
}

/// The `nvidia-smi` query: one line a GPU, in this order.
const SMI_FIELDS: &str = "index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit,pcie.link.gen.current,pcie.link.width.current,fan.speed,clocks_throttle_reasons.active";

/// The clock-throttle reasons that hold a GPU back (not idling, not an
/// application's own clock setting), by their bit in `clocks_throttle_reasons`.
const THROTTLES: [(u64, &str); 5] = [
    (0x4, "power cap"),
    (0x8, "hw slowdown"),
    (0x20, "thermal"),
    (0x40, "hw thermal"),
    (0x80, "power brake"),
];

/// Reads `nvidia-smi --query-gpu=…,noheader,nounits` output, one GPU to a line.
/// A field it cannot give (`[N/A]`, `N/A`, `[Not Supported]`, blank) is unknown,
/// never zero; a line that is not a GPU's is skipped.
pub fn parse_nvidia_smi(csv: &str) -> Vec<GpuLive> {
    let figure = |f: &str| f.trim().parse::<f64>().ok().filter(|v| v.is_finite());
    csv.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(',').map(str::trim).collect();
            let index = f.first()?.parse::<usize>().ok()?;
            let at = |i: usize| f.get(i).copied().unwrap_or("");
            let mib = |i: usize| figure(at(i)).map(|v| (v * 1_048_576.0) as i64);
            let throttle = u64::from_str_radix(at(11).trim_start_matches("0x"), 16)
                .ok()
                .map(|bits| {
                    THROTTLES
                        .iter()
                        .filter(|(bit, _)| bits & bit != 0)
                        .map(|(_, why)| *why)
                        .collect::<Vec<_>>()
                        .join(" + ")
                })
                .filter(|why| !why.is_empty());
            Some(GpuLive {
                index,
                name: at(1).to_string(),
                util: figure(at(2)),
                mem_used: mib(3),
                mem_total: mib(4),
                temp: figure(at(5)),
                power: figure(at(6)),
                power_limit: figure(at(7)),
                pcie_gen: figure(at(8)).map(|v| v as u32),
                pcie_width: figure(at(9)).map(|v| v as u32),
                fan: figure(at(10)),
                throttle,
                ..Default::default()
            })
        })
        .collect()
}

/// Process-wide single-flight lock preventing overlapping `nvidia-smi` spawns.
/// If a child blocks in kernel `D` state (e.g. NVIDIA RM write lock contention),
/// the guard stays held by the reaper task until that child actually exits so
/// subsequent ticks never pile up hundreds of stuck `nvidia-smi` processes.
static NVIDIA_SMI_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Last successful `nvidia-smi` snapshot, returned gracefully when a new probe
/// is skipped because an earlier child is still in flight or timed out.
static LAST_GPU_SNAPSHOT: OnceLock<Mutex<Option<Vec<GpuLive>>>> = OnceLock::new();

/// Per-invocation timeout before unblocking the caller and signaling the child.
const NVIDIA_SMI_TIMEOUT: Duration = Duration::from_secs(4);

/// RAII single-flight guard for `nvidia-smi`. Always resets `NVIDIA_SMI_IN_FLIGHT`
/// on normal completion, early return, or panic unwind.
struct NvidiaSmiGuard;

impl NvidiaSmiGuard {
    fn try_acquire() -> Option<Self> {
        NVIDIA_SMI_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for NvidiaSmiGuard {
    fn drop(&mut self) {
        NVIDIA_SMI_IN_FLIGHT.store(false, Ordering::Release);
    }
}

#[cfg(test)]
pub(super) fn nvidia_smi_in_flight() -> bool {
    NVIDIA_SMI_IN_FLIGHT.load(Ordering::Acquire)
}

fn last_gpu_snapshot() -> Option<Vec<GpuLive>> {
    LAST_GPU_SNAPSHOT
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn store_gpu_snapshot(rows: Vec<GpuLive>) {
    *LAST_GPU_SNAPSHOT
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(rows);
}

#[derive(Debug)]
enum SmiRun {
    Output(std::process::Output),
    NotFound,
    BusyOrTimedOut,
}

#[derive(Debug, Clone, PartialEq)]
enum GpuProbe {
    Live(Vec<GpuLive>),
    Cached(Vec<GpuLive>),
    Busy,
    Unavailable,
}

/// Runs `program` under the process-wide `NVIDIA_SMI_IN_FLIGHT` single-flight
/// guard with a bounded timeout. On timeout the caller is unblocked immediately
/// while the reaper task signals kill and holds the guard until the child exits
/// (critical when a child is stuck in uninterruptible Linux kernel `D` state).
async fn run_nvidia_smi_guarded(program: &str, args: &[&str], timeout: Duration) -> SmiRun {
    let Some(guard) = NvidiaSmiGuard::try_acquire() else {
        return SmiRun::BusyOrTimedOut;
    };
    let mut child = match tokio::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SmiRun::NotFound,
        Err(_) => return SmiRun::BusyOrTimedOut,
    };

    let (tx, rx) = tokio::sync::oneshot::channel::<Option<std::process::Output>>();
    tokio::spawn(async move {
        let guard = guard;
        let stdout_pipe = child.stdout.take();
        let read_stdout = async move {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = tokio::io::AsyncReadExt::read_to_end(&mut out, &mut buf).await;
            }
            buf
        };
        match tokio::time::timeout(timeout, async {
            let (stdout, status) = tokio::join!(read_stdout, child.wait());
            status.map(|status| std::process::Output {
                status,
                stdout,
                stderr: Vec::new(),
            })
        })
        .await
        {
            Ok(Ok(output)) => {
                // Child already exited and was reaped; release the guard before
                // waking the caller so an immediate follow-up sees the slot free.
                drop(guard);
                let _ = tx.send(Some(output));
            }
            Ok(Err(_)) => {
                drop(guard);
                let _ = tx.send(None);
            }
            Err(_) => {
                // Timed out: unblock the caller right away, signal kill, and keep
                // `guard` held until the child is actually reaped.
                let _ = tx.send(None);
                let _ = child.start_kill();
                let _ = child.wait().await;
                drop(guard);
            }
        }
    });

    match rx.await {
        Ok(Some(out)) => SmiRun::Output(out),
        _ => SmiRun::BusyOrTimedOut,
    }
}

/// Asks `nvidia-smi` about every GPU with single-flight protection. Returns the
/// last cached snapshot (or `Busy`) if another probe is still in flight or
/// timed out, and `Unavailable` where this machine has no `nvidia-smi`.
async fn probe_gpus() -> GpuProbe {
    probe_gpus_with("nvidia-smi", NVIDIA_SMI_TIMEOUT).await
}

async fn probe_gpus_with(program: &str, timeout: Duration) -> GpuProbe {
    let query_full = format!("--query-gpu={SMI_FIELDS}");
    let cached_or_busy = || match last_gpu_snapshot() {
        Some(prev) => GpuProbe::Cached(prev),
        None => GpuProbe::Busy,
    };

    match run_nvidia_smi_guarded(
        program,
        &[&query_full, "--format=csv,noheader,nounits"],
        timeout,
    )
    .await
    {
        SmiRun::NotFound => return GpuProbe::Unavailable,
        SmiRun::BusyOrTimedOut => return cached_or_busy(),
        SmiRun::Output(out) if out.status.success() => {
            let rows = parse_nvidia_smi(&String::from_utf8_lossy(&out.stdout));
            store_gpu_snapshot(rows.clone());
            return GpuProbe::Live(rows);
        }
        SmiRun::Output(_) => {}
    }

    // A driver that has renamed the throttle field still answers for the rest.
    let Some((short, _)) = SMI_FIELDS.rsplit_once(',') else {
        return GpuProbe::Unavailable;
    };
    let query_short = format!("--query-gpu={short}");
    match run_nvidia_smi_guarded(
        program,
        &[&query_short, "--format=csv,noheader,nounits"],
        timeout,
    )
    .await
    {
        SmiRun::NotFound => GpuProbe::Unavailable,
        SmiRun::BusyOrTimedOut => cached_or_busy(),
        SmiRun::Output(out) if out.status.success() => {
            let rows = parse_nvidia_smi(&String::from_utf8_lossy(&out.stdout));
            store_gpu_snapshot(rows.clone());
            GpuProbe::Live(rows)
        }
        SmiRun::Output(_) => GpuProbe::Unavailable,
    }
}

/// The driver and CUDA versions, once: from `nvidia-smi`'s own header, else the
/// kernel module's `/proc/driver/nvidia/version`. A field that is not a version
/// number (a driver that prints `Deprecated, see …`) is unknown and left out.
async fn probe_versions() -> (Option<String>, Option<String>) {
    let text = match run_nvidia_smi_guarded("nvidia-smi", &[], NVIDIA_SMI_TIMEOUT).await {
        SmiRun::Output(out) => String::from_utf8_lossy(&out.stdout).to_string(),
        _ => String::new(),
    };
    let (driver, cuda) = parse_versions(&text);
    let driver = driver.or_else(|| {
        std::fs::read_to_string("/proc/driver/nvidia/version")
            .ok()
            .and_then(|v| parse_proc_driver(&v))
    });
    (driver, cuda)
}

/// How many CPUs a kernel range list names: `0-19` is 20, `0-3,8-11` is 8, `0` is 1.
pub fn count_cpu_list(list: &str) -> Option<u32> {
    let mut n = 0u32;
    for part in list.trim().split(',') {
        let (first, last) = match part.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?),
            None => {
                let v = part.trim().parse::<u32>().ok()?;
                (v, v)
            }
        };
        n += last.checked_sub(first)? + 1;
    }
    (n > 0).then_some(n)
}

/// The logical CPUs the hardware has, once. `available_parallelism` honours a
/// cgroup quota or an affinity mask, which is the room this process may use and
/// not the machine, so the kernel's online list (Linux) or `hw.logicalcpu`
/// (macOS) is asked first.
fn hardware_cpus() -> Option<u32> {
    static CPUS: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *CPUS.get_or_init(|| {
        let asked = if cfg!(target_os = "macos") {
            std::process::Command::new("sysctl")
                .args(["-n", "hw.logicalcpu"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        } else {
            std::fs::read_to_string("/sys/devices/system/cpu/online")
                .ok()
                .and_then(|l| count_cpu_list(&l))
        };
        asked.or_else(|| {
            std::thread::available_parallelism()
                .ok()
                .map(|n| n.get() as u32)
        })
    })
}

/// A version number: digits and dots, at least one digit.
fn version(v: &str) -> Option<String> {
    (v.chars().any(|c| c.is_ascii_digit()) && v.chars().all(|c| c.is_ascii_digit() || c == '.'))
        .then(|| v.to_string())
}

/// `Driver Version: 570.86.16   CUDA Version: 12.8` on the header of `nvidia-smi`, or
/// `DRIVER version : 570.86.16` of `nvidia-smi --version`.
pub fn parse_versions(text: &str) -> (Option<String>, Option<String>) {
    let find = |key: &str| {
        text.lines().find_map(|l| {
            let at = l.to_ascii_lowercase().find(key)?;
            let rest = l[at + key.len()..].trim_start_matches([' ', ':']);
            version(rest.split(|c: char| c.is_whitespace() || c == '|').next()?)
        })
    };
    (find("driver version"), find("cuda version"))
}

/// `NVRM version: NVIDIA UNIX x86_64 Kernel Module  570.86.16  Tue …`.
pub fn parse_proc_driver(text: &str) -> Option<String> {
    text.lines()
        .next()?
        .split_whitespace()
        .find(|t| t.contains('.') && version(t).is_some())
        .map(str::to_string)
}

/// How a machine's GPUs hold memory: each its own VRAM (`Discrete`), or all of
/// them the system's one pool (`Unified`: Apple, GB10, Strix Halo). A pool is one
/// figure; VRAM and RAM are two, never added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    Unified,
    Discrete,
}

impl Unit {
    /// Logical CPUs: what `nproc` says for this machine, the cores of a sibling's
    /// reading, else what it declared. A heading and a load figure count these.
    pub fn logical_cpus(&self) -> u32 {
        if self.local {
            if let Some(n) = hardware_cpus() {
                return n;
            }
        }
        match &self.metrics.cores {
            Some(c) if !c.is_empty() => c.len() as u32,
            _ => self.spec.cpus,
        }
    }

    /// Whether this unit carries a reading, or is a name with nothing known of it.
    pub fn reading(&self) -> bool {
        self.beat
    }

    /// How its GPUs hold memory; `None` for a machine without one.
    pub fn memory_kind(&self) -> Option<MemoryKind> {
        if self.spec.gpus.is_empty() && self.gpus.rows.is_empty() {
            return None;
        }
        // A reading says which: a machine that reports its VRAM has VRAM, one that
        // does not shares the system's pool. Without a reading, what it declared.
        let vram = if self.beat || !self.gpus.rows.is_empty() {
            self.metrics.gpu_mem_total.is_some()
                || self.gpus.rows.iter().any(|g| g.mem_total.is_some())
        } else {
            self.spec.gpus.iter().any(|g| g.memory > 0)
        };
        Some(if vram {
            MemoryKind::Discrete
        } else {
            MemoryKind::Unified
        })
    }

    /// Its GPUs, one row each. This machine's come from `nvidia-smi`, one by one.
    /// A sibling's heartbeat carries one set of readings for all of them: with one
    /// GPU they are that GPU's, with several each GPU's own are unknown (`None`).
    /// Unknown is never drawn as zero.
    pub fn gpu_rows(&self) -> Vec<GpuLive> {
        let (s, m) = (&self.spec, &self.metrics);
        let unified = self.memory_kind() == Some(MemoryKind::Unified);
        let mut rows = if self.gpus.rows.is_empty() {
            let only = s.gpus.len() == 1 && self.reading();
            s.gpus
                .iter()
                .enumerate()
                .map(|(index, g)| GpuLive {
                    index,
                    name: gpu_label(g),
                    util: only.then_some(m.gpu_util * 100.0),
                    temp: m.gpu_temp.filter(|_| only),
                    mem_used: if unified {
                        None
                    } else {
                        m.gpu_mem_used.filter(|_| only)
                    },
                    mem_total: if g.memory > 0 {
                        Some(g.memory)
                    } else {
                        m.gpu_mem_total.filter(|_| only)
                    },
                    ..Default::default()
                })
                .collect()
        } else {
            self.gpus.rows.clone()
        };
        for r in &mut rows {
            r.unified = unified;
        }
        if let [only] = rows.as_mut_slice() {
            only.model = m.model.as_deref().map(canonical_model_id);
        }
        rows
    }

    /// The VRAM of the smallest of its GPUs, bytes: what a model must fit in
    /// unless it is split across them.
    pub fn vram_per_gpu(&self) -> Option<i64> {
        if self.memory_kind() != Some(MemoryKind::Discrete) {
            return None;
        }
        self.gpu_rows().iter().filter_map(|g| g.mem_total).min()
    }

    /// The memory a heading names: `64 GB VRAM + 62 GB RAM` for GPUs with their
    /// own, `121 GB unified` for one pool, `62 GB RAM` for none. VRAM and RAM are
    /// two figures, never added.
    pub fn memory_summary(&self) -> String {
        let gb = |b: i64| format!("{:.0} GB", b as f64 / (1u64 << 30) as f64);
        let ram = self.spec.memory;
        match self.memory_kind() {
            Some(MemoryKind::Discrete) => {
                let vram: i64 = self.gpu_rows().iter().filter_map(|g| g.mem_total).sum();
                let ram = if ram > 0 {
                    format!(" + {} RAM", gb(ram))
                } else {
                    String::new()
                };
                format!("{} VRAM{ram}", gb(vram))
            }
            Some(MemoryKind::Unified) if ram > 0 => format!("{} unified", gb(ram)),
            Some(MemoryKind::Unified) => "unified".into(),
            None if ram > 0 => format!("{} RAM", gb(ram)),
            None => String::new(),
        }
    }
}

/// Structured accelerator identity ordered `Manufacturer Model Family`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GpuParts {
    vendor: String,
    model: String,
    family: String,
}

impl GpuParts {
    fn format_with(&self, include_vendor: bool, include_family: bool) -> String {
        let mut parts: Vec<&str> = Vec::with_capacity(3);
        if include_vendor && !self.vendor.is_empty() {
            parts.push(&self.vendor);
        }
        if !self.model.is_empty() {
            parts.push(&self.model);
        }
        if include_family && !self.family.is_empty() {
            parts.push(&self.family);
        }
        if parts.is_empty() {
            for fallback in [&self.model, &self.family, &self.vendor] {
                if !fallback.is_empty() {
                    return fallback.clone();
                }
            }
            return String::new();
        }
        parts.join(" ")
    }
}

fn clean_vendor(vendor: &str) -> &str {
    match vendor.trim().to_ascii_lowercase().as_str() {
        "nvidia" | "nvidia corporation" => "NVIDIA",
        "amd" | "ati" | "amd/ati" | "advanced micro devices" | "advanced micro devices, inc." => {
            "AMD"
        }
        "apple" | "apple inc." => "Apple",
        "intel" | "intel corporation" => "Intel",
        _ => vendor.trim(),
    }
}

fn strip_vendor_prefix(name: &str) -> (Option<&'static str>, &str) {
    for (prefix, canonical) in [
        ("Advanced Micro Devices, Inc. [AMD/ATI] ", "AMD"),
        ("Advanced Micro Devices, Inc. ", "AMD"),
        ("NVIDIA Corporation ", "NVIDIA"),
        ("Intel Corporation ", "Intel"),
        ("Apple Inc. ", "Apple"),
        ("NVIDIA ", "NVIDIA"),
        ("AMD/ATI ", "AMD"),
        ("AMD ", "AMD"),
        ("ATI ", "AMD"),
        ("Apple ", "Apple"),
        ("Intel ", "Intel"),
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return (Some(canonical), rest.trim());
        }
    }
    (None, name.trim())
}

fn infer_vendor(model: &str) -> Option<&'static str> {
    if model.starts_with("Radeon ") || model == "Radeon" {
        Some("AMD")
    } else if model.eq_ignore_ascii_case("GB10")
        || model.starts_with("H100")
        || model.starts_with("H200")
        || model.starts_with("B100")
        || model.starts_with("B200")
        || model.starts_with("A100")
        || model.starts_with("L40")
        || model == "L4"
        || model.starts_with("L4 ")
        || model.starts_with("RTX ")
        || model.starts_with("GeForce ")
    {
        Some("NVIDIA")
    } else if model.starts_with("Arc ") {
        Some("Intel")
    } else if model.len() >= 2
        && model.starts_with('M')
        && model.as_bytes()[1].is_ascii_digit()
        && model.as_bytes().get(2).is_none_or(|b| *b == b' ')
    {
        Some("Apple")
    } else {
        None
    }
}

fn clean_segment(s: &str) -> (Option<&'static str>, String) {
    let mut saw_vendor: Option<&'static str> = None;
    let mut cur = s
        .replace("Advanced Micro Devices, Inc. [AMD/ATI]", "AMD")
        .replace("Advanced Micro Devices, Inc.", "AMD")
        .replace("[AMD/ATI]", "AMD")
        .replace("AMD/ATI", "AMD");
    cur = cur.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut slice = cur.as_str();
    while let (Some(v), rest) = strip_vendor_prefix(slice) {
        if saw_vendor.is_none() {
            saw_vendor = Some(v);
        }
        slice = rest;
    }
    let trimmed = slice.trim();
    let trimmed = if trimmed.eq_ignore_ascii_case("amd")
        || trimmed.eq_ignore_ascii_case("ati")
        || trimmed.eq_ignore_ascii_case("nvidia")
        || trimmed.eq_ignore_ascii_case("apple")
        || trimmed.eq_ignore_ascii_case("intel")
    {
        if saw_vendor.is_none() {
            saw_vendor = Some(match trimmed.to_ascii_lowercase().as_str() {
                "nvidia" => "NVIDIA",
                "apple" => "Apple",
                "intel" => "Intel",
                _ => "AMD",
            });
        }
        ""
    } else {
        trimmed
    };
    (saw_vendor, trimmed.to_string())
}

fn strip_graphics_suffix(model: &str) -> &str {
    model
        .strip_suffix(" Graphics")
        .or_else(|| model.strip_suffix(" graphics"))
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or(model)
}

fn parse_gpu_parts(g: &Gpu) -> GpuParts {
    let mut vendor = clean_vendor(&g.vendor).to_string();
    let raw = g.model.trim();
    if raw.is_empty() {
        return GpuParts {
            vendor,
            model: String::new(),
            family: String::new(),
        };
    }
    // Drop trailing unclosed `[...` truncated by upstream field limits (e.g. `[Radeon Graphi`).
    let m = match raw.rsplit_once('[') {
        Some((head, tail)) if !tail.contains(']') && !tail.eq_ignore_ascii_case("amd/ati") => {
            head.trim()
        }
        _ => raw,
    };
    let (v1, raw_model, raw_family) = if let Some((head, inner)) = m
        .strip_suffix(']')
        .and_then(|h| h.rsplit_once('['))
        .map(|(h, p)| (h.trim(), p.trim()))
        .filter(|(_, p)| !p.eq_ignore_ascii_case("amd/ati"))
    {
        (None, inner, head)
    } else if let Some((head, inner)) = m
        .strip_suffix(')')
        .and_then(|h| h.rsplit_once('('))
        .map(|(h, p)| (h.trim(), p.trim()))
        .filter(|(h, p)| !h.is_empty() && !p.is_empty())
    {
        (None, head, inner)
    } else {
        (None, m, "")
    };
    let (v_model, cleaned_model) = clean_segment(raw_model);
    let (v_family, cleaned_family) = clean_segment(raw_family);
    let model = strip_graphics_suffix(&cleaned_model).to_string();
    let family = if cleaned_family.eq_ignore_ascii_case(&model)
        || cleaned_family.eq_ignore_ascii_case(&vendor)
    {
        String::new()
    } else {
        cleaned_family
    };
    if vendor.is_empty() {
        vendor = v1
            .or(v_model)
            .or(v_family)
            .or_else(|| infer_vendor(&model))
            .unwrap_or("")
            .to_string();
    }
    GpuParts {
        vendor,
        model,
        family,
    }
}

#[cfg(test)]
fn product(model: &str) -> String {
    parse_gpu_parts(&Gpu {
        vendor: String::new(),
        model: model.to_string(),
        memory: 0,
    })
    .format_with(true, true)
}

/// A sparkline of the last `width` values, scaled to `max` (or the series' own
/// peak), right-aligned. Under two points there is no line yet.
pub fn spark(values: &VecDeque<f64>, width: usize, max: Option<f64>) -> String {
    const TICKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.len() < 2 {
        return " ".repeat(width);
    }
    let tail: Vec<f64> = values
        .iter()
        .skip(values.len().saturating_sub(width))
        .copied()
        .collect();
    let top = max
        .unwrap_or_else(|| tail.iter().copied().fold(0.0, f64::max))
        .max(f64::EPSILON);
    let line: String = tail
        .iter()
        .map(|v| TICKS[((v / top).clamp(0.0, 1.0) * 7.0).round() as usize])
        .collect();
    format!("{}{line}", " ".repeat(width - tail.len()))
}

pub fn bar(frac: f64, width: usize) -> String {
    let filled = ((frac.clamp(0.0, 1.0)) * width as f64).round() as usize;
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

// ---- colors (sparkDash's bands) ---------------------------------------------

const DIM: Color = Color::Rgb(140, 145, 155);
const ACCENT: Color = Color::Cyan;

/// Bars: warning above 60%, danger above 85%.
pub fn load_color(pct: f64) -> Color {
    if pct > 85.0 {
        Color::Red
    } else if pct > 60.0 {
        Color::Yellow
    } else {
        Color::Green
    }
}

/// GPU temperature: warning above 65 °C, danger above 85 °C.
pub fn gpu_temp_color(t: f64) -> Color {
    if t > 85.0 {
        Color::Red
    } else if t > 65.0 {
        Color::Yellow
    } else {
        ACCENT
    }
}

/// CPU temperature: warning above 85 °C, danger above 95 °C.
pub fn cpu_temp_color(t: f64) -> Color {
    if t > 95.0 {
        Color::Red
    } else if t > 85.0 {
        Color::Yellow
    } else {
        ACCENT
    }
}

fn label(s: &str) -> Span<'static> {
    Span::styled(
        format!("{s:<7}"),
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
}

fn dim(s: impl Into<String>) -> Span<'static> {
    Span::styled(s.into(), Style::default().fg(DIM))
}

fn val(s: impl Into<String>, c: Color) -> Span<'static> {
    Span::styled(
        s.into(),
        Style::default().fg(c).add_modifier(Modifier::BOLD),
    )
}

fn none() -> Span<'static> {
    dim("—")
}

// ---- rendering --------------------------------------------------------------

pub fn render(f: &mut Frame, area: Rect, board: &Board) {
    let units = board.units();
    let g = grid(area, board, &units);
    let unit = units.get(board.selected);
    render_reading(f, g.unit, board, unit);
    if let Some(c) = unit
        .and_then(|u| u.metrics.cores.as_ref())
        .filter(|_| g.cores.height > 0)
    {
        render_cores(f, g.cores, c, g.per_row);
    }
    render_machines(f, g.machines, board, &units);
    if g.top.height > 0 {
        render_top(f, g.top, board, unit);
    }
    render_models(f, g.side, board, unit);
}

/// The machine's readings, or a line saying they are being read.
fn render_reading(f: &mut Frame, area: Rect, board: &Board, unit: Option<&Unit>) {
    match unit {
        Some(u) => {
            let empty = History::default();
            render_unit(
                f,
                area,
                u,
                board.history.get(&u.key).unwrap_or(&empty),
                board.gpus_open,
            );
        }
        None => f.render_widget(
            Paragraph::new(dim("  reading this machine…")).block(panel(" this machine ".into())),
            area,
        ),
    }
}

/// The console's machines page: pick a machine and the models, readings and
/// workloads around it follow it.
pub fn render_page(f: &mut Frame, area: Rect, board: &Board) {
    let units = board.units();
    let g = page(area, board, &units);
    let unit = units.get(board.selected);
    render_reading(f, g.unit, board, unit);
    if let Some(strip) = g.strip {
        for (p, r) in strip_cells(strip) {
            let style = if p == board.pane {
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(DIM)
            };
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::raw(" "),
                    Span::styled(p.label(), style),
                    Span::raw(" "),
                ])),
                r,
            );
        }
    }
    if g.machines.area() > 0 {
        render_machines(f, g.machines, board, &units);
    }
    if g.models.area() > 0 {
        render_models(f, g.models, board, unit);
    }
    if g.workloads.area() > 0 {
        render_top(f, g.workloads, board, unit);
    }
}

/// Width of one core cell in the grid: `31[████████░░░░ 67%] `.
const CORE_CELL: usize = 24;

/// htop's per-core bars, `per_row` to a line, each coloured by its own load.
fn render_cores(f: &mut Frame, area: Rect, cores: &[f64], per_row: usize) {
    let block = panel(format!(" cores · {} ", cores.len()));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let lines: Vec<Line> = cores
        .chunks(per_row)
        .enumerate()
        .map(|(row, chunk)| {
            let mut spans = Vec::new();
            for (j, busy) in chunk.iter().enumerate() {
                let pct = busy * 100.0;
                spans.push(dim(format!("{:>2}[", row * per_row + j)));
                spans.push(Span::styled(
                    bar(*busy, CORE_CELL - 9),
                    Style::default().fg(load_color(pct)),
                ));
                spans.push(val(format!("{pct:>3.0}%"), load_color(pct)));
                spans.push(dim("] "));
            }
            Line::from(spans)
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

/// Panel borders: a dim neutral grey, never white.
pub const BORDER: Color = Color::Rgb(70, 74, 84);
/// The border of the list that has the keys: a little lighter, still grey.
pub const BORDER_FOCUS: Color = Color::Rgb(120, 126, 140);
/// A popup or dropdown stands off the page: a lighter border on its own background.
pub const RAISED_BORDER: Color = Color::Rgb(95, 100, 112);
pub const RAISED: Color = Color::Rgb(24, 27, 34);
/// The row under the cursor: a soft grey fill under bright text.
pub const SOFT: Color = Color::Rgb(48, 53, 66);

fn panel(title: String) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(BORDER))
        .title(Span::styled(title, Style::default().fg(Color::Gray)))
}

/// The readings of one machine, as the lines of its two halves. A line a machine
/// has no reading for is one line saying so, never a blank one.
fn readings(u: &Unit, h: &History, open: bool) -> Readings {
    let s = &u.spec;
    let m = &u.metrics;
    let w = TAIL;
    let reading = u.reading();
    let rows = u.gpu_rows();

    let mut left = Vec::new();
    if let Some(why) = u.reason {
        left.push(Line::from(vec![
            label("NOTE"),
            dim(match why {
                "not reachable" => "not reachable - the last known values".to_string(),
                "signed out" => "signed out - no heartbeat to read".to_string(),
                other => format!("{other} - load, GPU and tok/s are unknown"),
            }),
        ]));
    }
    if !rows.is_empty() {
        let util = m.gpu_util * 100.0;
        let caret = match (rows.len() > 1, open) {
            (false, _) => "",
            (true, true) => "  ▾",
            (true, false) => "  ▸",
        };
        let mut line = vec![label("GPU"), dim("util ")];
        if reading {
            line.push(Span::styled(
                spark(&h.gpu, w, Some(100.0)),
                Style::default().fg(load_color(util)),
            ));
            line.push(val(format!(" {util:>3.0}%"), load_color(util)));
        } else {
            line.push(none());
        }
        line.push(dim(caret));
        left.push(Line::from(line));
        let mut temp = vec![
            label(""),
            dim(if rows.len() > 1 { "hot  " } else { "temp " }),
        ];
        match m.gpu_temp.filter(|_| reading) {
            Some(t) => {
                temp.push(Span::styled(
                    spark(&h.gpu_temp, w, Some(100.0)),
                    Style::default().fg(gpu_temp_color(t)),
                ));
                temp.push(val(format!(" {t:>3.0}°C"), gpu_temp_color(t)));
            }
            None => temp.push(none()),
        }
        if let Some(p) = m.gpu_power.filter(|_| reading) {
            temp.push(dim("  power "));
            temp.push(val(format!("{p:.1} W"), Color::White));
            temp.push(dim(m
                .gpu_power_limit
                .map(|l| format!(" / {l:.0} W"))
                .unwrap_or_default()));
        }
        left.push(Line::from(temp));
    }
    let mut cpu = vec![label("CPU")];
    match m.cpu_util {
        Some(c) => {
            let pct = c * 100.0;
            cpu.push(Span::styled(
                bar(pct / 100.0, 14),
                Style::default().fg(load_color(pct)),
            ));
            cpu.push(val(format!(" {pct:>3.0}%"), load_color(pct)));
        }
        None => cpu.push(none()),
    }
    if reading {
        cpu.push(dim(format!("  load {:.1}", m.load1)));
        if u.logical_cpus() > 0 {
            cpu.push(dim(format!(" / {}", u.logical_cpus())));
        }
    }
    left.push(Line::from(cpu));
    let mut ct = vec![label(""), dim("temp ")];
    match m.cpu_temp {
        Some(t) => {
            ct.push(Span::styled(
                spark(&h.cpu_temp, w, Some(100.0)),
                Style::default().fg(cpu_temp_color(t)),
            ));
            ct.push(val(format!(" {t:>3.0}°C"), cpu_temp_color(t)));
        }
        None => ct.push(none()),
    }
    left.push(Line::from(ct));
    left.push(match (m.net_rx, m.net_tx) {
        (Some(rx), Some(tx)) => Line::from(vec![
            label("NET"),
            dim("↓ "),
            val(rate(rx), Color::White),
            dim("   ↑ "),
            val(rate(tx), Color::White),
        ]),
        _ => Line::from(vec![label("NET"), none()]),
    });
    let mut right = Vec::new();
    let used_frac = |used: i64, total: i64| {
        if total > 0 {
            used as f64 / total as f64
        } else {
            0.0
        }
    };
    if s.memory > 0 && m.mem_used > 0 {
        let pct = used_frac(m.mem_used, s.memory) * 100.0;
        if u.memory_kind() == Some(MemoryKind::Unified) {
            right.push(Line::from(vec![
                label("MEMORY"),
                dim("unified "),
                Span::styled(bar(pct / 100.0, 14), Style::default().fg(load_color(pct))),
                val(format!(" {pct:.0}%"), load_color(pct)),
                dim("  "),
                Span::styled(spark(&h.mem, 10, Some(100.0)), Style::default().fg(DIM)),
            ]));
            let gpu = m.gpu_mem_used.unwrap_or(0);
            right.push(Line::from(vec![
                label(""),
                val(
                    format!("{} / {}", gib(m.mem_used), gib(s.memory)),
                    Color::White,
                ),
                dim(format!(
                    "  gpu {} · cpu {} · avail {}",
                    num(gpu),
                    num((m.mem_used - gpu).max(0)),
                    gib(m.mem_free)
                )),
            ]));
        } else {
            right.push(Line::from(vec![
                label("RAM"),
                Span::styled(bar(pct / 100.0, 14), Style::default().fg(load_color(pct))),
                val(format!(" {pct:.0}%"), load_color(pct)),
                dim(format!("  {} / {}", gib(m.mem_used), gib(s.memory))),
            ]));
            if u.memory_kind().is_some() {
                let g = u.gpu_rows();
                let total: i64 = g.iter().filter_map(|r| r.mem_total).sum();
                let used = g
                    .iter()
                    .map(|r| r.mem_used)
                    .sum::<Option<i64>>()
                    .or(m.gpu_mem_used);
                right.push(match used.filter(|_| total > 0) {
                    Some(used) => {
                        let vp = used_frac(used, total) * 100.0;
                        Line::from(vec![
                            label("VRAM"),
                            Span::styled(bar(vp / 100.0, 14), Style::default().fg(load_color(vp))),
                            val(format!(" {vp:.0}%"), load_color(vp)),
                            dim(format!("  {} / {}", gib(used), gib(total))),
                        ])
                    }
                    None => Line::from(vec![label("VRAM"), none()]),
                });
            }
        }
    } else {
        right.push(Line::from(vec![label("MEMORY"), none()]));
    }
    right.push(match (m.swap_used, m.swap_total) {
        (Some(used), Some(total)) if total > 0 => {
            let pct = used_frac(used, total) * 100.0;
            Line::from(vec![
                label("SWAP"),
                Span::styled(bar(pct / 100.0, 14), Style::default().fg(load_color(pct))),
                val(format!(" {pct:.0}%"), load_color(pct)),
                dim(format!("  {} / {}", gib(used), gib(total))),
            ])
        }
        _ => Line::from(vec![label("SWAP"), none()]),
    });
    match (m.disk_used, m.disk_total) {
        (Some(used), Some(total)) if total > 0 => {
            let pct = used_frac(used, total) * 100.0;
            right.push(Line::from(vec![
                label("DISK"),
                Span::styled(bar(pct / 100.0, 14), Style::default().fg(load_color(pct))),
                val(format!(" {pct:.0}%"), load_color(pct)),
                dim(format!("  {} / {}", gib(used), gib(total))),
            ]));
        }
        _ => right.push(Line::from(vec![label("DISK"), none()])),
    }
    if let (Some(r), Some(w)) = (m.disk_read, m.disk_write) {
        right.push(Line::from(vec![
            label(""),
            dim("read "),
            val(rate(r), Color::White),
            dim("   write "),
            val(rate(w), Color::White),
        ]));
    }
    // One row per GPU, under the two halves, when the list is open.
    let gpus = if open && rows.len() > 1 {
        rows.iter().map(|g| gpu_line(g, reading)).collect()
    } else {
        Vec::new()
    };
    Readings { left, right, gpus }
}

/// A machine's panel: its two halves of readings, and the GPU rows under them
/// when that list is open.
struct Readings {
    left: Vec<Line<'static>>,
    right: Vec<Line<'static>>,
    gpus: Vec<Line<'static>>,
}

impl Readings {
    /// Lines the halves take: the longer of the two.
    fn halves(&self) -> usize {
        self.left.len().max(self.right.len())
    }
}

/// A GPU's name without the maker's prefix, which every row of a list repeats.
fn short_gpu(name: &str) -> &str {
    name.trim_start_matches("NVIDIA ")
        .trim_start_matches("GeForce ")
}

/// One GPU's row: its number, name, util, temperature and memory, and the model
/// it serves. What the machine did not report reads `—`.
fn gpu_line(g: &GpuLive, reading: bool) -> Line<'static> {
    let known = |v: Option<f64>| v.filter(|_| reading);
    let mut line = vec![
        dim(format!(" {:>2}  ", g.index)),
        Span::styled(
            format!(
                "{:<17}",
                short_gpu(&g.name).chars().take(16).collect::<String>()
            ),
            Style::default().fg(Color::Gray),
        ),
        dim(" util "),
        match known(g.util) {
            Some(u) => val(format!("{u:>3.0}%"), load_color(u)),
            None => none(),
        },
    ];
    line.push(dim("  "));
    match (g.unified, g.mem_used.filter(|_| reading), g.mem_total) {
        (true, ..) => line.push(dim("shared pool")),
        (false, Some(used), Some(total)) => {
            line.push(dim("vram "));
            line.push(val(format!("{} / {}", gib(used), gib(total)), Color::White));
        }
        (false, None, Some(total)) => {
            line.push(dim("vram "));
            line.push(none());
            line.push(dim(format!(" / {}", gib(total))));
        }
        (false, ..) => {
            line.push(dim("vram "));
            line.push(none());
        }
    }
    line.push(dim("  temp "));
    line.push(match known(g.temp) {
        Some(t) => val(format!("{t:.0}°C"), gpu_temp_color(t)),
        None => none(),
    });
    if let Some(p) = known(g.power) {
        line.push(dim("  "));
        line.push(val(
            match g.power_limit {
                Some(l) => format!("{p:.0}/{l:.0} W"),
                None => format!("{p:.0} W"),
            },
            Color::White,
        ));
    }
    if let Some(f) = known(g.fan) {
        line.push(dim(format!("  fan {f:.0}%")));
    }
    if let (Some(gen), Some(w)) = (g.pcie_gen, g.pcie_width) {
        // A link narrower than x16 is worth noticing: a card on x8 has half the bandwidth.
        let narrow = w < 16;
        line.push(dim("  pcie "));
        line.push(Span::styled(
            format!("{gen} x{w}"),
            Style::default().fg(if narrow { Color::Yellow } else { Color::Gray }),
        ));
    }
    if let Some(why) = g.throttle.as_ref().filter(|_| reading) {
        line.push(Span::styled(
            format!("  throttled: {why}"),
            Style::default().fg(Color::Yellow),
        ));
    }
    if let Some(m) = &g.model {
        line.push(dim("  "));
        line.push(val(m.clone(), ACCENT));
    }
    Line::from(line)
}

/// Rows a machine's panel needs: its longest half, the GPU rows when open, and the
/// two borders.
pub fn unit_height(u: Option<&Unit>, open: bool) -> u16 {
    match u {
        Some(u) => {
            let r = readings(u, &History::default(), open);
            (r.halves() + r.gpus.len()) as u16 + 2
        }
        None => 3,
    }
}

fn render_unit(f: &mut Frame, area: Rect, u: &Unit, h: &History, open: bool) {
    let s = &u.spec;
    let mut title = format!(" {}", u.label);
    if !s.gpus.is_empty() || !u.gpus.rows.is_empty() {
        title.push_str(&format!(" · {}", gpu_name(s)));
    }
    let mem = u.memory_summary();
    if !mem.is_empty() {
        title.push_str(&format!(" · {mem}"));
    }
    if !s.os.is_empty() {
        title.push_str(&format!(" · {}/{}", s.os, s.arch));
    }
    if u.logical_cpus() > 0 {
        title.push_str(&format!(" · {} cpu", u.logical_cpus()));
    }
    if let Some(d) = &u.gpus.driver {
        title.push_str(&format!(" · driver {d}"));
        if let Some(c) = &u.gpus.cuda {
            title.push_str(&format!(" · CUDA {c}"));
        }
    }
    title.push(' ');
    // Online or not is the dot in the machine's list row; here only the age of a
    // stale reading is said, and nothing restates what the models panel shows.
    let state = match (u.online || u.local, u.at) {
        (false, Some(at)) => dim(format!(" seen {} ago ", age(now() - at))),
        _ => Span::raw(""),
    };
    let block = panel(title).title(Line::from(state).right_aligned());
    let inner = block.inner(area);
    f.render_widget(block, area);

    let r = readings(u, h, open);
    let n = (r.halves() as u16).min(inner.height);
    let top = Rect::new(inner.x, inner.y, inner.width, n);
    let under = Rect::new(inner.x, inner.y + n, inner.width, inner.height - n);
    let halves = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(top);
    f.render_widget(Paragraph::new(r.left), halves[0]);
    f.render_widget(Paragraph::new(r.right), halves[1]);
    f.render_widget(Paragraph::new(r.gpus), under);
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
