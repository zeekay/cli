//! Drawing the console and reading the pointer. The two share one set of
//! rectangles, so what a click lands on is what was drawn there: every clickable
//! thing is a `Target` at a `Rect`, found the same way whether it is a tab, a
//! header item, a list row or an item of an open dropdown. The footer's hints are
//! recorded as they are drawn, so a press on one is the key it shows.

use super::app::{Act, ViewTab};
use super::clean;
use super::drawer::{self, Detail};
use super::fuzzy::Query;
use super::input::{nav, scope_of, scrolled, Go, InputMode, Intent, Of, Pick, Ui};
use super::keys::{self, Cmd, HelpLine, Hint};
use super::lens::{self, lit, Lens, Slice};
use super::palette::Palette;
use super::providers::kubernetes::{ClusterHealth, KubeProvider, ResourceKind, ResourceRow};
use super::providers::workloads::{CensusSnapshot, UnifiedWorkload};
use crate::commands::up::compute::{
    self, Board, Cloud, Drag, ModelRow, Pane, Unit, BORDER, RAISED, RAISED_BORDER, SOFT,
};
use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;
use std::time::Instant;

/// What the screen shows: the data the views read, already narrowed to the
/// machine in focus and by the lens of each list.
pub(super) struct View<'a> {
    pub kind: ResourceKind,
    pub ns: Option<&'a str>,
    pub head: &'a Head,
    pub kube: &'a KubeProvider,
    pub board: &'a Board,
    pub rows: &'a [&'a ResourceRow],
    pub svc: &'a [&'a UnifiedWorkload],
    pub models: &'a [ModelRow],
    pub census: &'a CensusSnapshot,
    pub machine: Option<&'a Unit>,
    /// What the lens of the table in front left, parallel to its rows.
    pub slice: &'a Slice,
    /// How the table in front is narrowed.
    pub lens: &'a Lens,
    /// What the row under the cursor can do: the footer lists those.
    pub acts: &'a [Act],
    /// The drawer's reading of the row under the cursor, while it is open.
    pub detail: Option<&'a Detail>,
    /// How fresh the cluster's lists are.
    pub stamp: &'a str,
}

/// What the header says of the cluster: the namespace it reads.
pub(super) struct Head {
    pub ns: String,
}

impl Head {
    pub(super) fn of(ns: Option<&str>) -> Head {
        Head {
            ns: ns.unwrap_or("all").to_string(),
        }
    }
}

/// Header, body, footer: the footer is a rule, a line of hints and a line of status.
pub(super) fn frame(area: Rect) -> [Rect; 3] {
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(area);
    [parts[0], parts[1], parts[2]]
}

/// A header item that opens a dropdown: its label, its value, and a `▾`.
pub(super) struct Chip {
    pub of: Of,
    pub rect: Rect,
    label: &'static str,
    value: String,
}

/// Where the header's parts sit: the title, then namespace and machine
/// on the first line, the account flush with the right edge, and one cell per
/// view on the line under it.
pub(super) struct Header {
    pub chips: Vec<Chip>,
    /// What the cloud says about the account, left of the account's own item.
    pub auth: Rect,
    pub tabs: Vec<(ViewTab, Rect)>,
}

const TITLE: &str = " hanzo console ";

pub(super) fn header(
    area: Rect,
    head: &Head,
    machine: Option<&str>,
    account: Option<&str>,
    cloud: Cloud,
) -> Header {
    let signed = account.unwrap_or("not signed in");
    let width = |label: &str, value: &str| cells(label.chars().count() + value.chars().count() + 6);
    let account_w = width("account", signed).min(area.width);
    let auth_w = cloud
        .message()
        .map_or(0, |m| cells(m.chars().count()).saturating_add(4));
    let auth = Rect::new(
        (area.right() - account_w).saturating_sub(auth_w),
        area.y,
        auth_w,
        1,
    );
    let room = Rect::new(area.x, area.y, auth.x.saturating_sub(area.x), 1);
    // Each item follows the one before it; one that does not fit is cut short.
    let chip = |of: Of, label: &'static str, value: String, x: u16| Chip {
        of,
        rect: Rect::new(x, area.y, width(label, &value), 1).intersection(room),
        label,
        value,
    };
    let x_ns = area.x.saturating_add(cells(TITLE.chars().count()));
    let x_machine = x_ns.saturating_add(width("namespace", &head.ns));
    let mut chips = vec![chip(Of::Namespace, "namespace", head.ns.clone(), x_ns)];
    if let Some(m) = machine {
        chips.push(chip(Of::Machine, "machine", m.to_string(), x_machine));
    }
    chips.push(Chip {
        of: Of::Account,
        rect: Rect::new(area.right() - account_w, area.y, account_w, 1),
        label: "account",
        value: signed.to_string(),
    });
    let mut tabs = Vec::new();
    let mut x = area.x;
    for tab in ViewTab::ALL {
        let w = tab.title().chars().count() as u16 + 2;
        tabs.push((tab, Rect::new(x, area.y + 1, w, 1).intersection(area)));
        x += w;
    }
    Header { chips, auth, tabs }
}

/// A count of characters as columns, never more than a terminal can have.
fn cells(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// The most items a dropdown shows at once.
const SHOWN: usize = 12;

/// Where an open dropdown is: under the header item that opened it (the account's
/// flush with the right edge), or in the upper middle for the actions menu.
pub(super) fn pick_rect(area: Rect, p: &Pick) -> Rect {
    // A row is `▶ `, the item and `  ●`; the note is a space and its words; the frame adds two.
    let items = p.items.iter().map(|i| i.chars().count() + 5);
    let note = p.note.iter().map(|n| n.chars().count() + 1);
    let widest = items.chain(note).max().unwrap_or(0);
    let w = u16::try_from(widest.max(26))
        .unwrap_or(u16::MAX)
        .saturating_add(2)
        .min(area.width);
    let rows = p.shown().len().clamp(1, SHOWN) + usize::from(p.note.is_some());
    let h = (rows as u16).saturating_add(2).min(area.height);
    let (x, y) = match (&p.of, p.anchor) {
        (_, None) => (
            area.x + area.width.saturating_sub(w) / 2,
            area.y + area.height.saturating_sub(h) / 3,
        ),
        (Of::Account, Some(a)) => (a.right().saturating_sub(w), a.y + 1),
        (_, Some(a)) => (a.x.min(area.right().saturating_sub(w)), a.y + 1),
    };
    Rect::new(x, y, w, h)
}

/// The visible items on screen, with where each sits: the window of at most
/// `SHOWN` that keeps the cursor in view.
fn pick_lines(area: Rect, p: &Pick) -> Vec<(Rect, usize)> {
    let r = pick_rect(area, p);
    let shown = p.shown();
    let first = (p.at + 1).saturating_sub(SHOWN);
    shown
        .iter()
        .enumerate()
        .skip(first)
        .take(SHOWN)
        .map(|(k, _)| {
            (
                Rect::new(
                    r.x + 1,
                    r.y.saturating_add(1).saturating_add((k - first) as u16),
                    r.width.saturating_sub(2),
                    1,
                ),
                k,
            )
        })
        .filter(|(l, _)| l.bottom() <= r.bottom())
        .collect()
}

/// The most results the palette lists at once.
const LISTED: usize = 12;

/// Where the palette is: a raised box under the header, wide enough for a command
/// and the thing it is about.
pub(super) fn palette_rect(area: Rect, p: &Palette) -> Rect {
    let w = area.width.saturating_sub(4).clamp(20, 76).min(area.width);
    let rows = p.len().clamp(1, LISTED) as u16;
    // Under the header and above the footer's three lines.
    let h = (rows + 3)
        .min(area.height.saturating_sub(6))
        .max(3)
        .min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + 3.min(area.height.saturating_sub(h)),
        w,
        h,
    )
}

/// The palette's visible results, with where each sits: the window that keeps the
/// cursor in view, under the line the query is typed on.
fn palette_lines(area: Rect, p: &Palette) -> Vec<(Rect, usize)> {
    let r = palette_rect(area, p);
    let first = (p.at + 1).saturating_sub(LISTED);
    (first..p.len().min(first + LISTED))
        .map(|k| {
            (
                Rect::new(
                    r.x + 1,
                    r.y + 2 + (k - first) as u16,
                    r.width.saturating_sub(2),
                    1,
                ),
                k,
            )
        })
        .filter(|(l, _)| l.bottom() < r.bottom())
        .collect()
}

/// Everything on the screen that answers a press.
pub(super) enum Target {
    Tab(ViewTab),
    /// A header item: it opens its dropdown.
    Chip(Of),
    /// The sign-in message of the header.
    SignIn,
    /// The focused machine's GPU lines: they open its list of GPUs.
    Gpus,
    /// A row of a list on the machines page, or its frame (`None`).
    Row(Pane, Option<usize>),
    /// A row of the table in front.
    Cell(usize),
    /// An item of the open dropdown, by its place among the visible ones.
    Item(usize),
    /// The detail drawer: a press gives it the keys.
    Drawer,
}

/// The cells that answer a press now, in the order they win. While a dropdown is
/// open only its items do; a press anywhere else closes it. The drawer covers the
/// lists under it.
pub(super) fn targets(
    area: Rect,
    ui: &Ui,
    board: &Board,
    head: &Head,
    len: usize,
) -> Vec<(Rect, Target)> {
    if let InputMode::Pick(p) = &ui.mode {
        return pick_lines(area, p)
            .into_iter()
            .map(|(r, k)| (r, Target::Item(k)))
            .collect();
    }
    if let InputMode::Palette(p) = &ui.mode {
        return palette_lines(area, p)
            .into_iter()
            .map(|(r, k)| (r, Target::Item(k)))
            .collect();
    }
    let [top, body, _] = frame(area);
    let machine = board.machine();
    let h = header(
        top,
        head,
        machine.as_ref().map(|u| u.label.as_str()),
        board.account.as_deref(),
        board.cloud(),
    );
    let mut out: Vec<(Rect, Target)> = Vec::new();
    if ui.drawer.is_some() {
        out.push((drawer::rect(body), Target::Drawer));
    }
    out.extend(h.chips.iter().map(|c| (c.rect, Target::Chip(c.of.clone()))));
    if board.cloud().signs_in() {
        out.push((h.auth, Target::SignIn));
    }
    out.extend(h.tabs.into_iter().map(|(t, r)| (r, Target::Tab(t))));
    if ui.tab == ViewTab::Machines {
        out.extend(board.gpus_hit(body).map(|r| (r, Target::Gpus)));
        out.extend(
            board
                .hits(body)
                .into_iter()
                .map(|(r, pane, row)| (r, Target::Row(pane, row))),
        );
    } else {
        // The table fills the body: a border, a header line, then the rows.
        let off = ui.table.offset();
        let room = body.height.saturating_sub(3) as usize;
        out.extend((off..len.min(off + room)).map(|i| {
            let r = Rect::new(
                body.x + 1,
                body.y + 2 + (i - off) as u16,
                body.width.saturating_sub(2),
                1,
            );
            (r, Target::Cell(i))
        }));
    }
    out
}

/// A click, a right click, a wheel turn or a drag at `m` on a screen of `area`,
/// with `len` rows in the table in front. It moves what the pointer moves by
/// itself and answers what it needs the loop to do.
pub(super) fn press(
    m: MouseEvent,
    area: Rect,
    ui: &mut Ui,
    board: &mut Board,
    head: &Head,
    len: usize,
) -> Option<Intent> {
    let [_, body, _] = frame(area);
    let at = Rect::new(m.column, m.row, 1, 1);
    let left = m.kind == MouseEventKind::Down(MouseButton::Left);
    let right = m.kind == MouseEventKind::Down(MouseButton::Right);
    let wheel: Option<isize> = match m.kind {
        MouseEventKind::ScrollDown => Some(1),
        MouseEventKind::ScrollUp => Some(-1),
        _ => None,
    };
    // A hint in the footer is the key it shows, in whatever mode the screen is in.
    if left {
        if let Some((_, cmd)) = ui.hints.iter().find(|(r, _)| r.intersects(at)) {
            return Some(Intent::Cmd(*cmd));
        }
    }
    match ui.mode.clone() {
        InputMode::Pick(mut p) => {
            if let Some(by) = wheel {
                p.step(by);
                ui.mode = InputMode::Pick(p);
                return None;
            }
            if !(left || right) {
                return None;
            }
            let hit = targets(area, ui, board, head, len)
                .into_iter()
                .find(|(r, _)| r.intersects(at));
            match hit {
                Some((_, Target::Item(k))) => {
                    let i = *p.shown().get(k)?;
                    ui.mode = InputMode::Normal;
                    Some(Intent::Chosen(p.of.clone(), i, p.items[i].clone()))
                }
                // Inside the frame but not on an item: it stays open. Anywhere else closes it.
                _ => {
                    if !pick_rect(area, &p).intersects(at) {
                        ui.mode = InputMode::Normal;
                    }
                    None
                }
            }
        }
        InputMode::Palette(mut p) => {
            if let Some(by) = wheel {
                p.step(by);
                ui.mode = InputMode::Palette(p);
                return None;
            }
            if !(left || right) {
                return None;
            }
            match palette_lines(area, &p)
                .into_iter()
                .find(|(r, _)| r.intersects(at))
            {
                Some((_, k)) => {
                    p.at = k;
                    ui.mode = InputMode::Palette(p);
                    Some(Intent::Cmd(Cmd::Accept))
                }
                None => {
                    if !palette_rect(area, &p).intersects(at) {
                        ui.mode = InputMode::Normal;
                    }
                    None
                }
            }
        }
        InputMode::Modal { .. } | InputMode::Help { .. } => {
            if let Some(by) = wheel {
                let go = Go::By(3 * by);
                match &mut ui.mode {
                    InputMode::Modal { scroll, .. } | InputMode::Help { scroll } => {
                        *scroll = scrolled(*scroll, go)
                    }
                    _ => {}
                }
            }
            None
        }
        InputMode::Confirm { .. } => None,
        InputMode::Normal | InputMode::Search => {
            let in_drawer = ui.drawer.is_some() && drawer::rect(body).intersects(at);
            if let Some(by) = wheel {
                if in_drawer {
                    if let Some(d) = ui.drawer.as_mut() {
                        d.scroll = scrolled(d.scroll, Go::By(3 * by));
                    }
                    return None;
                }
                // The list under the pointer scrolls, and has the keys from then on.
                if ui.tab == ViewTab::Machines {
                    if let Some((_, pane, _)) = board
                        .hits(body)
                        .into_iter()
                        .find(|(r, _, _)| r.intersects(at))
                    {
                        board.pane = pane;
                    }
                }
                nav(ui, board, len, Go::By(by));
                return None;
            }
            if ui.tab == ViewTab::Machines && !(left && in_drawer) {
                match board.drag(m, body) {
                    Drag::Held => return None,
                    Drag::Released => return Some(Intent::Keep),
                    Drag::None => {}
                }
            }
            if !(left || right) {
                return None;
            }
            let (_, target) = targets(area, ui, board, head, len)
                .into_iter()
                .find(|(r, _)| r.intersects(at))?;
            match target {
                Target::Tab(t) => left.then_some(Intent::Tab(t)),
                Target::Chip(of) => left.then_some(Intent::Open(of)),
                Target::SignIn => left.then_some(Intent::SignIn),
                Target::Gpus => {
                    if left {
                        board.gpus_open = !board.gpus_open;
                    }
                    None
                }
                Target::Row(pane, row) => {
                    let double =
                        left && row.is_some_and(|r| ui.clicks.press(Instant::now(), pane as u8, r));
                    board.press(pane, row);
                    if right && row.is_some() {
                        Some(Intent::Menu)
                    } else {
                        double.then_some(Intent::Cmd(Cmd::Open))
                    }
                }
                Target::Cell(i) => {
                    let double = left && ui.clicks.press(Instant::now(), u8::MAX, i);
                    ui.table.select(Some(i));
                    if right {
                        Some(Intent::Menu)
                    } else {
                        double.then_some(Intent::Cmd(Cmd::Open))
                    }
                }
                Target::Drawer => {
                    if let Some(d) = ui.drawer.as_mut() {
                        d.focused = true;
                    }
                    None
                }
                Target::Item(_) => None,
            }
        }
    }
}

fn dim() -> Style {
    Style::default().fg(Color::DarkGray)
}

/// The row under the cursor: bright text on a soft grey fill, never white and
/// never reversed.
fn selected() -> Style {
    Style::default()
        .fg(Color::White)
        .add_modifier(Modifier::BOLD)
        .bg(SOFT)
}

/// A column heading: light grey and bold.
fn heading() -> Style {
    Style::default()
        .fg(Color::Gray)
        .add_modifier(Modifier::BOLD)
}

const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub(super) fn draw(f: &mut Frame, ui: &mut Ui, v: &View) {
    let [head, body, foot] = frame(f.area());
    draw_header(f, head, ui, v);
    match ui.tab {
        ViewTab::Machines => compute::render_page(f, body, v.board),
        ViewTab::Services => draw_services(f, body, ui, v),
        ViewTab::Models => draw_models(f, body, ui, v),
        ViewTab::Usage => {
            let c = v.census;
            let text = format!(
                "Cloud Version:    {}\nCloud Revision:   {}\nEmbedded Plugins: {}\nLegacy External:  {}\nSQL Backends:     {}\nTotal Unified:    {} workloads\n\nTip: Run `hanzo savings` for detailed inference cost & quota savings.",
                c.cloud_version.as_deref().unwrap_or("unknown"),
                c.cloud_revision.as_deref().unwrap_or("unknown"),
                if c.embedded_plugins.is_empty() {
                    "none".to_string()
                } else {
                    c.embedded_plugins.join(", ")
                },
                c.standalone_legacy_plugins.len(),
                c.postgres_backends,
                c.workloads.len(),
            );
            f.render_widget(
                Paragraph::new(text)
                    .block(framed(" Usage, Efficiency & Runtime Consolidation "))
                    .wrap(Wrap { trim: false }),
                body,
            );
        }
        ViewTab::Workloads | ViewTab::Network | ViewTab::Storage | ViewTab::Events => {
            draw_cluster(f, body, ui, v)
        }
    }
    let spin = SPIN[ui.spin % SPIN.len()];
    if let (Some(d), Some(detail)) = (ui.drawer.as_mut(), v.detail) {
        let r = drawer::rect(body);
        // On a narrow terminal the drawer is the whole body, so it has the keys.
        d.full = r == body;
        if d.full {
            d.focused = true;
        }
        drawer::draw(f, r, d, detail, spin);
    }
    draw_footer(f, foot, ui, v);
    draw_overlay(f, ui, v);
    // Whatever was drawn, no control character of it reaches the terminal.
    clean::scrub(f.buffer_mut());
}

fn draw_header(f: &mut Frame, area: Rect, ui: &Ui, v: &View) {
    f.render_widget(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(BORDER)),
        area,
    );
    let h = header(
        area,
        v.head,
        v.machine.map(|u| u.label.as_str()),
        v.board.account.as_deref(),
        v.board.cloud(),
    );
    let white = Style::default().fg(Color::White);
    if let Some(message) = v.board.cloud().message() {
        let color = if v.board.cloud().signs_in() {
            Color::Yellow
        } else {
            Color::DarkGray
        };
        f.render_widget(
            Paragraph::new(Span::styled(
                format!(" ⚠ {message} "),
                Style::default().fg(color),
            )),
            h.auth,
        );
    }
    f.render_widget(
        Paragraph::new(Span::styled(TITLE, white.add_modifier(Modifier::BOLD))),
        Rect::new(area.x, area.y, TITLE.chars().count() as u16, 1).intersection(area),
    );
    for c in &h.chips {
        let signed_out = matches!(c.of, Of::Account) && v.board.account.is_none();
        let value = if signed_out {
            dim()
        } else {
            white.add_modifier(Modifier::BOLD)
        };
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(format!(" {} ", c.label), dim()),
                Span::styled(c.value.clone(), value),
                Span::styled(" ▾ ", dim()),
            ])),
            c.rect,
        );
    }
    // The active view is bold white; the others are dim. Nothing is filled or underlined.
    for (tab, r) in h.tabs {
        let title = if tab == ui.tab {
            Span::styled(tab.title(), white.add_modifier(Modifier::BOLD))
        } else {
            Span::styled(tab.title(), dim())
        };
        f.render_widget(
            Paragraph::new(Line::from(vec![Span::raw(" "), title, Span::raw(" ")])),
            r,
        );
    }
}

/// A framed panel: a dim border and a light grey title that is not bold.
fn framed(title: impl Into<Line<'static>>) -> Block<'static> {
    Block::default()
        .title(title)
        .title_style(Style::default().fg(Color::Gray))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
}

/// A list view: a framed table with the cursor row in white, or one line saying
/// why it is empty.
#[allow(clippy::too_many_arguments)]
fn table(
    f: &mut Frame,
    area: Rect,
    title: String,
    head: &[&str],
    widths: &[Constraint],
    rows: Vec<Row>,
    state: &mut TableState,
    empty: String,
) {
    let block = framed(title);
    if rows.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled(format!(" {empty}"), dim())).block(block),
            area,
        );
        return;
    }
    let t = Table::new(rows, widths.to_vec())
        .header(Row::new(head.to_vec()).style(heading()))
        .row_highlight_style(Style::default().bg(SOFT).add_modifier(Modifier::BOLD))
        .highlight_symbol("▶ ")
        .block(block);
    f.render_stateful_widget(t, area, state);
}

/// What to say in a list with nothing in it.
fn nothing(
    lens: &Lens,
    slice: &Slice,
    machine: Option<&Unit>,
    cluster: Option<&KubeProvider>,
) -> String {
    if lens.narrows() {
        return "no match — Esc clears the filter".into();
    }
    if slice.hidden > 0 {
        return format!("{} finished hidden — t shows them", slice.hidden);
    }
    match cluster.map(|k| &k.health) {
        Some(ClusterHealth::Offline(why)) => format!("cluster offline: {why}"),
        Some(ClusterHealth::Degraded(why) | ClusterHealth::Unauthorized(why)) => {
            format!("cluster unreachable: {}", why.lines().next().unwrap_or(""))
        }
        _ => match machine {
            Some(u) => format!("nothing on {}", u.label),
            None => "nothing here".into(),
        },
    }
}

/// ` · isis` for a list that follows the machine in focus.
fn on(machine: Option<&Unit>) -> String {
    machine
        .map(|u| format!(" · {}", u.label))
        .unwrap_or_default()
}

/// A name cell: a ✓ before it when the row has finished, and the letters the
/// search matched lit.
fn name_cell(name: &str, done: bool, q: &Query, base: Style) -> Cell<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    if done {
        spans.push(Span::styled("✓ ", dim()));
    }
    spans.extend(lit(name, &q.marks(name), base));
    Cell::from(Line::from(spans))
}

fn draw_cluster(f: &mut Frame, area: Rect, ui: &mut Ui, v: &View) {
    let q = Query::new(&v.lens.query);
    let items: Vec<Row> = v
        .rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let done = v.slice.done.get(i).copied().unwrap_or(false);
            let style = Style::default().fg(if done {
                Color::DarkGray
            } else if r.unhealthy {
                Color::Yellow
            } else {
                Color::Gray
            });
            Row::new([
                Cell::from(r.namespace.as_str()),
                name_cell(&r.name, done, &q, style),
                Cell::from(r.ready.as_str()),
                Cell::from(if done { "done" } else { r.status.as_str() }),
                Cell::from(r.restarts.to_string()),
                Cell::from(r.node.as_str()),
                Cell::from(r.age.as_str()),
                Cell::from(r.detail.as_str()),
            ])
            .style(style)
        })
        .collect();
    let scoped = matches!(
        v.kind,
        ResourceKind::Pods | ResourceKind::Nodes | ResourceKind::Events
    );
    let who = if scoped { v.machine } else { None };
    let title = format!(
        " {}({}) [{}]{}{} ",
        v.kind.title(),
        v.ns.unwrap_or("all"),
        v.rows.len(),
        on(who),
        lens::tag(v.lens, v.slice),
    );
    let empty = nothing(v.lens, v.slice, who, Some(v.kube));
    table(
        f,
        area,
        title,
        &[
            "NAMESPACE",
            "NAME",
            "READY",
            "STATUS",
            "RESTARTS",
            "NODE/IP",
            "AGE",
            "DETAIL",
        ],
        &[
            Constraint::Length(14),
            Constraint::Length(34),
            Constraint::Length(8),
            Constraint::Length(16),
            Constraint::Length(8),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Min(12),
        ],
        items,
        &mut ui.table,
        empty,
    );
}

fn draw_services(f: &mut Frame, area: Rect, ui: &mut Ui, v: &View) {
    let q = Query::new(&v.lens.query);
    let rows: Vec<Row> = v
        .svc
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let done = v.slice.done.get(i).copied().unwrap_or(false);
            let style = Style::default().fg(if done {
                Color::DarkGray
            } else if w.unhealthy {
                Color::Yellow
            } else {
                Color::Gray
            });
            Row::new([
                name_cell(&w.name, done, &q, style),
                Cell::from(w.runtime.label()),
                Cell::from(w.host.clone()),
                Cell::from(w.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())),
                Cell::from(if done {
                    "done".to_string()
                } else {
                    w.status.clone()
                }),
                Cell::from(format!("{:.1}", w.cpu_pct)),
                Cell::from(w.detail.clone()),
            ])
            .style(style)
        })
        .collect();
    let title = format!(
        " Services & Cloud plugins [{}]{}{} ",
        v.svc.len(),
        on(v.machine),
        lens::tag(v.lens, v.slice),
    );
    let empty = nothing(v.lens, v.slice, v.machine, None);
    table(
        f,
        area,
        title,
        &["NAME", "RUNTIME", "HOST", "PID", "STATUS", "CPU%", "DETAIL"],
        &[
            Constraint::Length(24),
            Constraint::Length(11),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Length(16),
            Constraint::Length(7),
            Constraint::Min(20),
        ],
        rows,
        &mut ui.table,
        empty,
    );
}

fn draw_models(f: &mut Frame, area: Rect, ui: &mut Ui, v: &View) {
    let q = Query::new(&v.lens.query);
    let rows: Vec<Row> = v
        .models
        .iter()
        .map(|m| {
            let rate = v.machine.and_then(|u| u.rate(&m.id));
            let (state, color) = match (m.loaded, rate) {
                (true, Some(d)) => (format!("● {} tok/s", compute::tokens(d)), Color::Green),
                (true, None) => ("● idle".to_string(), Color::Green),
                (false, _) => ("○ on disk".to_string(), Color::DarkGray),
            };
            Row::new([
                name_cell(&m.id, false, &q, Style::default().fg(Color::Gray)),
                Cell::from(state).style(Style::default().fg(color)),
                Cell::from(m.port.map(|p| format!(":{p}")).unwrap_or_default()),
                Cell::from(m.size_gib.map(|g| format!("{g:.1}G")).unwrap_or_default()),
            ])
        })
        .collect();
    let loaded = v.models.iter().filter(|m| m.loaded).count();
    let title = format!(
        " Models{} · {loaded} loaded · {} total{} ",
        on(v.machine),
        v.models.len(),
        lens::tag(v.lens, v.slice),
    );
    let empty = nothing(v.lens, v.slice, v.machine, None);
    table(
        f,
        area,
        title,
        &["MODEL", "STATE", "PORT", "SIZE"],
        &[
            Constraint::Length(36),
            Constraint::Length(16),
            Constraint::Length(8),
            Constraint::Length(9),
        ],
        rows,
        &mut ui.table,
        empty,
    );
}

/// What the search has found in the list that has the keys: how many of how many.
fn found(ui: &Ui, v: &View) -> (usize, usize) {
    let s = match ui.tab {
        ViewTab::Machines => match v.board.pane {
            Pane::Machines => v.board.slice_units(&v.board.units()),
            Pane::Models => v
                .machine
                .map(|u| v.board.slice_models(u).1)
                .unwrap_or_default(),
            Pane::Workloads => v.board.slice_work(v.machine).1,
        },
        _ => v.slice.clone(),
    };
    (s.ids.len(), s.total)
}

/// What the footer lets go of first when it is too narrow: the keys everyone
/// has learnt, before the actions of the row, and the help never.
const SHED: [Cmd; 5] = [Cmd::Back, Cmd::Quit, Cmd::Done, Cmd::Sort, Cmd::Facets];

/// The hints that fit in `room` columns.
fn fit(hints: Vec<Hint>, room: usize) -> Vec<Hint> {
    let cost = |h: &Hint| h.keys.chars().count() + 1 + h.label.chars().count() + 2;
    let mut keep = hints;
    while keep.iter().map(cost).sum::<usize>() > room {
        let gone = SHED
            .iter()
            .find_map(|c| keep.iter().position(|h| h.cmd == *c))
            .or_else(|| keep.iter().rposition(|h| h.cmd != Cmd::Help));
        match gone {
            Some(i) => {
                keep.remove(i);
            }
            None => break,
        }
    }
    keep
}

/// The footer: a rule, the keys that do something now (each a press target) or the
/// search being typed, and a status line with the spinner and how fresh the lists are.
fn draw_footer(f: &mut Frame, area: Rect, ui: &mut Ui, v: &View) {
    f.render_widget(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(BORDER)),
        area,
    );
    ui.hints.clear();
    let line = Rect::new(area.x, area.y + 1, area.width, 1).intersection(area);
    let note = Rect::new(area.x, area.y + 2, area.width, 1).intersection(area);
    let mut from = area.x + 1;
    if matches!(ui.mode, InputMode::Search) {
        let (x, y) = found(ui, v);
        let prompt = format!("/{}_  {x}/{y}", v.lens_query(ui));
        let w = cells(prompt.chars().count()).saturating_add(3);
        f.render_widget(
            Paragraph::new(Span::styled(prompt, Style::default().fg(Color::White))),
            Rect::new(from, line.y, w.min(area.width), 1).intersection(line),
        );
        from = from.saturating_add(w);
    }
    let room = (line.right().saturating_sub(from)) as usize;
    let hints = fit(keys::hints(scope_of(ui), v.acts), room);
    let mut spans: Vec<Span> = Vec::new();
    let mut x = from;
    for h in hints {
        let w = cells(h.keys.chars().count() + 1 + h.label.chars().count());
        ui.hints
            .push((Rect::new(x, line.y, w, 1).intersection(line), h.cmd));
        spans.push(Span::styled(
            h.keys,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(format!(" {}", h.label), dim()));
        spans.push(Span::raw("  "));
        x = x.saturating_add(w).saturating_add(2);
    }
    f.render_widget(
        Paragraph::new(Line::from(spans)),
        Rect::new(from, line.y, line.right().saturating_sub(from), 1),
    );
    let stamp = format!("{} ", v.stamp);
    let stamp_w = cells(stamp.chars().count()).min(note.width);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(0), Constraint::Length(stamp_w)])
        .split(note);
    let (left, right) = (cols[0], cols[1]);
    let spin = if ui.busy {
        format!("{} ", SPIN[ui.spin % SPIN.len()])
    } else {
        String::new()
    };
    f.render_widget(
        Paragraph::new(format!(" {spin}{}", ui.status)).style(Style::default().fg(Color::Gray)),
        left,
    );
    f.render_widget(Paragraph::new(stamp).style(dim()), right);
}

impl View<'_> {
    /// What is typed in the search of the list that has the keys.
    fn lens_query(&self, ui: &Ui) -> String {
        match ui.tab {
            ViewTab::Machines => self.board.lens[self.board.pane as usize].query.clone(),
            _ => self.lens.query.clone(),
        }
    }
}

fn centered_rect(pct_x: u16, pct_y: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_y) / 2),
            Constraint::Percentage(pct_y),
            Constraint::Percentage((100 - pct_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_x) / 2),
            Constraint::Percentage(pct_x),
            Constraint::Percentage((100 - pct_x) / 2),
        ])
        .split(v[1])[1]
}

/// An open dropdown: its items under the header item that opened it, raised off
/// the page by its own background and a lighter border. The cursor item sits on a
/// soft grey fill, the current value is marked `●`, what is typed in `/` is in the
/// title, and a line says so when nothing matches or the list is a stale one.
fn draw_pick(f: &mut Frame, area: Rect, p: &Pick) {
    let r = pick_rect(area, p);
    f.render_widget(Clear, r);
    let shown = p.shown();
    let first = (p.at + 1).saturating_sub(SHOWN);
    let mut lines: Vec<Line> = shown
        .iter()
        .enumerate()
        .skip(first)
        .take(SHOWN)
        .map(|(k, &i)| {
            let line = Line::from(vec![
                Span::raw(if k == p.at { "▶ " } else { "  " }),
                Span::raw(p.items[i].clone()),
                Span::styled(
                    if p.current == Some(i) { "  ●" } else { "" },
                    Style::default().fg(Color::Green),
                ),
            ]);
            if k == p.at {
                line.style(selected())
            } else {
                line.style(Style::default().fg(Color::Gray))
            }
        })
        .collect();
    if shown.is_empty() {
        lines.push(Line::from(Span::styled(
            if p.typing.is_some() {
                " no match"
            } else {
                " none"
            },
            dim(),
        )));
    }
    if let Some(note) = &p.note {
        lines.push(Line::from(Span::styled(format!(" {note}"), dim())));
    }
    let title = match &p.typing {
        Some(t) => format!(" {} /{t}_ ", p.of.title()),
        None => format!(" {} ", p.of.title()),
    };
    f.render_widget(Paragraph::new(lines).block(raised(title, RAISED_BORDER)), r);
}

/// The palette: what is typed on the first line, and under it what the query
/// finds, best first, each with the letters it matched lit and what it is dim at
/// the end of its line.
fn draw_palette(f: &mut Frame, area: Rect, p: &Palette) {
    let r = palette_rect(area, p);
    f.render_widget(Clear, r);
    let q = Query::new(&p.query);
    let width = r.width.saturating_sub(2) as usize;
    let first = (p.at + 1).saturating_sub(LISTED);
    let mut lines: Vec<Line> = vec![Line::from(vec![
        Span::styled(": ", dim()),
        Span::styled(format!("{}_", p.query), Style::default().fg(Color::White)),
    ])];
    let mut listed = 0;
    for (k, e) in p.list().enumerate().skip(first).take(LISTED) {
        let at = k == p.at;
        let base = if at {
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        let used = 2 + e.text.chars().count() + e.hint.chars().count() + 2;
        let mut spans = vec![Span::raw(if at { "▶ " } else { "  " })];
        spans.extend(lit(&e.text, &q.marks(&e.text), base));
        spans.push(Span::raw(" ".repeat(width.saturating_sub(used).max(1))));
        spans.push(Span::styled(e.hint.clone(), dim()));
        let line = Line::from(spans);
        lines.push(if at { line.style(selected()) } else { line });
        listed += 1;
    }
    if listed == 0 {
        lines.push(Line::from(Span::styled(" nothing matches", dim())));
    }
    f.render_widget(
        Paragraph::new(lines).block(raised(format!(" palette · {} ", p.len()), RAISED_BORDER)),
        r,
    );
}

/// A popup's frame: its own background, a lighter grey border, a light grey title.
fn raised(title: String, border: Color) -> Block<'static> {
    Block::default()
        .title(title)
        .title_style(Style::default().fg(Color::Gray))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border))
        .style(Style::default().bg(RAISED))
}

/// The help: every key of the table, by group, as `keys.rs` lists them.
fn help_lines() -> Vec<Line<'static>> {
    let mut out = Vec::new();
    for l in keys::help() {
        match l {
            HelpLine::Group(g) => {
                if !out.is_empty() {
                    out.push(Line::default());
                }
                out.push(Line::from(Span::styled(
                    g,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            HelpLine::Row { keys, help } => out.push(Line::from(vec![
                Span::styled(format!("  {keys:<22}"), Style::default().fg(Color::Gray)),
                Span::styled(help, dim()),
            ])),
        }
    }
    out
}

/// `text` in lines of at most `width` characters, a line cut where it is too long.
fn wrapped(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out = Vec::new();
    for line in text.split('\n') {
        let chars: Vec<char> = line.chars().collect();
        if chars.is_empty() {
            out.push(String::new());
        }
        out.extend(chars.chunks(width).map(|c| c.iter().collect::<String>()));
    }
    out
}

/// The lines of `text` that are in view in a box `r`, and the scroll that puts
/// the last of them at the bottom at most: a scroll past the end is the end.
fn window(text: &str, r: Rect, scroll: u16) -> (Vec<Line<'static>>, u16) {
    let lines = wrapped(text, r.width.saturating_sub(2) as usize);
    let room = r.height.saturating_sub(2) as usize;
    let at = (scroll as usize).min(lines.len().saturating_sub(room));
    let shown = lines
        .into_iter()
        .skip(at)
        .take(room)
        .map(Line::from)
        .collect();
    (shown, at as u16)
}

/// What the question of a dialog is drawn on: its box, and its lines.
struct Asked {
    r: Rect,
    lines: Vec<Line<'static>>,
    fits: bool,
}

/// The question of a confirm, in as many lines as it takes and never cut: when the
/// body is too small to show all of it, `fits` is false and the box says so.
fn ask(inside: Rect, said: &[String]) -> Asked {
    let w = inside.width.min(76);
    let text_w = w.saturating_sub(4) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    for (i, line) in said.iter().enumerate() {
        for part in wrapped(line, text_w) {
            let style = if i == 0 {
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            };
            lines.push(Line::from(Span::styled(format!(" {part}"), style)));
        }
    }
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(
        " [y] confirm    [n] or Esc cancel",
        Style::default().fg(Color::Yellow),
    )));
    let h = (lines.len() as u16).saturating_add(2);
    let fits = text_w >= 24 && h <= inside.height;
    if fits {
        let r = Rect::new(
            inside.x + inside.width.saturating_sub(w) / 2,
            inside.y + inside.height.saturating_sub(h) / 2,
            w,
            h,
        );
        return Asked { r, lines, fits };
    }
    let lines = vec![
        Line::from(Span::styled(
            " Too small to show the question.",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(
            " Make the terminal larger, or n.",
            Style::default().fg(Color::Gray),
        )),
    ];
    Asked {
        r: inside,
        lines,
        fits,
    }
}

fn draw_overlay(f: &mut Frame, ui: &mut Ui, v: &View) {
    let area = f.area();
    // A dialog sits in the body: the footer under it still shows its keys.
    let inside = frame(area)[1];
    ui.asked = false;
    match &mut ui.mode {
        InputMode::Modal {
            title,
            body,
            scroll,
        } => {
            let r = centered_rect(86, 82, inside);
            f.render_widget(Clear, r);
            let (lines, at) = window(body, r, *scroll);
            *scroll = at;
            f.render_widget(
                Paragraph::new(lines).block(raised(
                    format!(" {title} [Esc/q close, j/k scroll] "),
                    RAISED_BORDER,
                )),
                r,
            );
        }
        InputMode::Help { scroll } => {
            let r = centered_rect(80, 88, inside);
            f.render_widget(Clear, r);
            let lines = help_lines();
            let room = r.height.saturating_sub(2) as usize;
            let most = lines.len().saturating_sub(room) as u16;
            *scroll = (*scroll).min(most);
            f.render_widget(
                Paragraph::new(lines)
                    .block(raised(
                        " keys · from the one table · ? or Esc closes · j/k scroll ".into(),
                        RAISED_BORDER,
                    ))
                    .scroll((*scroll, 0)),
                r,
            );
        }
        InputMode::Confirm { act, subject } => {
            let asked = ask(inside, &subject.question(*act, &v.kube.context_name));
            f.render_widget(Clear, asked.r);
            f.render_widget(
                Paragraph::new(asked.lines).block(raised(" Confirm ".into(), Color::Red)),
                asked.r,
            );
            ui.asked = asked.fits;
        }
        InputMode::Pick(p) => draw_pick(f, area, p),
        InputMode::Palette(p) => draw_palette(f, area, p),
        InputMode::Normal | InputMode::Search => {}
    }
}

#[cfg(test)]
mod tests {
    use super::super::app::{keep_layout, kept_layout, Subject};
    use super::super::drawer::{Body, Drawer};
    use super::super::input::{lens_ref, pick_for, Names, PickKey};
    use super::super::keys::{Resolved, Scope};
    use super::super::lens::narrow;
    use super::super::palette::{Entry, Pal};
    use super::*;
    use crate::commands::console::providers::kubernetes::ResourceKind;
    use crate::commands::console::providers::workloads::CensusSnapshot;
    use crate::commands::up::compute::tests::light;
    use crate::commands::up::compute::{Linked, Target as Registered, TopRow, Update};
    use crate::config::ConsoleLayout;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use hanzo_gen::context::{Gpu, Machine, Metrics, Spec};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    const AREA: Rect = Rect {
        x: 0,
        y: 0,
        width: 120,
        height: 40,
    };

    fn machine() -> Machine {
        Machine {
            spec: Spec {
                os: "darwin".into(),
                arch: "arm64".into(),
                cpus: 12,
                memory: 36 << 30,
                gpus: vec![Gpu {
                    vendor: "apple".into(),
                    model: "M3 Max".into(),
                    memory: 0,
                }],
                ..Default::default()
            },
            metrics: Metrics {
                load1: 2.4,
                mem_used: 22 << 30,
                gpu_util: 0.12,
                cpu_util: Some(0.3),
                model: Some("zen-7".into()),
                decode: Some(41.2),
                prefill: Some(1200.0),
                ttft: Some(0.21),
                running: Some(1),
                waiting: Some(0),
                kv_cache: Some(0.12),
                ..Default::default()
            },
        }
    }

    /// A heartbeat from `host` for the record `dev_<label>`.
    fn target(id: &str, label: &str, host: &str) -> Registered {
        serde_json::from_value(serde_json::json!({
            "id": id, "label": label, "kind": "gpu", "status": "online", "host": host,
            "deviceId": format!("dev_{label}"),
            "spec": {"os": "linux", "arch": "amd64", "cpus": 32, "memory": 68719476736i64},
            "metricsAt": "2026-12-15T00:00:00Z"
        }))
        .unwrap()
    }

    /// This machine's OS calls it `dbc`; its registry record is named `isis`.
    fn board() -> Board {
        let mut b = Board::default();
        b.host = "dbc".into();
        b.device = Some("dev_isis".into());
        b.apply(Update::Local(Box::new(machine())));
        b.apply(Update::Fleet(Ok(vec![
            target("tgt_isis", "isis", "dbc"),
            target("tgt_dgx", "dgx", "dgx"),
            target("tgt_evo", "evo", "evo"),
        ])));
        b.apply(Update::ClusterNodes(vec![
            serde_json::from_value::<Linked>(
                serde_json::json!({"id": "mesh:dbc", "name": "dbc", "state": "online"}),
            )
            .unwrap(),
        ]));
        let record = |name: &str| {
            serde_json::from_value::<Linked>(
                serde_json::json!({"id": format!("dev_{name}"), "name": name, "state": "online"}),
            )
            .unwrap()
        };
        b.apply(Update::Linked(Ok(vec![
            record("isis"),
            record("dgx"),
            record("evo"),
        ])));
        let model = |id: &str, loaded: bool, port: Option<u16>, size: Option<f64>| ModelRow {
            id: id.into(),
            loaded,
            port,
            size_gib: size,
        };
        b.apply(Update::Models(vec![
            model("zen-7", true, Some(36900), None),
            model("kai-2", true, Some(8082), None),
            model("zen-7-mini", false, None, Some(13.0)),
        ]));
        b.apply(Update::Accounts {
            active: Some("hanzo/z".into()),
            all: vec!["hanzo/z".into(), "hanzo/dev".into()],
            api: "https://api.hanzo.ai".into(),
        });
        let work = |name: &str, host: &str, cpu: f32| TopRow {
            name: name.into(),
            kind: "Pod".into(),
            host: host.into(),
            status: "Running (1/1)".into(),
            cpu,
            mem: 1.0,
            bad: false,
        };
        b.set_top(vec![
            work("hanzo/gateway-1", "dbc", 4.0),
            work("hanzo/sql-0", "dbc", 2.0),
            work("hanzo/other-0", "dgx", 1.0),
        ]);
        b
    }

    fn census() -> CensusSnapshot {
        CensusSnapshot {
            hostname: "dbc".into(),
            workloads: Vec::new(),
            embedded_plugins: Vec::new(),
            standalone_legacy_plugins: Vec::new(),
            postgres_backends: 0,
            quasar_port_2380_open: false,
            cloud_version: None,
            cloud_revision: None,
            anomalies: Vec::new(),
        }
    }

    fn ui(tab: ViewTab) -> Ui {
        Ui::new(tab, "Read-only mode".into())
    }

    fn pod(name: &str, node: &str) -> ResourceRow {
        ResourceRow {
            kind: ResourceKind::Pods,
            namespace: "hanzo".into(),
            name: name.into(),
            ready: "1/1".into(),
            status: "Running".into(),
            restarts: 0,
            node: node.into(),
            age: "3d".into(),
            detail: String::new(),
            unhealthy: false,
            owner: String::new(),
            uid: String::new(),
            containers: Vec::new(),
        }
    }

    fn head_of(_: &KubeProvider) -> Head {
        Head::of(Some("hanzo"))
    }

    fn render(ui: &mut Ui, board: &Board, kube: &KubeProvider, rows: &[&ResourceRow]) -> Buffer {
        render_at(AREA, ui, board, kube, rows, None, &[], None)
    }

    /// The screen at `area`. `slice` is what the lens left of `rows`; without one
    /// the rows are all there are.
    #[allow(clippy::too_many_arguments)]
    fn render_at(
        area: Rect,
        ui: &mut Ui,
        board: &Board,
        kube: &KubeProvider,
        rows: &[&ResourceRow],
        slice: Option<&Slice>,
        acts: &[Act],
        detail: Option<&Detail>,
    ) -> Buffer {
        let head = head_of(kube);
        let machine = board.machine();
        let (models, mut slice_of) = machine
            .as_ref()
            .map(|u| board.slice_models(u))
            .unwrap_or_default();
        if ui.tab != ViewTab::Models {
            slice_of = Slice {
                ids: (0..rows.len()).collect(),
                done: vec![false; rows.len()],
                total: rows.len(),
                hidden: 0,
            };
        }
        let slice = slice.cloned().unwrap_or(slice_of);
        let lens = lens_ref(ui, board).clone();
        let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
        term.draw(|f| {
            draw(
                f,
                ui,
                &View {
                    kind: ResourceKind::Pods,
                    ns: Some("hanzo"),
                    head: &head,
                    kube,
                    board,
                    rows,
                    svc: &[],
                    models: &models,
                    census: &census(),
                    machine: machine.as_ref(),
                    slice: &slice,
                    lens: &lens,
                    acts,
                    detail,
                    stamp: "read 3s ago",
                },
            )
        })
        .unwrap();
        term.backend().buffer().clone()
    }

    fn lines(buf: &Buffer) -> Vec<String> {
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect()
    }

    fn text(buf: &Buffer) -> String {
        lines(buf).join("\n")
    }

    fn mouse(kind: MouseEventKind, x: u16, y: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::empty(),
        }
    }

    fn click(x: u16, y: u16) -> MouseEvent {
        mouse(MouseEventKind::Down(MouseButton::Left), x, y)
    }

    fn offline() -> KubeProvider {
        KubeProvider::offline("default", "no readable kubeconfig found")
    }

    /// The row on screen of the `i`th line of a list panel.
    fn first_row(panel: Rect, head: u16, i: u16) -> (u16, u16) {
        (panel.x + 6, panel.y + 1 + head + i)
    }

    /// What the loop does when a header item asks for its dropdown.
    fn open(of: Of, _kube: &KubeProvider, b: &Board, names: &Names, ui: &mut Ui) {
        let h = header(
            frame(AREA)[0],
            &Head::of(Some("hanzo")),
            b.machine().as_ref().map(|u| u.label.as_str()),
            b.account.as_deref(),
            Cloud::Ok,
        );
        let anchor = h.chips.iter().find(|c| c.of.is(&of)).map(|c| c.rect);
        ui.mode = InputMode::Pick(pick_for(of, b, names, Some("hanzo"), anchor));
    }

    /// A key into an open dropdown, the way the loop sends it.
    fn pk(p: &mut Pick, code: KeyCode) -> PickKey {
        let scope = if p.typing.is_some() {
            Scope::Type
        } else {
            Scope::Pick
        };
        let got = keys::lookup(scope, &mut None, KeyEvent::new(code, KeyModifiers::NONE));
        p.input(got)
    }

    fn page(b: &Board) -> compute::Page {
        compute::page(frame(AREA)[1], b, &b.units())
    }

    fn panel_first_rows(buf: &Buffer, r: Rect) -> String {
        (r.x + 1..r.right().saturating_sub(1))
            .map(|x| buf[(x, r.y + 1)].symbol())
            .collect()
    }

    #[test]
    fn nothing_is_filled_light_and_nothing_says_live_serve_or_accounts() {
        let b = board();
        let kube = offline();
        let p = pod("gateway-1", "dbc");
        for tab in ViewTab::ALL {
            for mode in [
                InputMode::Normal,
                InputMode::Modal {
                    title: "Machine isis".into(),
                    body: "name      isis".into(),
                    scroll: 0,
                },
            ] {
                let mut u = ui(tab);
                u.mode = mode;
                u.table.select(Some(0));
                let buf = render(&mut u, &b, &kube, &[&p]);
                for c in buf.content() {
                    assert!(!light(c.bg), "{tab:?}: light fill under {:?}", c.symbol());
                    assert!(
                        !c.modifier.contains(ratatui::style::Modifier::REVERSED),
                        "{tab:?}: reversed cell {:?}",
                        c.symbol()
                    );
                }
                let lines = lines(&buf);
                let all = lines.join("\n").to_lowercase();
                for word in ["live", "serving", "serve"] {
                    // The footer's hints and the model names are the only places it may appear.
                    let body: String = lines[..lines.len() - 3].join("\n").to_lowercase();
                    assert!(!body.contains(word), "{tab:?} says {word}:\n{all}");
                }
                assert!(
                    !lines[1..].iter().any(|l| l.contains("accounts")),
                    "{tab:?}: accounts appear below the header"
                );
            }
        }
    }

    fn near_white(c: Color) -> bool {
        match c {
            Color::White | Color::Gray => true,
            Color::Rgb(r, g, b) => r.min(g).min(b) >= 170,
            Color::Indexed(i) => i == 7 || i == 15 || i >= 250,
            _ => false,
        }
    }

    #[test]
    fn no_border_is_white_nothing_is_underlined_and_popups_are_raised() {
        let b = board();
        let kube = offline();
        let p = pod("gateway-1", "dbc");
        let borders = "─│┌┐└┘╭╮╰╯├┤┬┴┼";
        let mut seen = 0;
        for tab in ViewTab::ALL {
            let mut modes = vec![
                InputMode::Normal,
                InputMode::Modal {
                    title: "Machine isis".into(),
                    body: "name      isis".into(),
                    scroll: 0,
                },
            ];
            for of in [Of::Account, Of::Namespace, Of::Machine] {
                let mut u = ui(tab);
                open(of, &kube, &b, &Names::default(), &mut u);
                modes.push(u.mode);
            }
            for mode in modes {
                let mut u = ui(tab);
                u.mode = mode.clone();
                u.table.select(Some(0));
                let buf = render(&mut u, &b, &kube, &[&p]);
                for c in buf.content() {
                    assert!(
                        !c.modifier.contains(ratatui::style::Modifier::UNDERLINED),
                        "{tab:?}: underlined {:?}",
                        c.symbol()
                    );
                    if c.symbol().chars().all(|ch| borders.contains(ch)) && !c.symbol().is_empty() {
                        seen += 1;
                        assert!(
                            !near_white(c.fg),
                            "{tab:?}: bright border {:?} {:?}",
                            c.symbol(),
                            c.fg
                        );
                    }
                }
                // An open dropdown is raised: its own background, with a soft grey cursor row.
                if let InputMode::Pick(pick) = &mode {
                    let r = pick_rect(AREA, pick);
                    assert_eq!(
                        buf[(r.x, r.y)].bg,
                        compute::RAISED,
                        "{tab:?}: {:?}",
                        pick.of
                    );
                    let lines = pick_lines(AREA, pick);
                    assert!(
                        lines.iter().any(|(_, k)| *k == pick.at),
                        "{tab:?}: {:?} shows its cursor row",
                        pick.of
                    );
                    for (line, k) in lines {
                        let want = if k == pick.at {
                            compute::SOFT
                        } else {
                            compute::RAISED
                        };
                        assert_eq!(
                            buf[(line.x + 1, line.y)].bg,
                            want,
                            "{tab:?}: {:?} row {k}",
                            pick.of
                        );
                    }
                }
            }
        }
        assert!(seen > 500, "borders were checked: {seen}");
    }

    #[test]
    fn the_machine_list_shows_the_registered_name_never_the_hostname() {
        let b = board();
        let labels: Vec<String> = b.units().into_iter().map(|u| u.label).collect();
        assert_eq!(
            labels,
            ["isis", "dgx", "evo"],
            "`dbc` joins its record `isis` by device id"
        );
        let buf = render(&mut ui(ViewTab::Machines), &b, &offline(), &[]);
        let t = text(&buf);
        assert!(t.contains("isis"), "{t}");
        assert!(!t.contains("dbc"), "the old host name leaked:\n{t}");
        assert!(
            t.contains("hanzo/gateway-1") && !t.contains("hanzo/other-0"),
            "{t}"
        );
    }

    #[test]
    fn the_account_switcher_sits_in_the_top_right_and_a_click_opens_it() {
        let mut b = board();
        let head = head_of(&offline());
        let h = header(
            frame(AREA)[0],
            &head,
            Some("isis"),
            b.account.as_deref(),
            Cloud::Ok,
        );
        let acct = h
            .chips
            .iter()
            .find(|c| matches!(c.of, Of::Account))
            .unwrap()
            .rect;
        assert_eq!(acct.y, 0);
        assert_eq!(acct.right(), AREA.width, "flush with the right edge");
        let mut u = ui(ViewTab::Machines);
        let buf = render(&mut u, &b, &offline(), &[]);
        let top: String = (acct.x..acct.right())
            .map(|x| buf[(x, 0)].symbol())
            .collect();
        // Like every item it ends in a one-cell gap, which here is the margin at the edge.
        assert_eq!(top, " account hanzo/z ▾  ");
        let got = press(click(acct.x + 3, 0), AREA, &mut u, &mut b, &head, 0);
        assert!(matches!(got, Some(Intent::Open(Of::Account))), "{got:?}");
    }

    #[test]
    fn a_click_on_a_machine_brings_the_whole_view_to_it() {
        let mut b = board();
        let head = head_of(&offline());
        let mut u = ui(ViewTab::Machines);
        let (x, y) = first_row(page(&b).machines, 1, 1);
        assert!(press(click(x, y), AREA, &mut u, &mut b, &head, 0).is_none());
        assert_eq!(b.machine().unwrap().label, "dgx");
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert!(t.contains("machine dgx"), "{t}");
        assert!(t.contains("models · dgx"), "{t}");
        assert!(t.contains("workloads · dgx"), "{t}");
        assert!(
            t.contains("hanzo/other-0") && !t.contains("hanzo/gateway-1"),
            "{t}"
        );
    }

    #[test]
    fn a_click_on_a_model_focuses_it_and_the_models_say_what_serves() {
        let mut b = board();
        let head = head_of(&offline());
        let mut u = ui(ViewTab::Machines);
        let (x, y) = first_row(page(&b).models, 0, 1);
        press(click(x, y), AREA, &mut u, &mut b, &head, 0);
        assert_eq!((b.pane, b.model), (Pane::Models, 1));
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert!(t.contains("41.2 tok/s") && t.contains("idle"), "{t}");
    }

    #[test]
    fn every_tab_label_is_clickable_across_its_whole_cell_range() {
        let head = head_of(&offline());
        let h = header(
            frame(AREA)[0],
            &head,
            Some("isis"),
            Some("hanzo/z"),
            Cloud::Ok,
        );
        let mut right = 0;
        for (i, (tab, r)) in h.tabs.iter().enumerate() {
            assert_eq!(r.x, right, "no dead gap before {tab:?}");
            right = r.right();
            let digit = tab.title().chars().next().unwrap();
            assert_eq!(digit.to_digit(10), Some(i as u32 + 1));
            assert_eq!(
                ViewTab::from_digit(digit),
                Some(*tab),
                "the digit key still works"
            );
            for x in r.x..r.right() {
                let (mut u, mut b) = (ui(ViewTab::Usage), board());
                let got = press(click(x, r.y), AREA, &mut u, &mut b, &head, 0);
                assert!(
                    matches!(got, Some(Intent::Tab(t)) if t == *tab),
                    "{tab:?} at x={x}: {got:?}"
                );
            }
            // Clicked, the label is the active one: white, bold and underlined.
            let mut u = ui(*tab);
            let buf = render(&mut u, &board(), &offline(), &[]);
            let cell = &buf[(r.x + 1, r.y)];
            assert!(
                cell.modifier.contains(ratatui::style::Modifier::BOLD)
                    && cell.fg == Color::White
                    && !cell.modifier.contains(ratatui::style::Modifier::UNDERLINED),
                "{tab:?} is not drawn active"
            );
            let other = h.tabs.iter().find(|(t, _)| t != tab).unwrap().1;
            let cell = &buf[(other.x + 1, other.y)];
            assert!(
                !cell.modifier.contains(ratatui::style::Modifier::BOLD) && cell.fg != Color::White,
                "an inactive tab is dim"
            );
        }
    }

    #[test]
    fn inert_areas_do_nothing() {
        let head = head_of(&offline());
        let (mut u, mut b) = (ui(ViewTab::Workloads), board());
        let (p1, p2) = (pod("a-1", "dbc"), pod("b-2", "dbc"));
        render(&mut u, &b, &offline(), &[&p1, &p2]);
        u.table.select(Some(0));
        let before = (u.tab, u.table.selected(), b.selected, b.pane);
        for (x, y) in [
            (3, 0),
            (60, 0),
            (118, 2),
            (50, AREA.height - 1),
            (40, AREA.height - 4),
        ] {
            let got = press(click(x, y), AREA, &mut u, &mut b, &head, 2);
            assert!(got.is_none(), "({x},{y}) did something: {got:?}");
        }
        assert_eq!(before, (u.tab, u.table.selected(), b.selected, b.pane));
        assert!(matches!(u.mode, InputMode::Normal));
    }

    #[test]
    fn header_items_open_the_one_kind_of_dropdown() {
        let head = head_of(&offline());
        let b = board();
        let h = header(
            frame(AREA)[0],
            &head,
            Some("isis"),
            b.account.as_deref(),
            Cloud::Ok,
        );
        let wants = [Of::Namespace, Of::Machine, Of::Account];
        assert_eq!(h.chips.len(), wants.len());
        assert!(h.chips.iter().zip(&wants).all(|(c, w)| c.of.is(w)));
        for c in &h.chips {
            for x in c.rect.x..c.rect.right() {
                let (mut u, mut b) = (ui(ViewTab::Machines), board());
                let got = press(click(x, 0), AREA, &mut u, &mut b, &head, 0);
                assert!(
                    matches!(&got, Some(Intent::Open(of)) if of.is(&c.of)),
                    "{:?} at {x}: {got:?}",
                    c.of
                );
            }
        }
    }

    #[test]
    fn the_namespace_list_is_never_empty_when_the_cluster_is_down() {
        let kube = offline();
        let (b, mut u) = (board(), ui(ViewTab::Machines));
        open(Of::Namespace, &kube, &b, &Names::default(), &mut u);
        let t = text(&render(&mut u, &b, &kube, &[]));
        assert!(
            t.contains("namespaces") && t.contains("all") && t.contains("hanzo"),
            "{t}"
        );
        assert!(t.contains("unreachable"), "{t}");
        // A cluster that answered once leaves its last list.
        let names = Names {
            list: vec!["hanzo".into(), "tenant-a".into()],
            fresh: false,
            ..Names::default()
        };
        open(Of::Namespace, &kube, &b, &names, &mut u);
        let t = text(&render(&mut u, &b, &kube, &[]));
        assert!(t.contains("tenant-a") && t.contains("last known"), "{t}");
    }

    #[test]
    fn a_click_outside_closes_any_dropdown_and_inside_the_frame_keeps_it() {
        let kube = offline();
        for of in [Of::Account, Of::Namespace, Of::Machine] {
            let (mut b, mut u) = (board(), ui(ViewTab::Machines));
            open(of, &kube, &b, &Names::default(), &mut u);
            let InputMode::Pick(p) = &u.mode else {
                panic!()
            };
            let pop = pick_rect(AREA, p);
            let head = head_of(&kube);
            // On the frame's own border: it stays.
            press(
                click(pop.x, pop.bottom() - 1),
                AREA,
                &mut u,
                &mut b,
                &head,
                0,
            );
            assert!(matches!(u.mode, InputMode::Pick(_)));
            // Anywhere else: it closes, and nothing else is clicked through it.
            let got = press(click(2, AREA.height - 4), AREA, &mut u, &mut b, &head, 0);
            assert!(got.is_none() && matches!(u.mode, InputMode::Normal));
        }
    }

    #[test]
    fn the_filter_works_inside_a_dropdown() {
        let kube = offline();
        let (b, mut u) = (board(), ui(ViewTab::Machines));
        let names = Names {
            list: vec!["prod".into(), "lab".into()],
            fresh: true,
            ..Names::default()
        };
        open(Of::Namespace, &kube, &b, &names, &mut u);
        let InputMode::Pick(mut p) = u.mode.clone() else {
            panic!()
        };
        assert!(matches!(pk(&mut p, KeyCode::Char('/')), PickKey::Stay));
        for c in "pro".chars() {
            pk(&mut p, KeyCode::Char(c));
        }
        assert_eq!(p.shown(), vec![1]);
        u.mode = InputMode::Pick(p.clone());
        let t = text(&render(&mut u, &b, &kube, &[]));
        assert!(
            t.contains("/pro_") && t.contains("prod") && !t.contains("lab"),
            "{t}"
        );
        assert!(matches!(pk(&mut p, KeyCode::Enter), PickKey::Choose(1)));
        for c in "zz".chars() {
            pk(&mut p, KeyCode::Char(c));
        }
        u.mode = InputMode::Pick(p.clone());
        assert!(text(&render(&mut u, &b, &kube, &[])).contains("no match"));
        assert!(
            matches!(pk(&mut p, KeyCode::Esc), PickKey::Stay),
            "Esc clears the filter first"
        );
        assert!(
            matches!(pk(&mut p, KeyCode::Esc), PickKey::Close),
            "and closes the second time"
        );
    }

    #[test]
    fn right_click_opens_the_actions_and_the_wheel_walks_the_focused_list() {
        let (mut b, mut u) = (board(), ui(ViewTab::Machines));
        let head = head_of(&offline());
        let (x, y) = first_row(page(&b).machines, 1, 2);
        let got = press(
            mouse(MouseEventKind::Down(MouseButton::Right), x, y),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        assert!(matches!(got, Some(Intent::Menu)));
        assert_eq!(
            b.machine().unwrap().label,
            "evo",
            "the row under the pointer is picked first"
        );
        b.select(0);
        let (x, y) = first_row(page(&b).models, 0, 0);
        press(
            mouse(MouseEventKind::ScrollDown, x, y),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        assert_eq!(
            (b.pane, b.model),
            (Pane::Models, 1),
            "the wheel moves the list under the pointer, which has the keys from then on"
        );
    }

    #[test]
    fn a_table_row_is_clickable_and_a_menu_item_runs() {
        let (mut b, mut u) = (board(), ui(ViewTab::Workloads));
        b.select(1);
        let head = head_of(&offline());
        let (p1, p2) = (pod("a-1", "dgx"), pod("b-2", "dgx"));
        let rows = [&p1, &p2];
        render(&mut u, &b, &offline(), &rows);
        let body = frame(AREA)[1];
        assert!(press(click(8, body.y + 3), AREA, &mut u, &mut b, &head, 2).is_none());
        assert_eq!(u.table.selected(), Some(1));
        u.mode = InputMode::Pick(pick_for(
            Of::Action(
                vec![Act::Describe, Act::Logs],
                Box::new(Subject::Row(pod("b-2", "dgx"))),
            ),
            &b,
            &Names::default(),
            None,
            None,
        ));
        let InputMode::Pick(p) = &u.mode else {
            panic!()
        };
        let pop = pick_rect(AREA, p);
        let got = press(click(pop.x + 2, pop.y + 2), AREA, &mut u, &mut b, &head, 2);
        assert!(
            matches!(got, Some(Intent::Chosen(Of::Action(..), 1, _))),
            "{got:?}"
        );
    }

    #[test]
    fn a_filter_narrows_the_focused_list_and_no_match_says_so() {
        let mut b = board();
        b.lens[Pane::Machines as usize].query = "dg".into();
        b.settle();
        assert_eq!(
            b.machine().unwrap().label,
            "dgx",
            "focus moves to what the filter shows"
        );
        let t = text(&render(&mut ui(ViewTab::Machines), &b, &offline(), &[]));
        assert!(t.contains("/dg") && !t.contains("evo"), "{t}");

        let mut b = board();
        b.focus(1);
        b.lens[Pane::Models as usize].query = "zzz".into();
        let t = text(&render(&mut ui(ViewTab::Machines), &b, &offline(), &[]));
        assert!(
            t.contains("models · isis · /zzz") && t.contains("no match"),
            "{t}"
        );

        let mut u = ui(ViewTab::Workloads);
        u.lens[ViewTab::Workloads as usize].query = "zzz".into();
        let t = text(&render(&mut u, &board(), &offline(), &[]));
        assert!(t.contains("no match") && t.contains("/zzz"), "{t}");
    }

    #[test]
    fn an_unreachable_cluster_renders_cleanly() {
        let b = board();
        for tab in ViewTab::ALL {
            let t = text(&render(&mut ui(tab), &b, &offline(), &[]));
            assert!(t.contains("namespace hanzo"), "{tab:?}:\n{t}");
            assert!(
                !t.contains("connected") && !t.contains("degraded"),
                "no status dot: {t}"
            );
            assert!(!t.contains("cluster default"), "no cluster item: {t}");
        }
        let t = text(&render(&mut ui(ViewTab::Workloads), &b, &offline(), &[]));
        assert!(
            t.contains("cluster offline: no readable kubeconfig found"),
            "{t}"
        );
    }

    /// The text under a rectangle of the screen.
    fn under(buf: &Buffer, r: Rect) -> String {
        (r.x..r.right()).map(|x| buf[(x, r.y)].symbol()).collect()
    }

    /// The column of `needle` in a line of the screen.
    fn col_of(line: &str, needle: &str) -> u16 {
        let at = line
            .find(needle)
            .unwrap_or_else(|| panic!("`{needle}` is not in `{line}`"));
        line[..at].chars().count() as u16
    }

    #[test]
    fn the_footer_lists_the_keys_and_only_the_actions_the_row_has() {
        let b = board();
        let footer = |acts: &[Act]| {
            let mut u = ui(ViewTab::Machines);
            let buf = render_at(AREA, &mut u, &b, &offline(), &[], None, acts, None);
            lines(&buf)[AREA.height as usize - 2].clone()
        };
        let plain = footer(&[]);
        for want in [
            "j/k move",
            "Enter open",
            "/ search",
            "f facets",
            "s sort",
            "t done",
            ": palette",
            "? help",
            "q quit",
        ] {
            assert!(plain.contains(want), "{want}: {plain}");
        }
        assert!(
            !plain.contains("logs") && !plain.contains("restart"),
            "{plain}"
        );
        let pod = footer(&[Act::Describe, Act::Logs, Act::Delete, Act::CopyId]);
        for want in [
            "d describe",
            "L logs",
            "x delete",
            "y copy id",
            "/ search",
            "? help",
        ] {
            assert!(pod.contains(want), "{want}: {pod}");
        }
        assert!(!pod.contains("gpu") && !pod.contains("restart"), "{pod}");
        let machine = footer(&[Act::Open, Act::Gpu, Act::CopyId]);
        assert!(
            machine.contains("^G gpu") && !machine.contains("logs"),
            "{machine}"
        );
    }

    #[test]
    fn a_press_on_a_hint_is_the_key_it_shows_in_every_mode() {
        let (mut b, head) = (board(), head_of(&offline()));
        let mut u = ui(ViewTab::Machines);
        let buf = render_at(
            AREA,
            &mut u,
            &b,
            &offline(),
            &[],
            None,
            &[Act::Describe],
            None,
        );
        let hint = |u: &Ui, cmd: Cmd| u.hints.iter().find(|(_, c)| *c == cmd).map(|(r, _)| *r);
        let search = hint(&u, Cmd::Search).expect("a search hint");
        assert_eq!(
            search.y,
            AREA.height - 2,
            "the hints are on the line under the rule"
        );
        assert_eq!(under(&buf, search), "/ search");
        let got = press(
            click(search.x + 2, search.y),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        assert!(matches!(got, Some(Intent::Cmd(Cmd::Search))), "{got:?}");
        for (cmd, label) in [
            (Cmd::Palette, ": palette"),
            (Cmd::Help, "? help"),
            (Cmd::Act(Act::Describe), "d describe"),
        ] {
            let r = hint(&u, cmd).unwrap_or_else(|| panic!("{label}"));
            assert_eq!(under(&buf, r), label);
        }
        // A dialog has its own: yes and no.
        let mut u = ui(ViewTab::Machines);
        u.mode = InputMode::Confirm {
            act: Act::Delete,
            subject: Box::new(Subject::Machine(Unit::default())),
        };
        render_at(AREA, &mut u, &b, &offline(), &[], None, &[], None);
        let yes = hint(&u, Cmd::Yes).expect("a yes hint");
        let got = press(click(yes.x, yes.y), AREA, &mut u, &mut b, &head, 0);
        assert!(matches!(got, Some(Intent::Cmd(Cmd::Yes))), "{got:?}");
        // The rest of the footer line is not a button.
        let got = press(
            click(AREA.width - 1, AREA.height - 2),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        assert!(got.is_none());
    }

    #[test]
    fn a_narrow_footer_drops_hints_from_the_less_needed_end_and_keeps_the_help() {
        let b = board();
        for w in [50u16, 40, 30] {
            let area = Rect::new(0, 0, w, 24);
            let mut u = ui(ViewTab::Machines);
            let buf = render_at(
                area,
                &mut u,
                &b,
                &offline(),
                &[],
                None,
                &[Act::Describe, Act::Logs, Act::Delete, Act::CopyId],
                None,
            );
            let line = lines(&buf)[area.height as usize - 2].clone();
            assert!(line.contains("? help"), "{w}: {line}");
            for (r, _) in &u.hints {
                assert!(r.right() <= w, "{w}: a hint runs off the screen");
            }
            assert!(u.hints.len() < 14, "{w}: something was shed");
        }
    }

    #[test]
    fn the_search_shows_what_is_typed_the_count_and_the_letters_it_matched() {
        let b = board();
        let all = [pod("gateway-1", "dbc"), pod("sql-0", "dbc")];
        let mut u = ui(ViewTab::Workloads);
        u.mode = InputMode::Search;
        u.lens[ViewTab::Workloads as usize].query = "gw".into();
        let s = narrow(
            all.iter().map(|r| (r, None)),
            &u.lens[ViewTab::Workloads as usize],
            Instant::now(),
        );
        let rows: Vec<&ResourceRow> = s.ids.iter().map(|&i| &all[i]).collect();
        u.table.select(Some(0));
        let buf = render_at(AREA, &mut u, &b, &offline(), &rows, Some(&s), &[], None);
        let ls = lines(&buf);
        let foot = &ls[AREA.height as usize - 2];
        assert!(foot.contains("/gw_") && foot.contains("1/2"), "{foot}");
        assert!(
            ls[3].contains("/gw 1/2"),
            "the pane title carries the count: {}",
            ls[3]
        );
        let row = ls
            .iter()
            .position(|l| l.contains("gateway-1"))
            .expect("the match is listed");
        assert!(
            !ls.iter().any(|l| l.contains("sql-0")),
            "what does not match is not"
        );
        let x = col_of(&ls[row], "gateway-1");
        let lit = |i: u16| buf[(x + i, row as u16)].fg == Color::Yellow;
        assert!(lit(0) && lit(4), "g and w are lit on the cursor row");
        assert!(!lit(1) && !lit(2), "the letters between are not");
        // On a row that is not the cursor's they are lit as well.
        let mut u = ui(ViewTab::Workloads);
        u.lens[ViewTab::Workloads as usize].query = "gw".into();
        let rows = [&all[1], &all[0]];
        let s = Slice {
            ids: vec![0, 1],
            done: vec![false; 2],
            total: 2,
            hidden: 0,
        };
        u.table.select(Some(0));
        let buf = render_at(AREA, &mut u, &b, &offline(), &rows, Some(&s), &[], None);
        let ls = lines(&buf);
        let row = ls.iter().position(|l| l.contains("gateway-1")).unwrap();
        let x = col_of(&ls[row], "gateway-1");
        assert_eq!(buf[(x, row as u16)].fg, Color::Yellow);
        // The machines page lights its own.
        let mut b = board();
        b.lens[Pane::Machines as usize].query = "dg".into();
        b.settle();
        let mut u = ui(ViewTab::Machines);
        u.mode = InputMode::Search;
        let buf = render_at(AREA, &mut u, &b, &offline(), &[], None, &[], None);
        let ls = lines(&buf);
        let foot = &ls[AREA.height as usize - 2];
        assert!(foot.contains("/dg_") && foot.contains("1/3"), "{foot}");
        let panel = page(&b).machines;
        let row = (panel.y..panel.bottom())
            .find(|&y| under(&buf, Rect::new(panel.x, y, panel.width, 1)).contains("dgx"))
            .expect("dgx is listed in the machines panel");
        let line = under(&buf, Rect::new(panel.x, row, panel.width, 1));
        let x = panel.x + col_of(&line, "dgx");
        assert_eq!(buf[(x, row)].fg, Color::Yellow, "{line}");
        assert_eq!(buf[(x + 1, row)].fg, Color::Yellow, "{line}");
        assert_ne!(buf[(x + 2, row)].fg, Color::Yellow, "{line}");
    }

    #[test]
    fn a_finished_row_is_marked_dim_and_its_hidden_siblings_are_counted_in_the_title() {
        let b = board();
        let (live, gone) = (pod("gateway-1", "dbc"), pod("job-1", "dbc"));
        let s = Slice {
            ids: vec![0, 1],
            done: vec![false, true],
            total: 2,
            hidden: 3,
        };
        let mut u = ui(ViewTab::Workloads);
        u.table.select(Some(0));
        let buf = render_at(
            AREA,
            &mut u,
            &b,
            &offline(),
            &[&live, &gone],
            Some(&s),
            &[],
            None,
        );
        let ls = lines(&buf);
        assert!(ls[3].contains("3 done hidden (t)"), "{}", ls[3]);
        let row = ls.iter().position(|l| l.contains("job-1")).unwrap();
        assert!(
            ls[row].contains("✓") && ls[row].contains("done"),
            "{}",
            ls[row]
        );
        let x = col_of(&ls[row], "job-1");
        assert_eq!(buf[(x, row as u16)].fg, Color::DarkGray);
        // Nothing left but hidden ones says where they went.
        let s = Slice {
            hidden: 2,
            ..Slice::default()
        };
        let t = text(&render_at(
            AREA,
            &mut ui(ViewTab::Workloads),
            &b,
            &offline(),
            &[],
            Some(&s),
            &[],
            None,
        ));
        assert!(t.contains("2 finished hidden — t shows them"), "{t}");
    }

    #[test]
    fn the_drawer_sits_beside_the_list_and_fills_a_narrow_terminal() {
        let (mut b, head) = (board(), head_of(&offline()));
        let d = Detail {
            kind: "pods",
            title: "hanzo/gateway-1".into(),
            stamp: "read 3s ago".into(),
            fields: vec![("status", Some("Running".into())), ("node", None)],
            body: Body::Text("Name: gateway-1".into()),
        };
        let p = pod("gateway-1", "dbc");
        let mut u = ui(ViewTab::Workloads);
        u.table.select(Some(0));
        u.drawer = Some(Drawer::default());
        let buf = render_at(AREA, &mut u, &b, &offline(), &[&p], None, &[], Some(&d));
        let t = text(&buf);
        for want in [
            "pods hanzo/gateway-1",
            "read 3s ago",
            "status",
            "Running",
            "node",
            "—",
            "Name: gateway-1",
        ] {
            assert!(t.contains(want), "{want}:\n{t}");
        }
        let body = frame(AREA)[1];
        let r = drawer::rect(body);
        assert!(
            r.width < body.width && r.right() == body.right(),
            "beside the list: {r:?}"
        );
        assert!(!u.drawer.as_ref().unwrap().full);
        // A press inside it gives it the keys; the rows under it do not answer.
        let got = press(click(r.x + 3, r.y + 3), AREA, &mut u, &mut b, &head, 1);
        assert!(got.is_none() && u.drawer.as_ref().unwrap().focused);
        assert_eq!(u.table.selected(), Some(0));
        let got = press(
            mouse(MouseEventKind::ScrollDown, r.x + 3, r.y + 3),
            AREA,
            &mut u,
            &mut b,
            &head,
            1,
        );
        assert!(got.is_none());
        assert_eq!(
            u.drawer.as_ref().unwrap().scroll,
            3,
            "the wheel scrolls the drawer under it"
        );
        // On 80 columns it is the whole body, and so has the keys.
        let area = Rect::new(0, 0, 80, 24);
        let mut u = ui(ViewTab::Workloads);
        u.drawer = Some(Drawer::default());
        let buf = render_at(area, &mut u, &b, &offline(), &[&p], None, &[], Some(&d));
        let f = u.drawer.as_ref().unwrap();
        assert!(f.full && f.focused);
        assert!(text(&buf).contains("hanzo/gateway-1"));
        assert!(!text(&buf).contains("NAMESPACE"), "the list is under it");
        // An open drawer with nothing to show says so.
        let mut u = ui(ViewTab::Workloads);
        u.drawer = Some(Drawer::default());
        let t = text(&render_at(
            AREA,
            &mut u,
            &b,
            &offline(),
            &[],
            None,
            &[],
            Some(&Detail::nothing()),
        ));
        assert!(t.contains("nothing selected"), "{t}");
    }

    #[test]
    fn a_double_click_on_a_row_opens_it_and_a_single_one_only_selects() {
        let (mut b, head) = (board(), head_of(&offline()));
        let mut u = ui(ViewTab::Workloads);
        let (p1, p2) = (pod("a-1", "dgx"), pod("b-2", "dgx"));
        render(&mut u, &b, &offline(), &[&p1, &p2]);
        let body = frame(AREA)[1];
        let (x, y) = (8, body.y + 3);
        assert!(press(click(x, y), AREA, &mut u, &mut b, &head, 2).is_none());
        assert_eq!(u.table.selected(), Some(1));
        let got = press(click(x, y), AREA, &mut u, &mut b, &head, 2);
        assert!(matches!(got, Some(Intent::Cmd(Cmd::Open))), "{got:?}");
        // The machines page does the same on a machine. The first press brings the
        // page to that machine and may move the rows, so the second is aimed at
        // where the row is now.
        let mut u = ui(ViewTab::Machines);
        let (x, y) = first_row(page(&b).machines, 1, 1);
        assert!(press(click(x, y), AREA, &mut u, &mut b, &head, 0).is_none());
        let (x, y) = first_row(page(&b).machines, 1, 1);
        let got = press(click(x, y), AREA, &mut u, &mut b, &head, 0);
        assert!(matches!(got, Some(Intent::Cmd(Cmd::Open))), "{got:?}");
        // A press on another row is a selection, not the second of a pair.
        let (x, y) = first_row(page(&b).machines, 1, 2);
        assert!(press(click(x, y), AREA, &mut u, &mut b, &head, 0).is_none());
    }

    #[test]
    fn the_wheel_scrolls_the_table_by_a_row() {
        let (mut b, head) = (board(), head_of(&offline()));
        let mut u = ui(ViewTab::Workloads);
        let rows: Vec<ResourceRow> = (0..5).map(|i| pod(&format!("p-{i}"), "dgx")).collect();
        let refs: Vec<&ResourceRow> = rows.iter().collect();
        u.table.select(Some(0));
        render(&mut u, &b, &offline(), &refs);
        for want in [1, 2, 3] {
            press(
                mouse(MouseEventKind::ScrollDown, 30, 12),
                AREA,
                &mut u,
                &mut b,
                &head,
                5,
            );
            assert_eq!(u.table.selected(), Some(want));
        }
        for _ in 0..9 {
            press(
                mouse(MouseEventKind::ScrollDown, 30, 12),
                AREA,
                &mut u,
                &mut b,
                &head,
                5,
            );
        }
        assert_eq!(u.table.selected(), Some(4), "it stops at the last row");
        press(
            mouse(MouseEventKind::ScrollUp, 30, 12),
            AREA,
            &mut u,
            &mut b,
            &head,
            5,
        );
        assert_eq!(u.table.selected(), Some(3));
    }

    #[test]
    fn the_help_is_generated_from_the_key_table() {
        let b = board();
        let mut u = ui(ViewTab::Machines);
        u.mode = InputMode::Help { scroll: 0 };
        let t = text(&render(&mut u, &b, &offline(), &[]));
        for want in [
            "Move",
            "Panes and views",
            "Search and filter",
            "j Down",
            "move down",
            "keys",
        ] {
            assert!(t.contains(want), "{want}:\n{t}");
        }
        for row in keys::help() {
            if let keys::HelpLine::Group(g) = row {
                assert!(help_lines().iter().any(|l| l.to_string() == g), "{g}");
            }
        }
        u.mode = InputMode::Help { scroll: u16::MAX };
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert!(t.contains("drag a border"), "the end of the table:\n{t}");
        assert!(!t.contains("move down"), "and not its start");
    }

    fn entry(text: &str, hint: &str) -> Entry {
        Entry {
            text: text.into(),
            also: String::new(),
            hint: hint.into(),
            what: Pal::Cmd(Cmd::Sort),
        }
    }

    #[test]
    fn the_palette_lists_the_best_matches_lights_them_and_a_click_chooses() {
        let (mut b, head) = (board(), head_of(&offline()));
        let mut p = Palette::new(
            vec![
                entry("restart gateway", "deployments · hanzo"),
                entry("search this list", "/"),
                entry("go nodes", "cluster"),
            ],
            Vec::new(),
        );
        for c in "re".chars() {
            p.edit(&Resolved::Text(c));
        }
        let mut u = ui(ViewTab::Machines);
        u.mode = InputMode::Palette(p.clone());
        let buf = render(&mut u, &b, &offline(), &[]);
        let ls = lines(&buf);
        let first = ls
            .iter()
            .position(|l| l.contains("restart gateway"))
            .expect("the best match");
        assert!(
            ls.iter().any(|l| l.contains(": re_")),
            "the query is typed on the first line"
        );
        assert!(
            ls[first].contains("deployments · hanzo") && ls[first].contains("▶"),
            "{}",
            ls[first]
        );
        let x = col_of(&ls[first], "restart");
        assert_eq!(buf[(x, first as u16)].fg, Color::Yellow, "r is lit");
        assert!(
            !ls.iter().any(|l| l.contains("go nodes")),
            "what does not fit is not listed"
        );
        assert_eq!(
            buf[(x - 2, first as u16)].bg,
            SOFT,
            "the cursor row sits on the soft fill"
        );
        let r = palette_rect(AREA, &p);
        assert_eq!(buf[(r.x, r.y)].bg, RAISED, "raised off the page");
        // A click on a result sets the cursor there and asks for it to be run.
        p.edit(&Resolved::Cmd(Cmd::EraseAll));
        u.mode = InputMode::Palette(p.clone());
        render(&mut u, &b, &offline(), &[]);
        let line = palette_lines(AREA, &p)[2].0;
        let got = press(click(line.x + 4, line.y), AREA, &mut u, &mut b, &head, 0);
        assert!(matches!(got, Some(Intent::Cmd(Cmd::Accept))), "{got:?}");
        assert!(matches!(&u.mode, InputMode::Palette(p) if p.at == 2));
        // A click outside it closes it, and nothing underneath is pressed.
        let got = press(click(2, AREA.height - 6), AREA, &mut u, &mut b, &head, 0);
        assert!(got.is_none() && matches!(u.mode, InputMode::Normal));
    }

    #[test]
    fn every_mode_draws_at_every_size_without_losing_the_footer() {
        let b = board();
        let p = pod("gateway-1", "dbc");
        let palette = Palette::new(vec![entry("go nodes", "cluster")], Vec::new());
        let pick = pick_for(Of::Namespace, &b, &Names::default(), Some("hanzo"), None);
        let d = Detail::nothing();
        for (w, h) in [(120u16, 40u16), (80, 24), (60, 18)] {
            let area = Rect::new(0, 0, w, h);
            for tab in ViewTab::ALL {
                for mode in [
                    InputMode::Normal,
                    InputMode::Search,
                    InputMode::Palette(palette.clone()),
                    InputMode::Help { scroll: 0 },
                    InputMode::Modal {
                        title: "Logs".into(),
                        body: "line".into(),
                        scroll: 0,
                    },
                    InputMode::Pick(pick.clone()),
                ] {
                    for drawer_open in [false, true] {
                        let mut u = ui(tab);
                        u.mode = mode.clone();
                        u.table.select(Some(0));
                        u.drawer = drawer_open.then(Drawer::default);
                        let buf = render_at(
                            area,
                            &mut u,
                            &b,
                            &offline(),
                            &[&p],
                            None,
                            &[],
                            drawer_open.then_some(&d),
                        );
                        assert_eq!(buf.area, area);
                        let foot = lines(&buf)[h as usize - 2].clone();
                        assert!(
                            foot.contains("? help")
                                || foot.contains("back")
                                || foot.contains("accept"),
                            "{w}x{h} {tab:?} {mode:?}: {foot}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn without_colour_the_cursor_row_is_reversed_and_in_sixteen_colours_nothing_is_rgb() {
        use super::super::theme::{finish, Depth};
        let b = board();
        let mut buf = render(&mut ui(ViewTab::Machines), &b, &offline(), &[]);
        let mut sixteen = buf.clone();
        finish(&mut sixteen, Depth::Ansi16);
        assert!(
            sixteen
                .content()
                .iter()
                .all(|c| !matches!(c.fg, Color::Rgb(..)) && !matches!(c.bg, Color::Rgb(..))),
            "sixteen colours"
        );
        finish(&mut buf, Depth::Mono);
        assert!(
            buf.content()
                .iter()
                .any(|c| c.modifier.contains(Modifier::REVERSED)),
            "the cursor"
        );
        assert!(buf
            .content()
            .iter()
            .all(|c| c.fg == Color::Reset && c.bg == Color::Reset));
        assert!(text(&buf).contains("isis"), "and nothing was lost");
    }

    #[test]
    fn the_page_is_split_evenly_and_the_workloads_take_the_whole_right_column() {
        let b = board();
        let g = page(&b);
        let body = frame(AREA)[1];
        let rest_h = body.height - g.unit.height;
        assert_eq!(g.machines.width, g.models.width);
        assert!(
            g.machines.height.abs_diff(g.models.height) <= 1,
            "50/50: {g:?}",
            g = (g.machines, g.models)
        );
        assert_eq!(g.machines.x, g.models.x);
        assert_eq!(g.workloads.height, rest_h, "full height");
        assert!(g.workloads.height > g.machines.height && g.workloads.height > g.models.height);
        assert_eq!(g.workloads.right(), body.right());
        assert!(
            g.unit.height <= 9,
            "the heading stays compact: {}",
            g.unit.height
        );
    }

    #[test]
    fn a_drag_of_a_border_resizes_live_clamps_and_keeps_the_ratio() {
        let (mut b, mut u) = (board(), ui(ViewTab::Machines));
        let head = head_of(&offline());
        let g = page(&b);
        // The border between machines and models.
        let y = g.models.y;
        assert!(press(click(10, y), AREA, &mut u, &mut b, &head, 0).is_none());
        press(
            mouse(MouseEventKind::Drag(MouseButton::Left), 10, y + 4),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        let g2 = page(&b);
        assert!(
            g2.machines.height > g.machines.height,
            "the next render reflects it"
        );
        assert!(b.layout().rows > 50 && b.layout().cols == 50);
        let released = press(
            mouse(MouseEventKind::Up(MouseButton::Left), 10, y + 4),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        assert!(matches!(released, Some(Intent::Keep)), "{released:?}");
        // The border between the left column and the workloads, dragged to the far edge, stops at the minimum.
        let x = g2.workloads.x;
        press(click(x, g2.workloads.y + 3), AREA, &mut u, &mut b, &head, 0);
        press(
            mouse(MouseEventKind::Drag(MouseButton::Left), 119, 12),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        let g3 = page(&b);
        assert!(
            g3.workloads.width >= 24 && g3.machines.width >= 24,
            "no pane vanishes"
        );
        press(
            mouse(MouseEventKind::Drag(MouseButton::Left), 0, 12),
            AREA,
            &mut u,
            &mut b,
            &head,
            0,
        );
        let g4 = page(&b);
        assert!(g4.workloads.width >= 24 && g4.machines.width >= 24);
        // Keys do the same; = restores the default.
        b.set_layout(ConsoleLayout::default());
        b.resize(1, 0);
        assert_eq!(b.layout().cols, 55);
        b.pane = Pane::Models;
        b.resize(0, 1);
        assert_eq!(b.layout().rows, 45, "taller models take from the machines");
        b.set_layout(ConsoleLayout::default());
        assert_eq!(b.layout(), ConsoleLayout { cols: 50, rows: 50 });
    }

    #[test]
    fn the_layout_is_kept_as_ratios_and_a_corrupt_file_falls_back() {
        let dir = std::env::temp_dir().join(format!("hanzo-layout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.toml");
        let _ = std::fs::remove_file(&file);
        assert_eq!(
            kept_layout(Some(file.clone())),
            ConsoleLayout::default(),
            "missing: the default"
        );
        keep_layout(Some(file.clone()), ConsoleLayout { cols: 35, rows: 60 });
        assert_eq!(
            kept_layout(Some(file.clone())),
            ConsoleLayout { cols: 35, rows: 60 }
        );
        let kept = std::fs::read_to_string(&file).unwrap();
        assert!(
            kept.contains("cols = 35") && kept.contains("rows = 60"),
            "{kept}"
        );
        std::fs::write(&file, "layout = [[[ not toml").unwrap();
        assert_eq!(
            kept_layout(Some(file.clone())),
            ConsoleLayout::default(),
            "corrupt: the default"
        );
        keep_layout(Some(file.clone()), ConsoleLayout { cols: 20, rows: 20 });
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "layout = [[[ not toml",
            "a config it cannot read is left alone"
        );
        std::fs::write(&file, "[layout]\ncols = 900\nrows = 1\n").unwrap();
        assert_eq!(
            kept_layout(Some(file)),
            ConsoleLayout { cols: 85, rows: 15 },
            "out of range: clamped"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_narrow_terminal_shows_one_list_at_a_time_under_a_strip() {
        let area = Rect::new(0, 0, 80, 24);
        let mut b = board();
        let body = frame(area)[1];
        let g = compute::page(body, &b, &b.units());
        let strip = g.strip.expect("the strip");
        assert!(g.machines.area() > 0 && g.models.area() == 0 && g.workloads.area() == 0);
        let (mut u, head) = (ui(ViewTab::Machines), head_of(&offline()));
        // Click the models label: that list takes the whole body.
        let models = compute::strip_cells(strip)[1].1;
        press(
            click(models.x + 2, models.y),
            area,
            &mut u,
            &mut b,
            &head,
            0,
        );
        assert_eq!(b.pane, Pane::Models);
        let g = compute::page(body, &b, &b.units());
        assert!(g.models.area() > 0 && g.machines.area() == 0);
        assert_eq!(g.models.width, 80);
    }

    #[test]
    fn no_panel_begins_with_a_blank_row_at_any_size() {
        for (w, h) in [(120, 30), (120, 40), (80, 24)] {
            let area = Rect::new(0, 0, w, h);
            let b = board();
            let mut u = ui(ViewTab::Machines);
            let buf = render_at(area, &mut u, &b, &offline(), &[], None, &[], None);
            let g = compute::page(frame(area)[1], &b, &b.units());
            for (name, r) in [
                ("unit", g.unit),
                ("machines", g.machines),
                ("models", g.models),
                ("workloads", g.workloads),
            ] {
                if r.area() == 0 {
                    continue;
                }
                let first = panel_first_rows(&buf, r);
                assert!(
                    !first.trim().is_empty(),
                    "{w}x{h}: {name} begins blank:\n{}",
                    text(&buf)
                );
            }
        }
    }

    #[test]
    fn every_list_row_on_screen_answers_a_press() {
        let b = board();
        let (mut u, head) = (ui(ViewTab::Machines), head_of(&offline()));
        let buf = render(&mut u, &b, &offline(), &[]);
        let hits = targets(AREA, &u, &b, &head, 0);
        let covered = |label: &str, panel: Rect| {
            let y = (panel.y + 1..panel.bottom() - 1)
                .find(|&y| {
                    let row: String = (panel.x..panel.right())
                        .map(|x| buf[(x, y)].symbol())
                        .collect();
                    row.contains(label)
                })
                .unwrap_or_else(|| panic!("{label} is not drawn:\n{}", text(&buf)));
            assert!(
                hits.iter()
                    .any(|(r, t)| matches!(t, Target::Row(_, Some(_)))
                        && r.y == y
                        && r.intersects(Rect::new(panel.x + 3, y, 1, 1))),
                "{label} on row {y} answers no press"
            );
        };
        let g = page(&b);
        for label in ["isis", "dgx", "evo"] {
            covered(label, g.machines);
        }
        for label in ["zen-7", "kai-2", "zen-7-mini"] {
            covered(label, g.models);
        }
        for label in ["gateway-1", "sql-0"] {
            covered(label, g.workloads);
        }
        // Every tab label and header item is a target too.
        for tab in ViewTab::ALL {
            assert!(hits
                .iter()
                .any(|(_, t)| matches!(t, Target::Tab(x) if *x == tab)));
        }
        for of in [Of::Namespace, Of::Machine, Of::Account] {
            assert!(hits
                .iter()
                .any(|(_, t)| matches!(t, Target::Chip(x) if x.is(&of))));
        }
    }

    #[test]
    fn the_sign_in_item_is_clickable_and_each_cloud_state_has_its_own_words() {
        let head = head_of(&offline());
        let words = |b: &Board| text(&render(&mut ui(ViewTab::Machines), b, &offline(), &[]));
        let click_auth = |b: &mut Board| {
            let h = header(
                frame(AREA)[0],
                &head,
                Some("isis"),
                b.account.as_deref(),
                b.cloud(),
            );
            press(
                click(h.auth.x + 3, 0),
                AREA,
                &mut ui(ViewTab::Machines),
                b,
                &head,
                0,
            )
        };
        // The session has ended: the account is held, the cloud refuses it.
        let mut b = board();
        b.apply(Update::Fleet(Err(
            "session has ended (400 Bad Request): invalid_grant".into(),
        )));
        assert!(words(&b).contains("signed out — sign in"));
        assert!(matches!(click_auth(&mut b), Some(Intent::SignIn)));
        // No account held at all.
        b.accounts.clear();
        b.account = None;
        assert!(words(&b).contains("signed out — sign in"));
        assert!(matches!(click_auth(&mut b), Some(Intent::SignIn)));
        // The cloud simply does not answer: said, but there is nothing to sign in to.
        let mut b = board();
        b.apply(Update::Fleet(Err("connection refused".into())));
        let t = words(&b);
        assert!(t.contains("cloud not reachable"), "{t}");
        assert!(click_auth(&mut b).is_none());
        for b in [board(), b] {
            let t = words(&b);
            assert!(
                !t.contains("fleet unavailable") && !t.contains("auth:"),
                "{t}"
            );
        }
    }

    #[test]
    fn a_click_on_the_gpu_line_opens_and_closes_the_list_of_gpus() {
        let mut m = machine();
        m.spec.gpus.push(m.spec.gpus[0].clone());
        let mut b = board();
        b.apply(Update::Local(Box::new(m)));
        let (mut u, head) = (ui(ViewTab::Machines), head_of(&offline()));
        let line = b
            .gpus_hit(frame(AREA)[1])
            .expect("a machine with two GPUs has a GPU line");
        // The header's dropdown items carry a `▾` of their own: only the GPU line's caret counts.
        let caret = |u: &mut Ui, b: &Board| {
            text(&render(u, b, &offline(), &[]))
                .lines()
                .find(|l| l.contains("GPU") && l.contains("util"))
                .and_then(|l| l.chars().find(|c| matches!(c, '▸' | '▾')))
        };
        assert_eq!(caret(&mut u, &b), Some('▸'));
        press(click(line.x + 2, line.y), AREA, &mut u, &mut b, &head, 0);
        assert!(b.gpus_open);
        assert_eq!(caret(&mut u, &b), Some('▾'));
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert_eq!(
            t.lines()
                .filter(|l| l.contains("M3 Max") && l.contains("util"))
                .count(),
            2,
            "{t}"
        );
        let line = b.gpus_hit(frame(AREA)[1]).unwrap();
        press(click(line.x + 2, line.y), AREA, &mut u, &mut b, &head, 0);
        assert!(!b.gpus_open);
        assert_eq!(caret(&mut u, &b), Some('▸'));
        // A machine with one GPU has no list to open.
        assert!(board().gpus_hit(frame(AREA)[1]).is_none());
    }

    #[test]
    fn snapshot_120x40() {
        let mut b = board();
        b.select(0);
        let p = pod("gateway-1", "dbc");
        let buf = render(&mut ui(ViewTab::Machines), &b, &offline(), &[&p]);
        let shot = lines(&buf)
            .iter()
            .map(|l| l.trim_end().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        println!("{shot}");
        assert_eq!(buf.area, AREA);
    }

    fn confirm_of(act: Act, row: ResourceRow) -> InputMode {
        InputMode::Confirm {
            act,
            subject: Box::new(Subject::Row(row)),
        }
    }

    #[test]
    fn a_confirm_names_the_act_the_kind_the_place_and_the_cluster_and_says_when_it_could_not() {
        let b = board();
        let kube = offline();
        let mut u = ui(ViewTab::Workloads);
        u.mode = confirm_of(Act::Delete, pod("gateway-1", "dbc"));
        let t = text(&render(&mut u, &b, &kube, &[]));
        for want in [
            "Confirm",
            "delete?",
            "pods",
            "gateway-1",
            "hanzo",
            kube.context_name.as_str(),
        ] {
            assert!(t.contains(want), "{want}:\n{t}");
        }
        assert!(u.asked, "the whole question was drawn");
        // A name that does not fit on a line is carried over to the next, never cut.
        let long = "a".repeat(150);
        u.mode = confirm_of(Act::Delete, pod(&long, "dbc"));
        let t = text(&render_at(
            Rect::new(0, 0, 60, 30),
            &mut u,
            &b,
            &kube,
            &[],
            None,
            &[],
            None,
        ));
        let seen: usize = t.matches('a').count();
        assert!(u.asked);
        assert!(seen >= 150, "all {seen} of the 150 letters are on screen");
        // A terminal too small for it says so, and does not take a yes.
        u.mode = confirm_of(Act::Delete, pod(&"a".repeat(400), "dbc"));
        let t = text(&render_at(
            Rect::new(0, 0, 40, 14),
            &mut u,
            &b,
            &kube,
            &[],
            None,
            &[],
            None,
        ));
        assert!(!u.asked);
        assert!(t.contains("Too small to show the question"), "{t}");
        // Any other mode is not a question.
        u.mode = InputMode::Normal;
        render(&mut u, &b, &kube, &[]);
        assert!(!u.asked);
    }

    #[test]
    fn an_address_is_shown_whole_before_it_is_opened() {
        let b = board();
        let mut u = ui(ViewTab::Network);
        let mut ingress = pod("web", "-");
        ingress.kind = ResourceKind::Ingresses;
        ingress.detail = "https://hanzo.ai/some/long/path?with=query".into();
        u.mode = confirm_of(Act::Browse, ingress);
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert!(t.contains("open in browser?"), "{t}");
        assert!(
            t.contains("https://hanzo.ai/some/long/path?with=query"),
            "{t}"
        );
        assert!(u.asked);
    }

    #[test]
    fn a_modal_is_never_scrolled_past_its_end_and_the_end_is_one_key_from_the_page_above() {
        let b = board();
        let mut u = ui(ViewTab::Workloads);
        let body = || {
            (0..100)
                .map(|i| format!("line-{i:03}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        u.mode = InputMode::Modal {
            title: "Logs".into(),
            body: body(),
            scroll: u16::MAX,
        };
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert!(t.contains("line-099"), "the end is in view:\n{t}");
        assert!(!t.contains("line-000"));
        let InputMode::Modal { scroll, .. } = &u.mode else {
            panic!()
        };
        assert!(
            *scroll < 100,
            "the scroll is a place in the text, not u16::MAX: {scroll}"
        );
        let end = *scroll;
        // One key up shows one line more of what is above.
        let up = super::super::input::scrolled(end, Go::By(-1));
        assert_eq!(up, end - 1);
        u.mode = InputMode::Modal {
            title: "Logs".into(),
            body: body(),
            scroll: up,
        };
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert!(t.contains("line-098") && !t.contains("line-099"), "{t}");
        // The help is held to its end the same way.
        u.mode = InputMode::Help { scroll: u16::MAX };
        render(&mut u, &b, &offline(), &[]);
        let InputMode::Help { scroll } = &u.mode else {
            panic!()
        };
        assert!(*scroll < 500, "{scroll}");
        // A long line is wrapped to the box, and nothing of it is lost.
        u.mode = InputMode::Modal {
            title: "Logs".into(),
            body: "x".repeat(400),
            scroll: 0,
        };
        let t = text(&render(&mut u, &b, &offline(), &[]));
        assert_eq!(t.matches('x').count(), 400);
    }

    #[test]
    fn no_control_character_is_drawn_from_a_row_a_status_a_modal_or_a_question() {
        let b = board();
        let kube = offline();
        let nasty = "a\x1b[2Jb\x1b]52;c;ZXZpbA==\x07c\u{9b}d";
        let mut p = pod(nasty, "dbc");
        p.status = nasty.into();
        p.detail = nasty.into();
        let drawn = |buf: &Buffer| {
            buf.content()
                .iter()
                .all(|c| !c.symbol().chars().any(|ch| ch.is_control()))
        };
        // A row that no landing cleaned: the frame is scrubbed all the same.
        let mut u = ui(ViewTab::Workloads);
        u.status = nasty.into();
        let buf = render(&mut u, &b, &kube, &[&p]);
        assert!(drawn(&buf));
        assert!(
            text(&buf).contains("a"),
            "and the rest of the text is still there"
        );
        u.mode = InputMode::Modal {
            title: nasty.into(),
            body: format!("{nasty}\n{nasty}"),
            scroll: 0,
        };
        assert!(drawn(&render(&mut u, &b, &kube, &[&p])));
        u.mode = confirm_of(Act::Delete, p.clone());
        assert!(drawn(&render(&mut u, &b, &kube, &[&p])));
        let mut u = ui(ViewTab::Workloads);
        u.drawer = Some(Drawer::default());
        let d = Detail {
            kind: "pods",
            title: nasty.into(),
            stamp: nasty.into(),
            fields: vec![("status", Some(nasty.into()))],
            body: Body::Text(nasty.into()),
        };
        assert!(drawn(&render_at(
            AREA,
            &mut u,
            &b,
            &kube,
            &[&p],
            None,
            &[],
            Some(&d)
        )));
    }

    #[test]
    fn a_name_of_any_length_or_a_terminal_of_any_size_never_overflows_the_layout() {
        let huge = "n".repeat(70_000);
        let area = Rect::new(0, 0, 120, 40);
        let h = header(
            area,
            &Head { ns: huge.clone() },
            Some(huge.as_str()),
            Some(huge.as_str()),
            Cloud::Ok,
        );
        assert!(
            h.chips
                .iter()
                .all(|c| c.rect.width == 0 || c.rect.right() <= area.right()),
            "a chip is cut to the room it has, or has none"
        );
        let p = Pick::new(
            Of::Namespace,
            vec![huge.clone(), "b".into()],
            Some(0),
            Some(huge),
            None,
        );
        for (w, ht) in [(120, 40), (1, 1), (2, 2), (0, 0), (3, 1)] {
            let area = Rect::new(0, 0, w, ht);
            let r = pick_rect(area, &p);
            assert!(r.width <= area.width && r.height <= area.height);
            let _ = pick_lines(area, &p);
        }
    }
}
