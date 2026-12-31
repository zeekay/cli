//! Unified execution target, typed resource flags, placement resolver, run receipts,
//! and native binary ZAP v2 run lifecycle (`/v1/workflow` + `/v1/ws` + `POST /v1/zap`).
//!
//! One algebraic model shared across `hanzo model`, `hanzo science`, `hanzo memory`,
//! and all 8 lifecycle verbs — zero duplicated flag definitions and zero leaked internal IDs.

pub mod flow_stream;
pub mod jobs;
pub mod project;
pub mod target;

/// Tests that set `HANZO_STATE_DIR` take turns: it is the whole process's.
#[cfg(test)]
pub(crate) static STATE_ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub use project::{discover_cwd_project, scaffold_hanzo_toml, ReproducibilityPin};
pub use target::{
    emit_plan, emit_receipt, extract_exec_flags, fetch_fleet_workers, has_exec_flags,
    probe_local_capabilities, receipt_from_dispatch, resolve_placement, resolve_placement_live,
    ExecFlags, ExecTarget, PlacementMode,
};
