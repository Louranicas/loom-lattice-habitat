//! T3.1 — detection-manifest TOML rule engine + clean-room agent manifests.
//!
//! Fiber **T3.1** fills [`snapshot`], [`rules`], and [`engine`] and re-exports
//! its public surface from here (`pub use`). The clean-room manifest DATA lives
//! OUTSIDE `src/`, at the repo root `manifests/agents/{claude-code,codex,pi,
//! opencode}.toml` (G6 clean-room law — authored from terminal-observable
//! behaviour only, NEVER from Herdr source). Tests embed those four files with
//! `include_str!` (the ll-cli agent-guide / ll-core schema-drift pattern) to
//! keep the lib itself IO-free.
//!
//! Public surface T3.2/T3.4 consume (do not change without updating
//! `DESIGN_P3.md` §4): `snapshot::PaneSnapshot`, `snapshot::AgentState`,
//! `rules::{DetectionManifest, Rule, Matcher, Region}`, and
//! `engine::evaluate` (deterministic: highest-priority rule wins, ties broken
//! stably by declaration order; unknown => `AgentState::Unknown`, never a
//! fabricated "safe" state).
//!
//! Architect stub (amendment A1): this file's `pub mod` lines are pre-wired so
//! the crate compiles at every batch boundary; T3.1 fills the submodule bodies
//! and adds re-exports here.

pub mod engine;
pub mod rules;
pub mod snapshot;

pub use engine::evaluate;
pub use rules::{DetectionManifest, ManifestError, Matcher, Region, Rule};
pub use snapshot::{AgentState, AgentStateError, PaneSnapshot};
