//! `ll-agent` — detection manifests (TOML rules engine), hook-authority
//! precedence, attention math, actuator adapters. Boundary: no UI rendering.
//!
//! LL-GENESIS-20260705 · P3 (Agent Assimilation + Attention). Census: this
//! package is a canonical member of `gates/member-manifest.toml` (GATE-LL-0
//! byte-match law). This crate's P3 surface is minted by three disjoint,
//! per-module-leased fibers whose file ownership is recorded in `DESIGN_P3.md`
//! (module surfaces + boundary laws per `specs/ARCHITECTURE_CRATES.md` §1-2,
//! binding). The `pub mod` lines, dependency set, and module stubs below were
//! pre-registered by the P3 architect (amendment A1) so coder fibers only ever
//! fill bodies inside their own listed files — never this file or `Cargo.toml`.
//!
//! # P3 module map (GATE-LL-3, gate-map.toml)
//!
//! - [`manifests`] — **T3.1**: the detection-manifest TOML rule engine
//!   (state/priority/region matchers over a `PaneSnapshot` — `osc_title`,
//!   `prompt_box_body`, `bottom_non_empty_lines` — with deterministic,
//!   highest-priority-wins evaluation and stable tie-breaking) plus the four
//!   CLEAN-ROOM agent manifests (`manifests/agents/{claude-code,codex,pi,
//!   opencode}.toml`, repo root; G6 clean-room law — NEVER from Herdr source).
//!   Foundation fiber: mints the shared `PaneSnapshot`/`AgentState` types.
//! - [`authority`] — **T3.2**: the lifecycle-hook authority + fenced-edit
//!   integrations installer. When hook events are active they are the SOLE
//!   state authority; [`manifests`] detection is the fallback. Reads
//!   [`manifests`]; adds no type the other fibers must import.
//! - [`adversarial`] — **T3.4**: the NA-7 hostile/ambiguous pane-snapshot
//!   corpus + the zero-unsafe-send proof harness (unknown => blocked, never
//!   => proceed). Reads [`manifests`] + [`authority`]; authors tests +
//!   fixtures, not production features (any minimal seam it needs stays in
//!   its OWN files, else it is reported to the assembler).
//!
//! # Cross-fiber type contract (`DESIGN_P3.md` §4, binding)
//!
//! [`manifests`] is the foundation fiber (build wave 1): it mints
//! `PaneSnapshot`, `AgentState`, and the rule/decision types. [`authority`]
//! and [`adversarial`] (build wave 2/3) consume that surface read-only. No
//! fiber edits another fiber's files; the fail-closed law is absolute
//! (unknown state never renders/decides "safe to proceed").
//!
//! # P6 addition (GATE-LL-NAV, `SPEC_p6-nav-and-profiles_LL20260708.md` §3)
//!
//! - [`autolock`] — **T6.3**: the fg-process autolock engage/release state
//!   machine plus nested-multiplexer (`$ZELLIJ`/`$TMUX`/`$STY`) advisory
//!   detection. Greenfield — reads none of [`manifests`]/[`authority`]/
//!   [`adversarial`] and adds no type those P3 modules must import.
#![forbid(unsafe_code)]

pub mod adversarial;
pub mod authority;
pub mod autolock;
pub mod manifests;
