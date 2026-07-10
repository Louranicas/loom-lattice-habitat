//! T5.3 — Loom workflow gating: the arc-gate (LL-GENESIS P5 Ops Substrates,
//! `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §4, `SPEC_p5-ops-resolutions_LL20260707.md`).
//!
//! ## The forbidden transition
//!
//! `lattice loom plan`/`draft` is a **read-only lane** ([`LoomPlan`]):
//! building one never fails, never consults arming state, and can never
//! auto-promote into an executable run — the schematic's own `PLAN
//! -.->|no auto-promote|-> RUNREQ` edge. `lattice loom run <id>` is,
//! conversely, a **forbidden transition** unless it clears the arc-gate:
//! ALL THREE of *armed* AND *contract-valid* AND *receipt-schema-valid*
//! must hold ([`ArcGate::evaluate`]). This module makes that forbiddenness
//! structural, not merely a runtime check a caller could route around:
//!
//! - [`RunToken`] — the only value that could ever authorize proceeding
//!   toward execution — has a private field and no public constructor
//!   anywhere in this crate except [`ArcGate::evaluate`]. This is the exact
//!   shape `ll_comms::dispatch::permit::SendPermit` already proves for the
//!   wider habitat's actuation gate (ruling seq 3036, studied — not
//!   depended on: `ll-loom` cannot add `ll-comms` as a dependency under
//!   this fiber's file lease, so the *pattern* is mirrored independently,
//!   never imported):
//!
//! ```compile_fail
//! # use ll_loom::gating::RunToken;
//! // RunToken's field is private and no public constructor other than
//! // `ArcGate::evaluate` exists anywhere in this crate; this cannot
//! // compile from outside the module that defines it.
//! let _fabricated = RunToken(());
//! ```
//!
//! - [`LoomPlan`] exposes no `execute`/`run` method and no conversion to
//!   [`RunToken`] — there is no call a caller could make on a plan/draft
//!   value that would ever produce one:
//!
//! ```compile_fail
//! # use ll_loom::gating::{LoomPlan, RunToken};
//! fn take_token(_: RunToken) {}
//! fn no_execute_path_exists_on_a_plan(plan: LoomPlan) {
//!     // LoomPlan has no method that ever produces a RunToken -- this
//!     // call site cannot compile no matter what is tried, because no
//!     // such method exists anywhere on the type.
//!     take_token(plan.execute());
//! }
//! ```
//!
//! ## Composition, never re-minting (`DESIGN_P4.md` §0 laws, extended here)
//!
//! - **Contract validity** composes [`crate::contract::LoomContract::validate`]
//!   directly (the sealed P2 validation logic) — [`ArcGate::evaluate`] never
//!   re-implements a single one of its rules.
//! - **Receipt schema validity** composes [`ll_core::LatticeReceipt::validate`]
//!   directly — same law, over the sealed `ll-core` receipt type.
//! - **Arming** is never read live by this crate. [`ArmingView`] is a typed,
//!   injected seam: hermetic tests (and this module's own test suite) drive
//!   it with [`StaticArmingView`] fixtures (`Armed`/`Unset`); resolving the
//!   real `factory.authorize.*` key is a daemon live-lane concern (T5.5),
//!   strictly outside `ll-loom`'s IO-free boundary law (`ARCHITECTURE_CRATES.md`
//!   §1-2 — no pane/terminal code, no provider SDKs). This mirrors the
//!   habitat's own read-never-write-on-arming-keys discipline, applied at
//!   the type level: nothing in this module can even *attempt* a live read.
//! - **Actuation** (P4 `admit()` + `SendPermit`, ruling 3036) is a further,
//!   daemon-layer wiring concern this module deliberately does not reach:
//!   [`RunToken`] is the passport a downstream layer requires before it may
//!   proceed toward that gate, not a call to it. Hermetically, this fiber's
//!   actuation seam stays typed and inert — never live-wired here.
//!
//! ## Registry probe honesty
//!
//! [`probe_registry`] probes the three habitat loom surfaces
//! (`bin/loom-*`, `loom-dependencies`, TIERWRIGHT `:8201`) and is honest on
//! every absent one: [`SurfaceStatus::Absent`]/[`SurfaceStatus::Degraded`]
//! are the fail-closed defaults, never a fabricated [`SurfaceStatus::Present`]
//! for a surface the probe could not actually confirm. The two
//! filesystem-backed surfaces are probed with real `std::fs` reads rooted
//! at a caller-supplied path (hermetic tests point this at the vendored
//! `tests/fixtures/loom_surfaces/**` fixture tree, never the real
//! workspace); TIERWRIGHT is a live network service, so its probe is an
//! injected [`TierwrightProbe`] seam ([`RecordedTierwrightProbe`] is the
//! hermetic fixture every test in this module and `tests/gating.rs` drives
//! — no live socket is ever opened by this crate's own test suite).
//!
//! ## Clean-room note (G6)
//!
//! This module was designed by studying `ll_comms::dispatch::permit::SendPermit`
//! (an in-workspace, already-sealed P4 exemplar) and the recorded-probe
//! idiom in `ll_comms::bridges::probe` — never Herdr source, which this
//! fiber never opened.

use std::fmt;
use std::path::Path;

use thiserror::Error;

use ll_core::{CoreError, LatticeReceipt};

use crate::contract::{ContractError, LoomContract, LoomEnvelope, LoomType};

// ============================================================================
// Arming — injected, never read live
// ============================================================================

/// Whether a campaign currently reads as armed, as resolved by an injected
/// [`ArmingView`] — this crate **never** reads a live `factory.authorize.*`
/// key itself; see the module docs' "composition, never re-minting"
/// section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmingState {
    /// The campaign reads as armed.
    Armed,
    /// The campaign is unset, or unknown to the view — the fail-closed
    /// default.
    Unset,
}

impl ArmingState {
    /// Returns this state's canonical, lower-case wire-style string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Armed => "armed",
            Self::Unset => "unset",
        }
    }
}

impl fmt::Display for ArmingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An injected view over which campaigns currently read as armed.
///
/// [`ArcGate::evaluate`] takes `&dyn ArmingView` rather than ever reading a
/// live key itself: hermetic tests inject [`StaticArmingView`] fixtures; the
/// real `factory.authorize.*` key is resolved by the daemon's live lane and
/// wired in at that layer (T5.5), never here — `ll-loom` stays IO-free, the
/// same boundary law [`crate::capsule_decay::Clock`] already establishes for
/// wall-clock access.
pub trait ArmingView {
    /// Returns the current [`ArmingState`] for `campaign`. Implementations
    /// MUST default to [`ArmingState::Unset`] for a campaign they hold no
    /// information about — fail-closed: an unknown campaign is never armed.
    fn arming_state(&self, campaign: &str) -> ArmingState;
}

/// A hermetic, in-memory [`ArmingView`] fixture: a fixed per-campaign
/// [`ArmingState`] map built once at construction, never touching a live
/// key. A campaign absent from the map reads [`ArmingState::Unset`] (the
/// fail-closed default [`ArmingView::arming_state`]'s contract requires).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticArmingView {
    states: std::collections::BTreeMap<String, ArmingState>,
}

impl StaticArmingView {
    /// Builds an empty view: every campaign reads [`ArmingState::Unset`]
    /// until [`Self::with_state`] records one.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: records `campaign`'s [`ArmingState`], returning `self` for
    /// chaining. A later call for the same `campaign` replaces the earlier
    /// one.
    #[must_use]
    pub fn with_state(mut self, campaign: impl Into<String>, state: ArmingState) -> Self {
        self.states.insert(campaign.into(), state);
        self
    }
}

impl ArmingView for StaticArmingView {
    fn arming_state(&self, campaign: &str) -> ArmingState {
        self.states.get(campaign).copied().unwrap_or(ArmingState::Unset)
    }
}

// ============================================================================
// The arc-gate — RunToken, ArcGateRefusal, ArcGate
// ============================================================================

/// The unforgeable proof that [`ArcGate::evaluate`] found a `lattice loom
/// run` request armed, contract-valid, and receipt-schema-valid.
///
/// See the module docs for the `compile_fail` doctest proving this cannot
/// be constructed from outside this module, and for why this crate never
/// itself calls onward to P4 `admit()`/`SendPermit` (that wiring is a
/// daemon-layer, T5.5 concern).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunToken(());

/// Why [`ArcGate::evaluate`] refused to mint a [`RunToken`] — always
/// exactly one of the three arc-gate conditions
/// (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §4: ARM → CONTRACT →
/// RSCHEMA), checked in that fixed order so the first failing gate is
/// always the one reported.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArcGateRefusal {
    /// The request's campaign (`contract.identity.campaign`) does not read
    /// [`ArmingState::Armed`] under the injected [`ArmingView`] — the
    /// forbidden-transition default: `lattice loom run` is unreachable
    /// while unarmed.
    #[error("arc-gate refused: campaign '{campaign}' is not armed")]
    Unarmed {
        /// The campaign that failed the arm check.
        campaign: String,
    },
    /// The contract failed [`crate::contract::LoomContract::validate`]
    /// (composed directly, never re-implemented here).
    #[error("arc-gate refused: contract invalid: {0}")]
    ContractInvalid(#[source] ContractError),
    /// The completion receipt failed [`ll_core::LatticeReceipt::validate`]
    /// (composed directly, never re-implemented here).
    #[error("arc-gate refused: receipt schema invalid: {0}")]
    ReceiptSchemaInvalid(#[source] CoreError),
}

impl ArcGateRefusal {
    /// Returns `true` if this refusal is [`Self::Unarmed`].
    #[must_use]
    pub fn is_unarmed(&self) -> bool {
        matches!(self, Self::Unarmed { .. })
    }

    /// Returns `true` if this refusal is [`Self::ContractInvalid`].
    #[must_use]
    pub fn is_contract_invalid(&self) -> bool {
        matches!(self, Self::ContractInvalid(_))
    }

    /// Returns `true` if this refusal is [`Self::ReceiptSchemaInvalid`].
    #[must_use]
    pub fn is_receipt_schema_invalid(&self) -> bool {
        matches!(self, Self::ReceiptSchemaInvalid(_))
    }
}

/// The arc-gate (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §4): the sole
/// mint point for [`RunToken`]. A `lattice loom run` request must clear ALL
/// THREE conditions — armed, contract-valid, receipt-schema-valid — before
/// this crate will ever produce a token a downstream layer could use to
/// proceed toward actuation.
#[derive(Debug)]
pub struct ArcGate;

impl ArcGate {
    /// Evaluates the arc-gate for `contract`'s own campaign
    /// (`contract.identity.campaign` — deliberately **never** a separately
    /// caller-supplied campaign string, which would open a confused-deputy
    /// channel: a caller could otherwise claim an armed campaign unrelated
    /// to the contract actually being run).
    ///
    /// Checks in fixed order (mirrors the schematic's own ARM → CONTRACT →
    /// RSCHEMA short-circuit): (1) `arming_view.arming_state(campaign) ==
    /// `[`ArmingState::Armed`]; (2) `contract.validate()`; (3)
    /// `completion_receipt.validate()`. The first failing check is always
    /// the one reported — later checks never run once an earlier one has
    /// already failed, so a refusal never reflects a stale or
    /// partially-evaluated state.
    ///
    /// # Errors
    ///
    /// Returns [`ArcGateRefusal::Unarmed`] if `contract`'s campaign does not
    /// read [`ArmingState::Armed`]; [`ArcGateRefusal::ContractInvalid`] if
    /// `contract.validate()` fails; [`ArcGateRefusal::ReceiptSchemaInvalid`]
    /// if `completion_receipt.validate()` fails.
    pub fn evaluate(
        arming_view: &dyn ArmingView,
        contract: &LoomContract,
        completion_receipt: &LatticeReceipt,
    ) -> Result<RunToken, ArcGateRefusal> {
        let campaign = contract.identity.campaign.as_str();
        if arming_view.arming_state(campaign) != ArmingState::Armed {
            return Err(ArcGateRefusal::Unarmed {
                campaign: campaign.to_string(),
            });
        }
        contract.validate().map_err(ArcGateRefusal::ContractInvalid)?;
        completion_receipt
            .validate()
            .map_err(ArcGateRefusal::ReceiptSchemaInvalid)?;
        Ok(RunToken(()))
    }
}

// ============================================================================
// Plan/draft lane — always allowed, structurally a dead end
// ============================================================================

/// A read-only plan/draft view of a loom (`lattice loom plan`/`draft`).
///
/// This lane is **always allowed** — building a [`LoomPlan`] never fails
/// and never consults an [`ArmingView`] — and it is structurally a dead end
/// toward execution: see the module docs' second `compile_fail` doctest.
/// The only way to obtain a [`RunToken`] is [`ArcGate::evaluate`], which
/// takes a [`LoomContract`] + [`LatticeReceipt`] directly, never a
/// [`LoomPlan`] — so "plan" and "run" are two lanes with no auto-promotion
/// path between them, matching the schematic's `PLAN -.->|no
/// auto-promote|-> RUNREQ` edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomPlan {
    loom_id: String,
    campaign: String,
    loom_type: LoomType,
    envelope: LoomEnvelope,
    contract_valid: bool,
}

impl LoomPlan {
    /// Drafts a read-only plan view of `contract`. Never fails: even a
    /// contract that would currently fail
    /// [`crate::contract::LoomContract::validate`] still produces a plan
    /// (with [`Self::contract_valid`] reporting `false`) — the plan/draft
    /// lane observes state, it never gates on it (gating is
    /// [`ArcGate::evaluate`]'s job, at run-request time, not plan time).
    #[must_use]
    pub fn draft(contract: &LoomContract) -> Self {
        Self {
            loom_id: contract.identity.loom_id.clone(),
            campaign: contract.identity.campaign.clone(),
            loom_type: contract.identity.loom_type,
            envelope: contract.envelope,
            contract_valid: contract.is_valid(),
        }
    }

    /// Returns the planned loom's identifier.
    #[must_use]
    pub fn loom_id(&self) -> &str {
        &self.loom_id
    }

    /// Returns the planned loom's campaign.
    #[must_use]
    pub fn campaign(&self) -> &str {
        &self.campaign
    }

    /// Returns the planned loom's topology shape.
    #[must_use]
    pub fn loom_type(&self) -> LoomType {
        self.loom_type
    }

    /// Returns the planned loom's permission-envelope ceiling.
    #[must_use]
    pub fn envelope(&self) -> LoomEnvelope {
        self.envelope
    }

    /// Returns whether the underlying contract currently validates.
    ///
    /// `false` here is informative only — the plan lane never refuses to
    /// build on an invalid contract. A caller intending to actually run
    /// this loom will hit [`ArcGateRefusal::ContractInvalid`] at
    /// [`ArcGate::evaluate`] time regardless of what this returned.
    #[must_use]
    pub fn contract_valid(&self) -> bool {
        self.contract_valid
    }
}

// ============================================================================
// Registry probe — honest on absent surfaces
// ============================================================================

/// One of the three habitat loom-surface kinds the registry probe covers
/// (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §4: `bin/loom-*`,
/// `loom-dependencies`, TIERWRIGHT `:8201`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoomSurface {
    /// The `bin/loom-*` front-door binaries.
    BinLoomCli,
    /// The `loom-dependencies` standalone corpus.
    LoomDependencies,
    /// The Loom Kernel / TIERWRIGHT service (`:8201`).
    TierwrightKernel,
}

impl LoomSurface {
    /// Every [`LoomSurface`] variant, in declaration order.
    pub const ALL: [LoomSurface; 3] = [Self::BinLoomCli, Self::LoomDependencies, Self::TierwrightKernel];

    /// Returns this surface's canonical, lower-case wire-style string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BinLoomCli => "bin_loom_cli",
            Self::LoomDependencies => "loom_dependencies",
            Self::TierwrightKernel => "tierwright_kernel",
        }
    }
}

impl fmt::Display for LoomSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The honest status of one [`LoomSurface`] probe. Never fabricated
/// [`Self::Present`] for a surface the probe could not actually confirm —
/// the same "record/replay never manufactures a fabricated green" law
/// P4's bridge probes already establish for service health
/// (`ll_comms::bridges::probe`, studied for the idiom, not depended on).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceStatus {
    /// The surface was found and looks structurally sound.
    Present {
        /// A short, human-readable description of what was found.
        detail: String,
    },
    /// The surface was not found at all.
    Absent,
    /// The surface was partially found, or found but structurally
    /// incomplete or unreachable.
    Degraded {
        /// Why this surface renders degraded rather than present.
        reason: String,
    },
}

impl SurfaceStatus {
    /// Returns `true` if this status is [`Self::Present`].
    #[must_use]
    pub fn is_present(&self) -> bool {
        matches!(self, Self::Present { .. })
    }

    /// Returns `true` if this status is [`Self::Absent`].
    #[must_use]
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    /// Returns `true` if this status is [`Self::Degraded`].
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        matches!(self, Self::Degraded { .. })
    }
}

impl fmt::Display for SurfaceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Present { detail } => write!(f, "present ({detail})"),
            Self::Absent => f.write_str("absent"),
            Self::Degraded { reason } => write!(f, "degraded ({reason})"),
        }
    }
}

/// Probes for `bin/loom-*` entries under `habitat_root` — a real
/// `std::fs::read_dir` walk, never a second, parallel discovery mechanism.
/// Hermetic tests point `habitat_root` at a vendored fixture directory
/// under `tests/fixtures/loom_surfaces/`, never the real workspace. An
/// absent `bin/` directory, or one containing no `loom-`-prefixed entry,
/// renders [`SurfaceStatus::Absent`] — never a fabricated
/// [`SurfaceStatus::Present`].
#[must_use]
pub fn probe_bin_loom_cli(habitat_root: &Path) -> SurfaceStatus {
    let bin_dir = habitat_root.join("bin");
    let Ok(entries) = std::fs::read_dir(&bin_dir) else {
        return SurfaceStatus::Absent;
    };
    let mut found: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with("loom-"))
        .collect();
    if found.is_empty() {
        return SurfaceStatus::Absent;
    }
    found.sort();
    SurfaceStatus::Present { detail: found.join(",") }
}

/// Probes for the `loom-dependencies` standalone corpus under
/// `habitat_root`: present only if the directory exists **and** contains a
/// `Cargo.toml`; a directory without one renders [`SurfaceStatus::Degraded`]
/// (found, but structurally incomplete); a path that does not exist, or
/// exists but is not a directory, renders [`SurfaceStatus::Absent`].
#[must_use]
pub fn probe_loom_dependencies(habitat_root: &Path) -> SurfaceStatus {
    let dep_dir = habitat_root.join("loom-dependencies");
    if !dep_dir.is_dir() {
        return SurfaceStatus::Absent;
    }
    if dep_dir.join("Cargo.toml").is_file() {
        SurfaceStatus::Present {
            detail: "loom-dependencies/Cargo.toml".to_string(),
        }
    } else {
        SurfaceStatus::Degraded {
            reason: "loom-dependencies directory present but Cargo.toml missing".to_string(),
        }
    }
}

/// A TIERWRIGHT (`:8201`) reachability prober, injected — this crate never
/// opens a live socket itself: `ll-loom`'s boundary law forbids "provider
/// SDKs", and a live HTTP client belongs to that class. [`RecordedTierwrightProbe`]
/// is the hermetic implementation every test in this crate drives; a real
/// live-lane implementation belongs at the daemon/CLI layer that actually
/// has network access (T5.5 wiring), never here.
pub trait TierwrightProbe {
    /// Returns the current [`SurfaceStatus`] for the TIERWRIGHT surface.
    fn probe(&self) -> SurfaceStatus;
}

/// A hermetic, deterministic record/replay [`TierwrightProbe`] fixture: a
/// fixed [`SurfaceStatus`] set once at construction, never touching a live
/// socket.
///
/// [`Self::from_fixture_str`] parses the small vendored-fixture text format
/// (`tests/fixtures/loom_surfaces/tierwright/*.txt`) this crate's own tests
/// read: `"present"`, `"absent"`, or `"degraded:<reason>"` (case-insensitive
/// keyword, trimmed). Any other content parses to [`SurfaceStatus::Degraded`]
/// with the raw content quoted as the reason — an unrecognized fixture must
/// never be read as present by default (the fail-closed law this whole
/// module is built on).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedTierwrightProbe(SurfaceStatus);

impl RecordedTierwrightProbe {
    /// Builds a fixture that always reports `status`.
    #[must_use]
    pub fn new(status: SurfaceStatus) -> Self {
        Self(status)
    }

    /// Parses `content` (a vendored fixture file's text) into a
    /// [`RecordedTierwrightProbe`]. See the type docs for the format and the
    /// fail-closed default for unrecognized content.
    #[must_use]
    pub fn from_fixture_str(content: &str) -> Self {
        let trimmed = content.trim();
        let status = if trimmed.eq_ignore_ascii_case("present") {
            SurfaceStatus::Present {
                detail: "recorded fixture: present".to_string(),
            }
        } else if trimmed.eq_ignore_ascii_case("absent") {
            SurfaceStatus::Absent
        } else if let Some(reason) = strip_degraded_prefix(trimmed) {
            SurfaceStatus::Degraded {
                reason: reason.trim().to_string(),
            }
        } else {
            SurfaceStatus::Degraded {
                reason: format!("unrecognized fixture content: '{trimmed}'"),
            }
        };
        Self(status)
    }
}

impl TierwrightProbe for RecordedTierwrightProbe {
    fn probe(&self) -> SurfaceStatus {
        self.0.clone()
    }
}

/// Case-insensitively strips a leading `"degraded:"` prefix from `raw`,
/// returning the remainder (unTrimmed) if present.
fn strip_degraded_prefix(raw: &str) -> Option<&str> {
    const PREFIX_LEN: usize = "degraded:".len();
    // `get` (not a bare byte-slice) so fixture content whose byte at
    // PREFIX_LEN falls mid-codepoint (e.g. eight ASCII bytes followed by a
    // multi-byte character) parses as "unrecognized" instead of panicking
    // on a non-char-boundary slice — a vendored fixture file must never be
    // able to crash the gate. A matching head is pure ASCII, so the
    // remainder slice below is then always boundary-safe.
    let head = raw.get(..PREFIX_LEN)?;
    head.eq_ignore_ascii_case("degraded:").then_some(&raw[PREFIX_LEN..])
}

/// The honest, aggregated result of probing all three [`LoomSurface`]
/// kinds — see [`probe_registry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryProbeReport {
    /// The `bin/loom-*` front-door status.
    pub bin_loom_cli: SurfaceStatus,
    /// The `loom-dependencies` corpus status.
    pub loom_dependencies: SurfaceStatus,
    /// The TIERWRIGHT (`:8201`) status.
    pub tierwright_kernel: SurfaceStatus,
}

impl RegistryProbeReport {
    /// Returns the [`SurfaceStatus`] recorded for `surface`.
    #[must_use]
    pub fn status(&self, surface: LoomSurface) -> &SurfaceStatus {
        match surface {
            LoomSurface::BinLoomCli => &self.bin_loom_cli,
            LoomSurface::LoomDependencies => &self.loom_dependencies,
            LoomSurface::TierwrightKernel => &self.tierwright_kernel,
        }
    }

    /// Returns `true` if every surface reads [`SurfaceStatus::Present`].
    #[must_use]
    pub fn all_present(&self) -> bool {
        LoomSurface::ALL.into_iter().all(|s| self.status(s).is_present())
    }

    /// Returns `true` if at least one surface reads [`SurfaceStatus::Absent`].
    #[must_use]
    pub fn has_absent(&self) -> bool {
        LoomSurface::ALL.into_iter().any(|s| self.status(s).is_absent())
    }

    /// Returns `true` if at least one surface reads [`SurfaceStatus::Degraded`].
    #[must_use]
    pub fn has_degraded(&self) -> bool {
        LoomSurface::ALL.into_iter().any(|s| self.status(s).is_degraded())
    }
}

/// Probes all three [`LoomSurface`] kinds: the two filesystem-backed
/// surfaces rooted at `habitat_root` (real `std::fs` reads — see
/// [`probe_bin_loom_cli`]/[`probe_loom_dependencies`]), and TIERWRIGHT via
/// the injected `tierwright` prober (never a live socket in this crate's
/// own hermetic tests — see [`TierwrightProbe`]).
#[must_use]
pub fn probe_registry(habitat_root: &Path, tierwright: &dyn TierwrightProbe) -> RegistryProbeReport {
    RegistryProbeReport {
        bin_loom_cli: probe_bin_loom_cli(habitat_root),
        loom_dependencies: probe_loom_dependencies(habitat_root),
        tierwright_kernel: tierwright.probe(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};

    use super::{
        probe_bin_loom_cli, probe_loom_dependencies, probe_registry, ArcGate, ArcGateRefusal, ArmingState,
        ArmingView, LoomPlan, LoomSurface, RecordedTierwrightProbe, StaticArmingView, SurfaceStatus,
        TierwrightProbe,
    };
    use crate::contract::{
        CapabilityFloor, LoomContract, LoomEnvelope, LoomIdentity, LoomType, ProofFloor,
    };

    const TS: &str = "2026-07-07T00:00:00Z";
    const CAMPAIGN: &str = "ll-genesis";

    fn identity(loom_id: &str, campaign: &str) -> LoomIdentity {
        LoomIdentity::new(loom_id, LoomType::SequentialStage, campaign, "forge-t5.3")
    }

    fn valid_contract_for(loom_id: &str, campaign: &str) -> LoomContract {
        LoomContract::new(
            "0.1.0",
            identity(loom_id, campaign),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P2Behavioral,
            LoomEnvelope::LocalWrite,
            vec!["crates/ll-loom/src/**".to_string()],
        )
        .expect("valid contract")
    }

    fn valid_contract() -> LoomContract {
        valid_contract_for("loom-t5-3", CAMPAIGN)
    }

    fn valid_receipt() -> LatticeReceipt {
        LatticeReceipt::new(
            ReceiptId::new("receipt-t5-3").expect("valid id"),
            TS,
            "tester",
            "loom.run.complete",
            PermissionClass::ProcessControl,
            Verdict::Pass,
            vec![Evidence::new("kind", "value")],
        )
        .expect("valid receipt")
    }

    fn armed_view() -> StaticArmingView {
        StaticArmingView::new().with_state(CAMPAIGN, ArmingState::Armed)
    }

    fn fixture(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/loom_surfaces").join(rel)
    }

    // ---- ArmingState -------------------------------------------------------

    #[test]
    fn arming_state_as_str_values() {
        assert_eq!(ArmingState::Armed.as_str(), "armed");
        assert_eq!(ArmingState::Unset.as_str(), "unset");
    }

    #[test]
    fn arming_state_display_matches_as_str() {
        assert_eq!(ArmingState::Armed.to_string(), "armed");
    }

    #[test]
    fn arming_state_armed_is_not_unset() {
        assert_ne!(ArmingState::Armed, ArmingState::Unset);
    }

    #[test]
    fn arming_state_is_copy_and_debug() {
        let a = ArmingState::Armed;
        let b = a;
        assert_eq!(a, b);
        assert!(!format!("{a:?}").is_empty());
    }

    // ---- StaticArmingView ---------------------------------------------------

    #[test]
    fn static_arming_view_new_defaults_every_campaign_to_unset() {
        let view = StaticArmingView::new();
        assert_eq!(view.arming_state("anything"), ArmingState::Unset);
    }

    #[test]
    fn static_arming_view_default_trait_also_defaults_to_unset() {
        let view = StaticArmingView::default();
        assert_eq!(view.arming_state("anything"), ArmingState::Unset);
    }

    #[test]
    fn static_arming_view_with_state_records_armed() {
        let view = StaticArmingView::new().with_state("ll-genesis", ArmingState::Armed);
        assert_eq!(view.arming_state("ll-genesis"), ArmingState::Armed);
    }

    #[test]
    fn static_arming_view_with_state_records_unset_explicitly() {
        let view = StaticArmingView::new().with_state("ll-genesis", ArmingState::Unset);
        assert_eq!(view.arming_state("ll-genesis"), ArmingState::Unset);
    }

    #[test]
    fn static_arming_view_with_state_overwrites_prior_state_for_same_campaign() {
        let view = StaticArmingView::new()
            .with_state("ll-genesis", ArmingState::Unset)
            .with_state("ll-genesis", ArmingState::Armed);
        assert_eq!(view.arming_state("ll-genesis"), ArmingState::Armed);
    }

    #[test]
    fn static_arming_view_distinct_campaigns_do_not_leak_state() {
        let view = StaticArmingView::new().with_state("campaign-a", ArmingState::Armed);
        assert_eq!(view.arming_state("campaign-b"), ArmingState::Unset);
    }

    #[test]
    fn static_arming_view_unknown_campaign_reads_unset_even_with_others_armed() {
        let view = StaticArmingView::new()
            .with_state("campaign-a", ArmingState::Armed)
            .with_state("campaign-b", ArmingState::Armed);
        assert_eq!(view.arming_state("campaign-c"), ArmingState::Unset);
    }

    #[test]
    fn static_arming_view_empty_campaign_string_defaults_to_unset() {
        let view = StaticArmingView::new();
        assert_eq!(view.arming_state(""), ArmingState::Unset);
    }

    #[test]
    fn static_arming_view_clone_produces_an_independent_equal_copy() {
        let view = StaticArmingView::new().with_state("ll-genesis", ArmingState::Armed);
        let cloned = view.clone();
        assert_eq!(view, cloned);
        assert_eq!(cloned.arming_state("ll-genesis"), ArmingState::Armed);
    }

    // ---- ArcGate::evaluate — the arc-gate ------------------------------------

    #[test]
    fn arc_gate_armed_valid_contract_valid_receipt_grants_token() {
        let token = ArcGate::evaluate(&armed_view(), &valid_contract(), &valid_receipt());
        assert!(token.is_ok());
    }

    #[test]
    fn arc_gate_unarmed_campaign_refuses_with_unarmed_and_correct_campaign_name() {
        let view = StaticArmingView::new();
        let err = ArcGate::evaluate(&view, &valid_contract(), &valid_receipt()).expect_err("must refuse");
        assert!(err.is_unarmed());
        assert_eq!(err, ArcGateRefusal::Unarmed { campaign: CAMPAIGN.to_string() });
    }

    #[test]
    fn arc_gate_unarmed_takes_priority_over_an_invalid_contract() {
        let view = StaticArmingView::new(); // unarmed
        let mut bad_contract = valid_contract();
        bad_contract.schema_version = "0.0.0".to_string(); // also invalid
        let err = ArcGate::evaluate(&view, &bad_contract, &valid_receipt()).expect_err("must refuse");
        assert!(err.is_unarmed(), "arm check must run first, per the fixed ARM->CONTRACT->RSCHEMA order");
    }

    #[test]
    fn arc_gate_armed_but_tampered_schema_contract_refuses_contract_invalid() {
        let mut bad = valid_contract();
        bad.schema = "some.other.schema".to_string();
        let err = ArcGate::evaluate(&armed_view(), &bad, &valid_receipt()).expect_err("must refuse");
        assert!(err.is_contract_invalid());
    }

    #[test]
    fn arc_gate_armed_but_tampered_schema_version_contract_refuses_contract_invalid() {
        let mut bad = valid_contract();
        bad.schema_version = "9.9.9".to_string();
        let err = ArcGate::evaluate(&armed_view(), &bad, &valid_receipt()).expect_err("must refuse");
        assert!(err.is_contract_invalid());
    }

    #[test]
    fn arc_gate_armed_but_duplicate_tool_entry_contract_refuses_contract_invalid() {
        let bad = valid_contract().with_tools(vec!["Bash".to_string(), "Bash".to_string()]);
        let err = ArcGate::evaluate(&armed_view(), &bad, &valid_receipt()).expect_err("must refuse");
        assert!(err.is_contract_invalid());
    }

    #[test]
    fn arc_gate_armed_valid_contract_but_blank_actor_receipt_refuses_receipt_schema_invalid() {
        let mut bad_receipt = valid_receipt();
        bad_receipt.actor = String::new();
        let err = ArcGate::evaluate(&armed_view(), &valid_contract(), &bad_receipt).expect_err("must refuse");
        assert!(err.is_receipt_schema_invalid());
    }

    #[test]
    fn arc_gate_armed_valid_contract_but_wrong_schema_receipt_refuses_receipt_schema_invalid() {
        let mut bad_receipt = valid_receipt();
        bad_receipt.schema = "fable.receipt.v1".to_string();
        let err = ArcGate::evaluate(&armed_view(), &valid_contract(), &bad_receipt).expect_err("must refuse");
        assert!(err.is_receipt_schema_invalid());
    }

    #[test]
    fn arc_gate_armed_valid_contract_but_tampered_blank_evidence_kind_receipt_refuses_receipt_schema_invalid() {
        // `LatticeReceipt::new` itself would refuse this evidence shape at
        // construction — this test proves `ArcGate::evaluate` re-validates
        // at evaluation time too (post-construction tampering, mirroring
        // `ll_core::receipt`'s own `validate_rejects_tampered_schema_constant`
        // pattern), not merely trusting a receipt was valid once when built.
        let mut bad_receipt = valid_receipt();
        bad_receipt.evidence = vec![Evidence::new("", "value")];
        let err = ArcGate::evaluate(&armed_view(), &valid_contract(), &bad_receipt).expect_err("must refuse");
        assert!(err.is_receipt_schema_invalid());
    }

    #[test]
    fn arc_gate_receipt_with_empty_evidence_is_still_schema_valid() {
        let receipt = LatticeReceipt::new(
            ReceiptId::new("receipt-empty-evidence").expect("valid id"),
            TS,
            "tester",
            "loom.run.complete",
            PermissionClass::ProcessControl,
            Verdict::Pass,
            vec![],
        )
        .expect("empty evidence is a valid receipt shape");
        assert!(ArcGate::evaluate(&armed_view(), &valid_contract(), &receipt).is_ok());
    }

    #[test]
    fn arc_gate_receipt_tampered_after_construction_with_empty_action_refuses() {
        let mut bad_receipt = valid_receipt();
        bad_receipt.action = "   ".to_string();
        let err = ArcGate::evaluate(&armed_view(), &valid_contract(), &bad_receipt).expect_err("must refuse");
        assert!(err.is_receipt_schema_invalid());
    }

    #[test]
    fn arc_gate_campaign_is_derived_from_contract_never_a_caller_supplied_string() {
        // A confused-deputy resistance proof: arming a DIFFERENT campaign
        // than the one the contract actually belongs to must never grant a
        // token for this contract.
        let view = StaticArmingView::new().with_state("unrelated-campaign", ArmingState::Armed);
        let contract = valid_contract_for("loom-1", "ll-genesis");
        let err = ArcGate::evaluate(&view, &contract, &valid_receipt()).expect_err("must refuse");
        assert_eq!(err, ArcGateRefusal::Unarmed { campaign: "ll-genesis".to_string() });
    }

    #[test]
    fn arc_gate_evaluate_is_deterministic_for_the_same_inputs() {
        let view = armed_view();
        let contract = valid_contract();
        let receipt = valid_receipt();
        let a = ArcGate::evaluate(&view, &contract, &receipt);
        let b = ArcGate::evaluate(&view, &contract, &receipt);
        assert_eq!(a.is_ok(), b.is_ok());
    }

    #[test]
    fn arc_gate_two_campaigns_are_evaluated_independently() {
        let view = StaticArmingView::new().with_state("campaign-a", ArmingState::Armed);
        let armed_contract = valid_contract_for("loom-a", "campaign-a");
        let unarmed_contract = valid_contract_for("loom-b", "campaign-b");
        assert!(ArcGate::evaluate(&view, &armed_contract, &valid_receipt()).is_ok());
        assert!(ArcGate::evaluate(&view, &unarmed_contract, &valid_receipt()).is_err());
    }

    #[test]
    fn arc_gate_evaluate_never_mutates_the_contract_or_receipt() {
        let contract_before = valid_contract();
        let receipt_before = valid_receipt();
        let contract = contract_before.clone();
        let receipt = receipt_before.clone();
        let _ = ArcGate::evaluate(&armed_view(), &contract, &receipt);
        assert_eq!(contract, contract_before);
        assert_eq!(receipt, receipt_before);
    }

    #[test]
    fn arc_gate_evaluate_never_panics_across_a_battery_of_tampered_contracts() {
        let mutations: [fn(&mut LoomContract); 4] = [
            |c| c.schema = "x".to_string(),
            |c| c.schema_version = "0.0.0".to_string(),
            |c| c.contract_version = "   ".to_string(),
            |c| c.genome_hash = "not-hex".to_string(),
        ];
        for mutate in mutations {
            let mut contract = valid_contract();
            mutate(&mut contract);
            let outcome = ArcGate::evaluate(&armed_view(), &contract, &valid_receipt());
            assert!(outcome.is_err());
        }
    }

    #[test]
    fn arc_gate_refusal_is_error_trait_object_safe() {
        let err = ArcGate::evaluate(&StaticArmingView::new(), &valid_contract(), &valid_receipt())
            .expect_err("unarmed");
        let boxed: Box<dyn std::error::Error> = Box::new(err);
        assert!(!boxed.to_string().is_empty());
    }

    #[test]
    fn arc_gate_unarmed_error_message_names_the_campaign() {
        let err = ArcGate::evaluate(&StaticArmingView::new(), &valid_contract(), &valid_receipt())
            .expect_err("unarmed");
        assert!(err.to_string().contains(CAMPAIGN));
    }

    #[test]
    fn arc_gate_contract_invalid_error_message_mentions_contract() {
        let mut bad = valid_contract();
        bad.schema = "wrong".to_string();
        let err = ArcGate::evaluate(&armed_view(), &bad, &valid_receipt()).expect_err("must refuse");
        assert!(err.to_string().contains("contract invalid"));
    }

    #[test]
    fn arc_gate_receipt_invalid_error_message_mentions_receipt() {
        let mut bad_receipt = valid_receipt();
        bad_receipt.actor = String::new();
        let err = ArcGate::evaluate(&armed_view(), &valid_contract(), &bad_receipt).expect_err("must refuse");
        assert!(err.to_string().contains("receipt schema invalid"));
    }

    #[test]
    fn arc_gate_refusal_variants_are_mutually_exclusive_via_predicates() {
        let unarmed = ArcGateRefusal::Unarmed { campaign: "x".to_string() };
        assert!(unarmed.is_unarmed());
        assert!(!unarmed.is_contract_invalid());
        assert!(!unarmed.is_receipt_schema_invalid());
    }

    // ---- RunToken (legitimate acquisition only; direct construction is the
    //      module-doc compile_fail doctest) -----------------------------------

    #[test]
    fn run_token_legitimately_acquired_is_debug_clone_copy_eq() {
        let token = ArcGate::evaluate(&armed_view(), &valid_contract(), &valid_receipt()).expect("granted");
        let copy = token;
        assert_eq!(token, copy);
        assert!(!format!("{token:?}").is_empty());
    }

    #[test]
    fn run_token_two_legitimately_acquired_tokens_from_equal_inputs_are_equal() {
        let a = ArcGate::evaluate(&armed_view(), &valid_contract(), &valid_receipt()).expect("granted");
        let b = ArcGate::evaluate(&armed_view(), &valid_contract(), &valid_receipt()).expect("granted");
        assert_eq!(a, b);
    }

    // ---- LoomPlan -------------------------------------------------------------

    #[test]
    fn loom_plan_draft_from_valid_contract_reports_all_fields() {
        let contract = valid_contract();
        let plan = LoomPlan::draft(&contract);
        assert_eq!(plan.loom_id(), "loom-t5-3");
        assert_eq!(plan.campaign(), CAMPAIGN);
        assert_eq!(plan.loom_type(), LoomType::SequentialStage);
        assert_eq!(plan.envelope(), LoomEnvelope::LocalWrite);
        assert!(plan.contract_valid());
    }

    #[test]
    fn loom_plan_draft_from_invalid_contract_still_succeeds_and_reports_false() {
        let mut contract = valid_contract();
        contract.schema_version = "9.9.9".to_string();
        let plan = LoomPlan::draft(&contract);
        assert!(!plan.contract_valid(), "plan lane must never refuse to build, only report honestly");
    }

    #[test]
    fn loom_plan_draft_never_panics_on_a_tampered_contract() {
        let mut contract = valid_contract();
        contract.genome_hash = "garbage".to_string();
        let plan = LoomPlan::draft(&contract);
        assert!(!plan.contract_valid());
        assert_eq!(plan.loom_id(), "loom-t5-3");
    }

    #[test]
    fn loom_plan_loom_id_matches_contract_identity() {
        let contract = valid_contract_for("loom-xyz", CAMPAIGN);
        assert_eq!(LoomPlan::draft(&contract).loom_id(), "loom-xyz");
    }

    #[test]
    fn loom_plan_campaign_matches_contract_identity() {
        let contract = valid_contract_for("loom-1", "other-campaign");
        assert_eq!(LoomPlan::draft(&contract).campaign(), "other-campaign");
    }

    #[test]
    fn loom_plan_envelope_matches_contract_envelope() {
        let contract = LoomContract::new(
            "0.1.0",
            identity("loom-read", CAMPAIGN),
            "b".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect("valid");
        assert_eq!(LoomPlan::draft(&contract).envelope(), LoomEnvelope::Read);
    }

    #[test]
    fn loom_plan_two_plans_from_equal_contracts_are_equal() {
        let a = LoomPlan::draft(&valid_contract());
        let b = LoomPlan::draft(&valid_contract());
        assert_eq!(a, b);
    }

    #[test]
    fn loom_plan_two_plans_from_different_loom_ids_are_not_equal() {
        let a = LoomPlan::draft(&valid_contract_for("loom-a", CAMPAIGN));
        let b = LoomPlan::draft(&valid_contract_for("loom-b", CAMPAIGN));
        assert_ne!(a, b);
    }

    #[test]
    fn loom_plan_is_clone_and_debug() {
        let plan = LoomPlan::draft(&valid_contract());
        let cloned = plan.clone();
        assert_eq!(plan, cloned);
        assert!(!format!("{plan:?}").is_empty());
    }

    #[test]
    fn loom_plan_draft_never_consults_arming_and_always_succeeds() {
        // No ArmingView is even reachable from LoomPlan::draft's signature —
        // this test documents that the plan lane is unconditionally
        // available regardless of any campaign's arming state.
        let contract = valid_contract_for("loom-unarmed", "never-armed-campaign");
        let plan = LoomPlan::draft(&contract);
        assert_eq!(plan.campaign(), "never-armed-campaign");
    }

    // ---- LoomSurface / SurfaceStatus -------------------------------------------

    #[test]
    fn loom_surface_all_has_three_distinct_entries() {
        let mut seen = std::collections::HashSet::new();
        for surface in LoomSurface::ALL {
            assert!(seen.insert(surface.as_str()), "duplicate surface in ALL");
        }
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn loom_surface_as_str_values() {
        assert_eq!(LoomSurface::BinLoomCli.as_str(), "bin_loom_cli");
        assert_eq!(LoomSurface::LoomDependencies.as_str(), "loom_dependencies");
        assert_eq!(LoomSurface::TierwrightKernel.as_str(), "tierwright_kernel");
    }

    #[test]
    fn loom_surface_display_matches_as_str() {
        assert_eq!(LoomSurface::TierwrightKernel.to_string(), "tierwright_kernel");
    }

    #[test]
    fn surface_status_predicates_present() {
        let s = SurfaceStatus::Present { detail: "x".to_string() };
        assert!(s.is_present());
        assert!(!s.is_absent());
        assert!(!s.is_degraded());
    }

    #[test]
    fn surface_status_predicates_absent() {
        let s = SurfaceStatus::Absent;
        assert!(s.is_absent());
        assert!(!s.is_present());
        assert!(!s.is_degraded());
    }

    #[test]
    fn surface_status_predicates_degraded() {
        let s = SurfaceStatus::Degraded { reason: "x".to_string() };
        assert!(s.is_degraded());
        assert!(!s.is_present());
        assert!(!s.is_absent());
    }

    #[test]
    fn surface_status_display_present_includes_detail() {
        let s = SurfaceStatus::Present { detail: "bin/loom-cli".to_string() };
        assert_eq!(s.to_string(), "present (bin/loom-cli)");
    }

    #[test]
    fn surface_status_display_absent() {
        assert_eq!(SurfaceStatus::Absent.to_string(), "absent");
    }

    #[test]
    fn surface_status_display_degraded_includes_reason() {
        let s = SurfaceStatus::Degraded { reason: "missing Cargo.toml".to_string() };
        assert_eq!(s.to_string(), "degraded (missing Cargo.toml)");
    }

    // ---- RecordedTierwrightProbe fixture parsing -------------------------------

    #[test]
    fn recorded_tierwright_probe_from_fixture_str_present_lowercase() {
        let probe = RecordedTierwrightProbe::from_fixture_str("present");
        assert!(probe.probe().is_present());
    }

    #[test]
    fn recorded_tierwright_probe_from_fixture_str_present_case_insensitive() {
        let probe = RecordedTierwrightProbe::from_fixture_str("PRESENT");
        assert!(probe.probe().is_present());
    }

    #[test]
    fn recorded_tierwright_probe_from_fixture_str_absent() {
        let probe = RecordedTierwrightProbe::from_fixture_str("absent");
        assert!(probe.probe().is_absent());
    }

    #[test]
    fn recorded_tierwright_probe_from_fixture_str_degraded_with_reason() {
        let probe = RecordedTierwrightProbe::from_fixture_str("degraded:connection refused");
        match probe.probe() {
            SurfaceStatus::Degraded { reason } => assert_eq!(reason, "connection refused"),
            other => panic!("expected Degraded, got {other:?}"),
        }
    }

    #[test]
    fn recorded_tierwright_probe_from_fixture_str_degraded_uppercase_prefix() {
        let probe = RecordedTierwrightProbe::from_fixture_str("DEGRADED:timeout");
        assert!(probe.probe().is_degraded());
    }

    #[test]
    fn recorded_tierwright_probe_from_fixture_str_unrecognized_content_defaults_degraded_never_present() {
        let probe = RecordedTierwrightProbe::from_fixture_str("banana");
        assert!(probe.probe().is_degraded(), "garbled fixture content must never default to Present");
    }

    #[test]
    fn recorded_tierwright_probe_never_panics_on_a_multibyte_char_at_the_prefix_boundary() {
        // Eight ASCII bytes then a two-byte 'é': byte index 9 falls
        // MID-codepoint, which the previous bare `raw[..9]` slice panicked
        // on. Fail-closed parse (Degraded), never a crash.
        let probe = RecordedTierwrightProbe::from_fixture_str("12345678é fixture");
        assert!(probe.probe().is_degraded());
    }

    #[test]
    fn recorded_tierwright_probe_parses_a_degraded_prefix_followed_by_multibyte_reason() {
        let probe = RecordedTierwrightProbe::from_fixture_str("degraded: état dégradé");
        match probe.probe() {
            SurfaceStatus::Degraded { reason } => assert_eq!(reason, "état dégradé"),
            other => panic!("expected Degraded, got {other:?}"),
        }
    }

    #[test]
    fn recorded_tierwright_probe_short_multibyte_content_defaults_degraded_without_panic() {
        let probe = RecordedTierwrightProbe::from_fixture_str("é");
        assert!(probe.probe().is_degraded());
    }

    #[test]
    fn recorded_tierwright_probe_from_fixture_str_trims_surrounding_whitespace() {
        let probe = RecordedTierwrightProbe::from_fixture_str("   present   \n");
        assert!(probe.probe().is_present());
    }

    #[test]
    fn recorded_tierwright_probe_new_reports_constructed_status_verbatim() {
        let probe = RecordedTierwrightProbe::new(SurfaceStatus::Absent);
        assert!(probe.probe().is_absent());
    }

    #[test]
    fn recorded_tierwright_probe_empty_string_defaults_degraded() {
        let probe = RecordedTierwrightProbe::from_fixture_str("");
        assert!(probe.probe().is_degraded());
    }

    // ---- Filesystem probes over the vendored fixtures --------------------------

    #[test]
    fn probe_bin_loom_cli_present_for_full_presence_fixture() {
        let status = probe_bin_loom_cli(&fixture("full_presence"));
        match status {
            SurfaceStatus::Present { detail } => {
                assert!(detail.contains("loom-cli"));
                assert!(detail.contains("loom-dispatch"));
                assert!(!detail.contains("not-a-loom-tool"));
            }
            other => panic!("expected Present, got {other:?}"),
        }
    }

    #[test]
    fn probe_bin_loom_cli_absent_when_bin_dir_missing() {
        assert!(probe_bin_loom_cli(&fixture("absent_all")).is_absent());
    }

    #[test]
    fn probe_bin_loom_cli_absent_when_bin_dir_has_no_loom_prefixed_entries() {
        assert!(probe_bin_loom_cli(&fixture("bin_dir_no_loom_entries")).is_absent());
    }

    #[test]
    fn probe_bin_loom_cli_present_for_bin_only_fixture() {
        assert!(probe_bin_loom_cli(&fixture("bin_only")).is_present());
    }

    #[test]
    fn probe_bin_loom_cli_absent_for_a_nonexistent_root() {
        assert!(probe_bin_loom_cli(&fixture("this-path-does-not-exist")).is_absent());
    }

    #[test]
    fn probe_loom_dependencies_present_for_full_presence_fixture() {
        assert!(probe_loom_dependencies(&fixture("full_presence")).is_present());
    }

    #[test]
    fn probe_loom_dependencies_absent_when_dir_missing() {
        assert!(probe_loom_dependencies(&fixture("absent_all")).is_absent());
    }

    #[test]
    fn probe_loom_dependencies_degraded_when_cargo_toml_missing() {
        let status = probe_loom_dependencies(&fixture("degraded_loom_dependencies"));
        assert!(status.is_degraded());
    }

    #[test]
    fn probe_loom_dependencies_absent_when_path_is_a_file_not_a_directory() {
        assert!(probe_loom_dependencies(&fixture("loom_dependencies_is_file")).is_absent());
    }

    #[test]
    fn probe_loom_dependencies_absent_for_a_nonexistent_root() {
        assert!(probe_loom_dependencies(&fixture("this-path-does-not-exist")).is_absent());
    }

    // ---- probe_registry aggregation ---------------------------------------------

    #[test]
    fn probe_registry_all_present_true_for_full_presence_plus_present_tierwright() {
        let tierwright = RecordedTierwrightProbe::new(SurfaceStatus::Present {
            detail: "recorded fixture: present".to_string(),
        });
        let report = probe_registry(&fixture("full_presence"), &tierwright);
        assert!(report.all_present());
        assert!(!report.has_absent());
        assert!(!report.has_degraded());
    }

    #[test]
    fn probe_registry_has_absent_true_when_filesystem_surfaces_are_absent() {
        let tierwright = RecordedTierwrightProbe::new(SurfaceStatus::Present {
            detail: "recorded fixture: present".to_string(),
        });
        let report = probe_registry(&fixture("absent_all"), &tierwright);
        assert!(report.has_absent());
        assert!(!report.all_present());
    }

    #[test]
    fn probe_registry_has_degraded_true_when_loom_dependencies_is_degraded() {
        let tierwright = RecordedTierwrightProbe::new(SurfaceStatus::Present {
            detail: "recorded fixture: present".to_string(),
        });
        let report = probe_registry(&fixture("degraded_loom_dependencies"), &tierwright);
        assert!(report.has_degraded());
    }

    #[test]
    fn probe_registry_never_fabricates_present_when_tierwright_probe_reports_absent() {
        let tierwright = RecordedTierwrightProbe::new(SurfaceStatus::Absent);
        let report = probe_registry(&fixture("full_presence"), &tierwright);
        assert!(!report.all_present());
        assert!(report.status(LoomSurface::TierwrightKernel).is_absent());
    }

    #[test]
    fn probe_registry_status_returns_the_correct_variant_per_surface() {
        let tierwright = RecordedTierwrightProbe::new(SurfaceStatus::Degraded {
            reason: "recorded fixture: degraded".to_string(),
        });
        let report = probe_registry(&fixture("full_presence"), &tierwright);
        assert!(report.status(LoomSurface::BinLoomCli).is_present());
        assert!(report.status(LoomSurface::LoomDependencies).is_present());
        assert!(report.status(LoomSurface::TierwrightKernel).is_degraded());
    }

    #[test]
    fn probe_registry_absent_everywhere_reports_honestly_never_present() {
        let tierwright = RecordedTierwrightProbe::new(SurfaceStatus::Absent);
        let report = probe_registry(&fixture("absent_all"), &tierwright);
        assert!(report.status(LoomSurface::BinLoomCli).is_absent());
        assert!(report.status(LoomSurface::LoomDependencies).is_absent());
        assert!(report.status(LoomSurface::TierwrightKernel).is_absent());
        assert!(!report.all_present());
    }

    // ---- an explicit ArmingView trait-object exercise (proves the seam is
    //      genuinely pluggable, not just usable via StaticArmingView) ---------

    struct AlwaysArmed;
    impl ArmingView for AlwaysArmed {
        fn arming_state(&self, _campaign: &str) -> ArmingState {
            ArmingState::Armed
        }
    }

    struct AlwaysUnset;
    impl ArmingView for AlwaysUnset {
        fn arming_state(&self, _campaign: &str) -> ArmingState {
            ArmingState::Unset
        }
    }

    #[test]
    fn arc_gate_accepts_any_arming_view_trait_object_always_armed() {
        let view = AlwaysArmed;
        assert!(ArcGate::evaluate(&view, &valid_contract(), &valid_receipt()).is_ok());
    }

    #[test]
    fn arc_gate_accepts_any_arming_view_trait_object_always_unset() {
        let view = AlwaysUnset;
        let err = ArcGate::evaluate(&view, &valid_contract(), &valid_receipt()).expect_err("must refuse");
        assert!(err.is_unarmed());
    }
}
