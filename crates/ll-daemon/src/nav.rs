//! The daemon action grammar (T6.2, `SPEC_p6-nav-and-profiles_LL20260708.md`
//! §1 — "the load-bearing seam"): a typed, closed [`NavAction`] allowlist,
//! its sibling substrate to [`crate::publisher::ZellijPipeSubstrate`]
//! ([`ZellijActionSubstrate`]), [`ll_comms::dispatch::permit::SendPermit`]
//! (ruling-3036) as the sole gate on every real emission, and the breadcrumb
//! receipt every non-dry-run request mints through the same
//! [`ll_core::ReceiptChain`] discipline [`crate::readback`]/[`crate::waits`]
//! already establish.
//!
//! # §1.1 — two gates, two paths, one writer
//!
//! `ll-just` gates *recipe classification* (`zellij action` inside a recipe
//! string is correctly MUTATING there, P5-sealed — this module never
//! touches that classifier). Nav actuation is a **different** path: a
//! user-initiated `lattice go`/`lattice nav jumplist` routed through THIS
//! module's [`ZellijActionSubstrate`], gated by [`SendPermit`] — `ll-just`
//! does not gate it, and this module never re-implements `ll-just`'s
//! classifier.
//!
//! # §1.2 — the action substrate (sibling of the pipe substrate)
//!
//! [`crate::publisher::ZellijPipeSubstrate`] builds `zellij pipe --session
//! … --name … -- <payload>` behind [`crate::publisher::CommandRunner`]
//! (injected, so no fiber/test drives live Zellij) with
//! [`crate::session_guard::validate_session_name`] re-checked on every
//! emit and the `stellar-bee` refusal. [`ZellijActionSubstrate`] is built
//! as a **sibling**: same injected [`crate::publisher::CommandRunner`],
//! same per-emit session guard, same refusal — but it builds `zellij action
//! <verb> [args]` (a direct host CLI action) rather than a pipe payload.
//!
//! There is no `Passthrough(String)` variant anywhere in [`NavAction`]: a
//! caller cannot smuggle `focus-next-pane`, a shell pipe, or a redirect —
//! the type system forbids it structurally (see the module's own
//! `compile_fail` doctest below). `focus-next-pane` is *also* mechanically
//! banned by the independent `ll-gate` scanner
//! (`ll_gate::PatternId::FocusNextPane`) — belt and braces.
//!
//! ```compile_fail
//! # use ll_daemon::nav::NavAction;
//! // NavAction has exactly three variants (GoToTab/MoveFocus/
//! // FocusSlotChord) -- there is no free-form string variant anywhere in
//! // this enum, so a caller cannot construct one from an arbitrary string;
//! // this cannot compile.
//! let _fabricated = NavAction::Passthrough("focus-next-pane".to_string());
//! ```
//!
//! # §1.3 — `lattice go` renders a chord, never plugin focus (sealed LAW)
//!
//! Spike-truth (b) is sealed: the substrate does not honor plugin-initiated
//! focus/tab-switch. [`NavAction::FocusSlotChord`] reuses the frozen
//! `ll-navigator` `Slot` vocabulary as a **read-only reference** — it
//! renders a chord hint for the human ([`NavAction::chord_hint`]) and is
//! structurally incapable of reaching [`ZellijActionSubstrate::emit`]
//! ([`NavAction::into_emittable`] maps it to `None` — see
//! [`EmittableNavAction`]). `GoToTab`/`MoveFocus` are the only *emitted*
//! actions, and both are substrate-honored (not plugin focus).

use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use ll_agent::authority::precedence::{resolve, HookEvent};
use ll_agent::manifests::snapshot::AgentState;
use ll_comms::dispatch::permit::SendPermit;
use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
pub use ll_navigator::drill::{bay_chord, drill_to_bay, drill_to_slot, palette_footer_hint, DrillHint, Slot, PALETTE_CHORD};
pub use ll_navigator::sections::BayPosition;

use crate::publisher::{CommandRunner, PublishError, LATTICE_SESSION_PREFIXES};
use crate::session_guard;

/// The receipted action minted by [`drill_and_record`] for a non-dry-run
/// request.
pub const NAV_BREADCRUMB_ACTION: &str = "nav.breadcrumb";

/// A directional focus-move target (`zellij action move-focus <l|r|u|d>` —
/// directional ONLY, never an ambiguous "next" cursor; `CLAUDE.md`:
/// "directional `move-focus`, never `focus-next-pane`").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Move focus to the pane on the left.
    Left,
    /// Move focus to the pane on the right.
    Right,
    /// Move focus to the pane above.
    Up,
    /// Move focus to the pane below.
    Down,
}

impl Direction {
    /// Every [`Direction`] variant, in declaration order.
    pub const ALL: [Direction; 4] = [Self::Left, Self::Right, Self::Up, Self::Down];

    /// Returns this direction's canonical, lower-case wire string (also the
    /// literal `zellij action move-focus` argument).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::Up => "up",
            Self::Down => "down",
        }
    }

    /// Parses a direction from its full name (`"left"`/`"right"`/`"up"`/
    /// `"down"`) or single-letter abbreviation (`l`/`r`/`u`/`d`),
    /// case-insensitively. Returns `None` for anything else — never a
    /// fabricated default direction.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "left" | "l" => Some(Self::Left),
            "right" | "r" => Some(Self::Right),
            "up" | "u" => Some(Self::Up),
            "down" | "d" => Some(Self::Down),
            _ => None,
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The subset of [`NavAction`] that maps onto a real, substrate-honored
/// `zellij action` invocation — the **only** type
/// [`ZellijActionSubstrate::emit`] accepts. [`NavAction::into_emittable`]
/// is the sole, type-enforced boundary between the two: there is no
/// function anywhere in this module that turns a
/// [`NavAction::FocusSlotChord`] into an [`EmittableNavAction`] (mirrors
/// `ll_just::run::RunPath`'s `Classification -> RunPath` split, and
/// `ll_loom::gating`'s `LoomPlan` structurally lacking any `execute` path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmittableNavAction {
    /// `zellij action go-to-tab <n>` — `n` is a validated `1..=11` bay
    /// position (the gold-11 topology, [`BayPosition`]).
    GoToTab(BayPosition),
    /// `zellij action move-focus <l|r|u|d>` — directional only.
    MoveFocus(Direction),
}

impl EmittableNavAction {
    /// Widens this emittable action back into the full [`NavAction`]
    /// vocabulary (e.g. for receipt labeling after a real emission).
    #[must_use]
    pub fn into_nav_action(self) -> NavAction {
        match self {
            Self::GoToTab(pos) => NavAction::GoToTab(pos),
            Self::MoveFocus(dir) => NavAction::MoveFocus(dir),
        }
    }

    /// The `zellij action <verb> [arg]` tail this variant builds (never
    /// including the leading `"action"` argv element itself — see
    /// [`zellij_action_argv`]).
    fn argv_tail(self) -> Vec<String> {
        match self {
            Self::GoToTab(pos) => vec!["go-to-tab".to_owned(), pos.get().to_string()],
            Self::MoveFocus(dir) => vec!["move-focus".to_owned(), dir.as_str().to_owned()],
        }
    }
}

/// The closed, typed nav action vocabulary (§1.2). There is deliberately no
/// `Passthrough(String)` variant — see the module docs' `compile_fail`
/// doctest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavAction {
    /// Jump directly to a bay's tab (substrate-honored, emitted for real).
    GoToTab(BayPosition),
    /// Move focus directionally within the current tab (substrate-honored,
    /// emitted for real).
    MoveFocus(Direction),
    /// Render the frozen `ll-navigator` `Alt+g <letter>` slot sub-chord for
    /// the human — **never** emitted (§1.3 sealed law).
    FocusSlotChord(Slot),
}

impl NavAction {
    /// The sole, type-enforced conversion into the substrate-emittable
    /// subset: `Some` for `GoToTab`/`MoveFocus`, `None` for
    /// `FocusSlotChord` — see [`EmittableNavAction`]'s own docs for why
    /// this is the *only* path from [`NavAction`] toward
    /// [`ZellijActionSubstrate::emit`].
    #[must_use]
    pub fn into_emittable(self) -> Option<EmittableNavAction> {
        match self {
            Self::GoToTab(pos) => Some(EmittableNavAction::GoToTab(pos)),
            Self::MoveFocus(dir) => Some(EmittableNavAction::MoveFocus(dir)),
            Self::FocusSlotChord(_) => None,
        }
    }

    /// Returns `true` if this action is substrate-honored (would ever be
    /// emitted for real) — a convenience wrapper over
    /// [`Self::into_emittable`].
    #[must_use]
    pub fn is_emittable(self) -> bool {
        self.into_emittable().is_some()
    }

    /// A stable, machine-readable label for this action, used verbatim as
    /// the `"action"` evidence entry on the breadcrumb receipt
    /// ([`drill_and_record`]) — never a free-form caller string.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::GoToTab(pos) => format!("go-to-tab:{}", pos.get()),
            Self::MoveFocus(dir) => format!("move-focus:{dir}"),
            Self::FocusSlotChord(slot) => format!("focus-slot-chord:{slot}"),
        }
    }

    /// Renders this action's human-facing keyboard-fallback chord hint,
    /// reusing the frozen `ll-navigator` `Slot::letter()` vocabulary
    /// verbatim (never re-derived). `Some` only for
    /// [`Self::FocusSlotChord`] — `GoToTab`/`MoveFocus` are
    /// substrate-honored, so they are emitted for real instead of
    /// rendered, and have no chord hint of their own here.
    #[must_use]
    pub fn chord_hint(self) -> Option<String> {
        match self {
            Self::FocusSlotChord(slot) => Some(format!("Alt+g {}", slot.letter())),
            Self::GoToTab(_) | Self::MoveFocus(_) => None,
        }
    }
}

/// Builds the `zellij action <verb> [arg]` argv for `action`, targeting
/// `session`. `session` is validated against
/// [`crate::session_guard::validate_session_name`] (using
/// [`crate::publisher::LATTICE_SESSION_PREFIXES`] — the *same* allowlist
/// [`crate::publisher::zellij_pipe_argv`] uses, never a second, divergent
/// one) **before** any argv is built at all: a forbidden or non-lattice-
/// owned session never reaches even a `Vec` allocation.
///
/// # Errors
///
/// Returns [`PublishError::InvalidSession`] if `session` fails the
/// forbidden-session guard.
pub fn zellij_action_argv(session: &str, action: EmittableNavAction) -> Result<Vec<String>, PublishError> {
    session_guard::validate_session_name(session, LATTICE_SESSION_PREFIXES)?;
    let mut argv = vec!["action".to_owned()];
    argv.extend(action.argv_tail());
    Ok(argv)
}

/// A [`ZellijActionSubstrate`]/[`drill_and_record`] operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavError {
    /// The underlying `zellij action` emission failed — either the session
    /// guard refused the target session, or the injected
    /// [`crate::publisher::CommandRunner`] itself reported a failure. See
    /// [`PublishError`] for the two sub-cases.
    Publish(PublishError),
    /// Minting the `"nav.breadcrumb"` receipt failed (the underlying
    /// [`ll_core::CoreError`], stringified — e.g. a blank `actor` or a
    /// malformed `ts`).
    Receipt(String),
    /// A non-dry-run request carried an [`NavAction::is_emittable`] action
    /// but no [`SendPermit`] was presented — the ruling-3036 sole
    /// actuation gate refused it. This module never fabricates or resolves
    /// a permit on the caller's behalf (mirrors `ll_loom::gating`'s
    /// `ArmingView` law: "authority is resolved, never supplied").
    PermitRequired,
}

impl fmt::Display for NavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NavError::Publish(err) => write!(f, "{err}"),
            NavError::Receipt(reason) => write!(f, "failed to mint {NAV_BREADCRUMB_ACTION} receipt: {reason}"),
            NavError::PermitRequired => {
                write!(f, "actuation refused: no SendPermit was presented (ruling-3036 sole actuation gate)")
            }
        }
    }
}

impl std::error::Error for NavError {}

impl From<PublishError> for NavError {
    fn from(err: PublishError) -> Self {
        NavError::Publish(err)
    }
}

/// A [`TerminalSubstrate`](crate::publisher::TerminalSubstrate)-shaped
/// sibling of [`crate::publisher::ZellijPipeSubstrate`] that emits `zellij
/// action <verb> [arg]` invocations for a validated
/// [`EmittableNavAction`], through the same injected
/// [`crate::publisher::CommandRunner`] discipline so no fiber (and no
/// test) ever drives a live Zellij session. `session` is re-validated by
/// [`crate::session_guard`] on **every** single [`Self::emit`] call, not
/// just at construction (identical law to `ZellijPipeSubstrate`).
#[derive(Debug, Clone)]
pub struct ZellijActionSubstrate<R> {
    runner: R,
    session: String,
}

impl<R: CommandRunner> ZellijActionSubstrate<R> {
    /// Builds a substrate that emits `zellij action` invocations pinned to
    /// `session`, via `runner`. Construction itself never validates
    /// `session` (the check runs on every [`Self::emit`] call instead —
    /// see the type's own docs); an invalid session simply means every
    /// subsequent `emit` fails closed with [`PublishError::InvalidSession`].
    pub fn new(runner: R, session: impl Into<String>) -> Self {
        Self { runner, session: session.into() }
    }

    /// Returns the `zellij` session name this substrate is pinned to.
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }

    /// Emits `action` as a real host `zellij action <verb> [arg]`
    /// invocation. Requires a [`SendPermit`] (ruling-3036 sole actuation
    /// gate) — there is no function anywhere in this module that reaches
    /// [`CommandRunner::run`] without one having been presented first
    /// (`_permit` is never read; its role is purely evidentiary, the same
    /// "must be presented, not merely true" shape
    /// [`ll_comms::dispatch::sink::ReadbackSink`]'s own docs establish).
    ///
    /// # Errors
    ///
    /// Returns [`PublishError::InvalidSession`] if this substrate's pinned
    /// session fails [`crate::session_guard::validate_session_name`]
    /// (re-checked on every call), or [`PublishError::Runner`] if the
    /// underlying [`CommandRunner`] fails.
    pub fn emit(&self, _permit: SendPermit, action: EmittableNavAction) -> Result<(), PublishError> {
        let argv = zellij_action_argv(&self.session, action)?;
        self.runner.run(&argv)
    }

    /// Emits `action`, then restores focus by emitting
    /// [`EmittableNavAction::GoToTab`]`(origin)` — the jumplist primitive
    /// (§1.2): "go there, then come back" is **one** operation. If `action`
    /// itself fails, the restore step is never attempted (there is nothing
    /// to return from). If `action` succeeds but the restore step fails,
    /// that failure is still surfaced — never silently swallowed, even
    /// though the substrate is now left at `action`'s destination.
    ///
    /// # Errors
    ///
    /// See [`Self::emit`] — either call's failure propagates unchanged.
    pub fn action_then_return(
        &self,
        permit: SendPermit,
        action: EmittableNavAction,
        origin: BayPosition,
    ) -> Result<(), PublishError> {
        self.emit(permit, action)?;
        self.emit(permit, EmittableNavAction::GoToTab(origin))
    }
}

/// Mints and appends one [`NAV_BREADCRUMB_ACTION`] receipt into `chain`,
/// with `from`/`to`/`action` recorded as evidence, returning the freshly
/// assigned receipt identifier — the ONE existing daemon writer discipline
/// [`crate::readback::ReadbackLedger::dump`]/[`crate::waits`] already
/// establish (never a second, parallel receipt format).
///
/// # Errors
///
/// Returns [`NavError::Receipt`] if minting fails (e.g. `ts` is not a
/// well-formed RFC 3339 timestamp, or `actor` is blank).
pub fn mint_breadcrumb_receipt(
    chain: &Mutex<ReceiptChain>,
    from: &str,
    to: &str,
    action: NavAction,
    actor: &str,
    ts: &str,
) -> Result<String, NavError> {
    let evidence = vec![
        Evidence::new("from", from.to_string()),
        Evidence::new("to", to.to_string()),
        Evidence::new("action", action.label()),
    ];
    let mut guard = chain.lock().unwrap_or_else(PoisonError::into_inner);
    let receipt_id =
        ReceiptId::new(format!("nav-{:04}", guard.len())).map_err(|err| NavError::Receipt(err.to_string()))?;
    let id_text = receipt_id.as_str().to_string();
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts.to_string(),
        actor.to_string(),
        NAV_BREADCRUMB_ACTION,
        PermissionClass::ProcessControl,
        Verdict::Pass,
        evidence,
    )
    .map_err(|err| NavError::Receipt(err.to_string()))?;
    guard.append(receipt).map_err(|err| NavError::Receipt(err.to_string()))?;
    Ok(id_text)
}

/// One drilled-navigation request: the [`NavAction`] to take, an optional
/// jumplist `origin` (present ⇒ [`ZellijActionSubstrate::action_then_return`]
/// semantics; absent ⇒ a plain one-way [`ZellijActionSubstrate::emit`]),
/// the breadcrumb's `from`/`to`/`actor`/`ts` fields, and whether this is a
/// dry-run preview (§1.2: "dry-run/preview = RECEIPTLESS", the P5
/// `ll-fabric` convention).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavRequest {
    /// The action to take.
    pub action: NavAction,
    /// The jumplist return target, if this is a round-trip request.
    pub origin: Option<BayPosition>,
    /// Where the drill started (breadcrumb evidence).
    pub from: String,
    /// Where the drill targeted (breadcrumb evidence).
    pub to: String,
    /// Who initiated this request (receipt actor).
    pub actor: String,
    /// RFC 3339 UTC timestamp of the request.
    pub ts: String,
    /// `true` ⇒ never emit, never mint a receipt (preview only).
    pub dry_run: bool,
}

impl NavRequest {
    /// Builds a non-dry-run, one-way (no jumplist origin) request.
    #[must_use]
    pub fn new(
        action: NavAction,
        from: impl Into<String>,
        to: impl Into<String>,
        actor: impl Into<String>,
        ts: impl Into<String>,
    ) -> Self {
        Self {
            action,
            origin: None,
            from: from.into(),
            to: to.into(),
            actor: actor.into(),
            ts: ts.into(),
            dry_run: false,
        }
    }

    /// Builder: attaches a jumplist return target, returning `self` for
    /// chaining.
    #[must_use]
    pub fn with_origin(mut self, origin: BayPosition) -> Self {
        self.origin = Some(origin);
        self
    }

    /// Builder: marks this request a dry-run preview, returning `self` for
    /// chaining.
    #[must_use]
    pub fn as_dry_run(mut self) -> Self {
        self.dry_run = true;
        self
    }
}

/// The outcome of [`drill_and_record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavOutcome {
    /// `true` if a real host `zellij action` invocation was actually
    /// emitted (always `false` for a dry-run request, and always `false`
    /// for a [`NavAction::FocusSlotChord`] request, which never emits).
    pub emitted: bool,
    /// The rendered chord hint, present only for
    /// [`NavAction::FocusSlotChord`] requests.
    pub chord_hint: Option<String>,
    /// The minted breadcrumb receipt id, present only for a non-dry-run
    /// request.
    pub receipt_id: Option<String>,
}

/// Drills one [`NavRequest`]: emits the action for real (requiring a
/// [`SendPermit`] whenever the action is [`NavAction::is_emittable`] and
/// this is not a dry run), renders a chord hint for a
/// [`NavAction::FocusSlotChord`] request, and — unless `request.dry_run` —
/// mints the `"nav.breadcrumb"` receipt (§1.2/A7).
///
/// # Errors
///
/// Returns [`NavError::PermitRequired`] if `request` carries an
/// [`NavAction::is_emittable`] action, `request.dry_run` is `false`, and
/// `permit` is `None`; [`NavError::Publish`] if the underlying emission
/// fails; [`NavError::Receipt`] if minting the breadcrumb fails.
pub fn drill_and_record<R: CommandRunner>(
    substrate: &ZellijActionSubstrate<R>,
    chain: &Mutex<ReceiptChain>,
    permit: Option<SendPermit>,
    request: &NavRequest,
) -> Result<NavOutcome, NavError> {
    let mut emitted = false;
    if !request.dry_run {
        if let Some(emittable) = request.action.into_emittable() {
            let permit = permit.ok_or(NavError::PermitRequired)?;
            match request.origin {
                Some(origin) => substrate.action_then_return(permit, emittable, origin)?,
                None => substrate.emit(permit, emittable)?,
            }
            emitted = true;
        }
    }

    let chord_hint = request.action.chord_hint();

    let receipt_id = if request.dry_run {
        None
    } else {
        Some(mint_breadcrumb_receipt(
            chain,
            &request.from,
            &request.to,
            request.action,
            &request.actor,
            &request.ts,
        )?)
    };

    Ok(NavOutcome { emitted, chord_hint, receipt_id })
}

/// Attempts to acquire a [`SendPermit`] the PAVED-ROAD way: resolves the
/// [`ll_agent::authority::precedence::Decision`] from `hook`/`now`/
/// `freshness_window`/`manifest_state` via
/// [`ll_agent::authority::precedence::resolve`] **inside** this function,
/// then calls [`SendPermit::acquire`] on that freshly-resolved decision.
/// The caller supplies only the raw evidentiary inputs [`resolve`] itself
/// takes (the same shape as a real hook-event/manifest snapshot) — never a
/// [`Decision`](ll_agent::authority::precedence::Decision) value.
///
/// # Security
///
/// This is the function every FUTURE live-emit caller of
/// [`ZellijActionSubstrate::emit`]/[`drill_and_record`] MUST use to obtain
/// its `SendPermit` — never hand-build a
/// [`Decision`](ll_agent::authority::precedence::Decision) and call
/// `SendPermit::acquire` on it directly. Doing so bypasses the entire point
/// of this helper: `Decision`'s three fields (`state`/`source`/
/// `send_permitted`) are all `pub` with no private invariant enforced at
/// construction — it is a plain, freely-constructible struct, NOT a sealed
/// token like [`SendPermit`] itself (contrast [`SendPermit`]'s own doc:
/// "its field is private and this module exposes no public constructor
/// other than `acquire`"). A caller who builds a `Decision` by hand can
/// claim ANY `source`/`send_permitted` combination for ANY `state` —
/// including e.g. `AuthoritySource::Hook` with `send_permitted: true` for a
/// state that was never actually backed by a live hook event — and
/// `SendPermit::acquire` has no way to tell that apart from a genuine
/// [`resolve`] output, because it only ever inspects the `Decision`'s
/// fields, never how they were produced.
///
/// **This is a paved road, not a guardrail.** It closes the mistake for
/// every caller that routes through it — this function (via its delegate
/// [`acquire_send_permit_observed`], the single `resolve` call site) is the
/// ONLY place in this crate that builds a `Decision` from raw inputs — but it cannot
/// stop a different call site elsewhere in the dependency graph from still
/// hand-building a `Decision` and calling `SendPermit::acquire` directly:
/// `Decision` construction itself is not sealed at the type level. The
/// complete fix — making `Decision` non-forgeable (e.g. private fields with
/// [`resolve`] as the sole constructor, mirroring how [`SendPermit`] is
/// already sealed) — requires editing `ll_agent::authority::precedence`, a
/// P4-SEALED authority module out of this fix's scope (frozen: this fix may
/// not touch `ll-agent/src/authority/{precedence,actuation}.rs`). That
/// hardening is a TRACKED follow-up for Luke @ 0.A, not something this
/// helper can complete unilaterally.
#[must_use]
pub fn acquire_send_permit_from_authority(
    hook: Option<&HookEvent>,
    now: Option<u64>,
    freshness_window: u64,
    manifest_state: AgentState,
) -> Option<SendPermit> {
    acquire_send_permit_observed(hook, now, freshness_window, manifest_state, None)
}

/// The observed form of [`acquire_send_permit_from_authority`] — and, via
/// delegation, the SINGLE place in this crate that builds a
/// [`Decision`](ll_agent::authority::precedence::Decision) from raw inputs
/// (the plain function forwards here with `taps: None`, so the paved-road
/// property above is preserved, not duplicated).
///
/// OBS Wave 4 (`OBS-P3-005`): when `taps` is present, emits ONE
/// `agent.classify` observation per call carrying the resolved decision's
/// bounded-enum `state`/`source` (`AgentState::as_str` /
/// `AuthoritySource::as_str` — closed vocabularies) and the final actuation
/// decision as the outcome (`Ok` = permit granted, `Refused` = denied),
/// with the monotonic resolve+acquire duration. The emit happens strictly
/// AFTER the permit outcome is fixed and its result is discarded by design
/// (`OBS-ARCH-001`/`002`): observation can never change whether actuation
/// is permitted.
#[must_use]
pub fn acquire_send_permit_observed(
    hook: Option<&HookEvent>,
    now: Option<u64>,
    freshness_window: u64,
    manifest_state: AgentState,
    taps: Option<&ll_observe::P3Taps>,
) -> Option<SendPermit> {
    let started = Instant::now();
    let decision = resolve(hook, now, freshness_window, manifest_state);
    let permit = SendPermit::acquire(&decision);
    if let Some(obs) = taps {
        let outcome = if permit.is_some() {
            ll_observe::Outcome::Ok
        } else {
            ll_observe::Outcome::Refused
        };
        let duration = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        // Discarded by design (OBS-ARCH-001): telemetry can never gate actuation.
        let _discarded_by_design = obs.agent_classify(
            decision.state.as_str(),
            decision.source.as_str(),
            outcome,
            duration,
        );
    }
    permit
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use ll_agent::authority::precedence::{is_send_permitted, resolve, AuthoritySource, Decision, HookEvent};
    use ll_agent::manifests::snapshot::AgentState;
    use ll_comms::dispatch::permit::SendPermit;
    use ll_core::{ReceiptChain, Verdict};

    use super::{
        acquire_send_permit_from_authority, acquire_send_permit_observed, drill_and_record,
        mint_breadcrumb_receipt, zellij_action_argv,
        BayPosition, CommandRunner, Direction, EmittableNavAction, NavAction, NavError, NavRequest, PublishError,
        Slot, ZellijActionSubstrate, NAV_BREADCRUMB_ACTION,
    };

    const CHECKPOINT_INTERVAL: usize = 1_000;
    const VALID_SESSION: &str = "ll-nav-test";
    const TS: &str = "2026-07-08T00:00:00Z";
    const ACTOR: &str = "tester";

    fn chain() -> Mutex<ReceiptChain> {
        Mutex::new(ReceiptChain::new(CHECKPOINT_INTERVAL).expect("valid interval"))
    }

    fn bay(n: u8) -> BayPosition {
        BayPosition::new(n).expect("valid bay fixture")
    }

    /// A legitimately-acquired [`SendPermit`], built the same way
    /// [`ll_comms::dispatch::permit`]'s own test suite does: `Decision`'s
    /// `send_permitted` is always derived from [`is_send_permitted`], never
    /// hand-picked.
    fn permitted() -> SendPermit {
        let decision = Decision {
            state: AgentState::Working,
            source: AuthoritySource::Hook,
            send_permitted: is_send_permitted(AgentState::Working, AuthoritySource::Hook),
        };
        SendPermit::acquire(&decision).expect("Working+Hook is permitted")
    }

    fn refused_decision() -> Decision {
        Decision {
            state: AgentState::Blocked,
            source: AuthoritySource::Hook,
            send_permitted: is_send_permitted(AgentState::Blocked, AuthoritySource::Hook),
        }
    }

    #[derive(Default, Clone)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl RecordingRunner {
        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, argv: &[String]) -> Result<(), PublishError> {
            self.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(argv.to_vec());
            Ok(())
        }
    }

    struct FailingRunner;
    impl CommandRunner for FailingRunner {
        fn run(&self, _argv: &[String]) -> Result<(), PublishError> {
            Err(PublishError::Runner("no zellij session".to_owned()))
        }
    }

    /// A runner that succeeds `n` times then fails forever after — used to
    /// prove a restore-step failure inside `action_then_return` surfaces
    /// distinctly rather than being swallowed.
    struct FailsAfter {
        remaining_successes: Mutex<usize>,
    }

    impl CommandRunner for FailsAfter {
        fn run(&self, _argv: &[String]) -> Result<(), PublishError> {
            let mut remaining = self.remaining_successes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if *remaining > 0 {
                *remaining -= 1;
                Ok(())
            } else {
                Err(PublishError::Runner("second call fails".to_owned()))
            }
        }
    }

    // ── Direction ─────────────────────────────────────────────────────────

    #[test]
    fn direction_as_str_values_are_the_zellij_wire_words() {
        assert_eq!(Direction::Left.as_str(), "left");
        assert_eq!(Direction::Right.as_str(), "right");
        assert_eq!(Direction::Up.as_str(), "up");
        assert_eq!(Direction::Down.as_str(), "down");
    }

    #[test]
    fn direction_display_matches_as_str() {
        assert_eq!(Direction::Up.to_string(), "up");
    }

    #[test]
    fn direction_all_has_four_pairwise_distinct_entries() {
        let mut seen = std::collections::HashSet::new();
        for d in Direction::ALL {
            assert!(seen.insert(d.as_str()));
        }
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn direction_parse_round_trips_full_names() {
        for d in Direction::ALL {
            assert_eq!(Direction::parse(d.as_str()), Some(d));
        }
    }

    #[test]
    fn direction_parse_accepts_single_letter_abbreviations() {
        assert_eq!(Direction::parse("l"), Some(Direction::Left));
        assert_eq!(Direction::parse("r"), Some(Direction::Right));
        assert_eq!(Direction::parse("u"), Some(Direction::Up));
        assert_eq!(Direction::parse("d"), Some(Direction::Down));
    }

    #[test]
    fn direction_parse_is_case_insensitive() {
        assert_eq!(Direction::parse("LEFT"), Some(Direction::Left));
        assert_eq!(Direction::parse("Down"), Some(Direction::Down));
    }

    #[test]
    fn direction_parse_trims_whitespace() {
        assert_eq!(Direction::parse("  up  "), Some(Direction::Up));
    }

    #[test]
    fn direction_parse_rejects_unknown_words() {
        assert_eq!(Direction::parse("north"), None);
        assert_eq!(Direction::parse("focus-next-pane"), None);
    }

    #[test]
    fn direction_parse_rejects_empty_string() {
        assert_eq!(Direction::parse(""), None);
    }

    #[test]
    fn direction_is_copy_and_debug() {
        let d = Direction::Left;
        let copy = d;
        assert_eq!(d, copy);
        assert!(!format!("{d:?}").is_empty());
    }

    // ── BayPosition / Slot reuse (the seam actually resolves) ──────────────

    #[test]
    fn bay_position_reused_type_still_enforces_1_to_11() {
        assert!(BayPosition::new(0).is_err());
        assert!(BayPosition::new(1).is_ok());
        assert!(BayPosition::new(11).is_ok());
        assert!(BayPosition::new(12).is_err());
    }

    #[test]
    fn slot_reused_type_letters_are_unchanged() {
        assert_eq!(Slot::Left.letter(), 'l');
        assert_eq!(Slot::TopRight.letter(), 't');
        assert_eq!(Slot::BotRight.letter(), 'b');
        assert_eq!(Slot::Glass.letter(), 'g');
    }

    // ── NavAction::into_emittable / is_emittable (A2 structural split) ─────

    #[test]
    fn go_to_tab_is_emittable_and_widens_correctly() {
        let action = NavAction::GoToTab(bay(4));
        assert!(action.is_emittable());
        assert_eq!(action.into_emittable(), Some(EmittableNavAction::GoToTab(bay(4))));
    }

    #[test]
    fn move_focus_is_emittable_and_widens_correctly() {
        let action = NavAction::MoveFocus(Direction::Left);
        assert!(action.is_emittable());
        assert_eq!(action.into_emittable(), Some(EmittableNavAction::MoveFocus(Direction::Left)));
    }

    #[test]
    fn focus_slot_chord_is_never_emittable() {
        for slot in [Slot::Left, Slot::TopRight, Slot::BotRight, Slot::Glass] {
            let action = NavAction::FocusSlotChord(slot);
            assert!(!action.is_emittable());
            assert_eq!(action.into_emittable(), None);
        }
    }

    #[test]
    fn every_nav_action_variant_kind_is_covered_by_into_emittable() {
        // Exhaustive over a representative sample of each of the three
        // variants -- proves the Some/Some/None split holds uniformly, not
        // just for one hand-picked value per variant.
        for n in 1..=11u8 {
            assert!(NavAction::GoToTab(bay(n)).is_emittable());
        }
        for d in Direction::ALL {
            assert!(NavAction::MoveFocus(d).is_emittable());
        }
        for slot in [Slot::Left, Slot::TopRight, Slot::BotRight, Slot::Glass] {
            assert!(!NavAction::FocusSlotChord(slot).is_emittable());
        }
    }

    #[test]
    fn emittable_into_nav_action_round_trips_go_to_tab() {
        let emittable = EmittableNavAction::GoToTab(bay(7));
        assert_eq!(emittable.into_nav_action(), NavAction::GoToTab(bay(7)));
    }

    #[test]
    fn emittable_into_nav_action_round_trips_move_focus() {
        let emittable = EmittableNavAction::MoveFocus(Direction::Down);
        assert_eq!(emittable.into_nav_action(), NavAction::MoveFocus(Direction::Down));
    }

    // ── NavAction::label / chord_hint ───────────────────────────────────────

    #[test]
    fn go_to_tab_label_names_the_bay_number() {
        assert_eq!(NavAction::GoToTab(bay(3)).label(), "go-to-tab:3");
    }

    #[test]
    fn move_focus_label_names_the_direction() {
        assert_eq!(NavAction::MoveFocus(Direction::Right).label(), "move-focus:right");
    }

    #[test]
    fn focus_slot_chord_label_names_the_slot() {
        assert_eq!(NavAction::FocusSlotChord(Slot::Glass).label(), "focus-slot-chord:glass");
    }

    #[test]
    fn labels_are_pairwise_distinct_across_variant_kinds() {
        let labels = [
            NavAction::GoToTab(bay(1)).label(),
            NavAction::MoveFocus(Direction::Left).label(),
            NavAction::FocusSlotChord(Slot::Left).label(),
        ];
        let unique: std::collections::HashSet<_> = labels.iter().collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn go_to_tab_has_no_chord_hint() {
        assert_eq!(NavAction::GoToTab(bay(4)).chord_hint(), None);
    }

    #[test]
    fn move_focus_has_no_chord_hint() {
        assert_eq!(NavAction::MoveFocus(Direction::Up).chord_hint(), None);
    }

    #[test]
    fn focus_slot_chord_renders_the_alt_g_sub_chord_for_every_slot() {
        assert_eq!(NavAction::FocusSlotChord(Slot::Left).chord_hint(), Some("Alt+g l".to_string()));
        assert_eq!(NavAction::FocusSlotChord(Slot::TopRight).chord_hint(), Some("Alt+g t".to_string()));
        assert_eq!(NavAction::FocusSlotChord(Slot::BotRight).chord_hint(), Some("Alt+g b".to_string()));
        assert_eq!(NavAction::FocusSlotChord(Slot::Glass).chord_hint(), Some("Alt+g g".to_string()));
    }

    // ── zellij_action_argv: shape + determinism + injection resistance ─────

    #[test]
    fn go_to_tab_argv_shape_for_every_bay() {
        for n in 1..=11u8 {
            let argv = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(n))).expect("valid");
            assert_eq!(argv, vec!["action".to_string(), "go-to-tab".to_string(), n.to_string()]);
        }
    }

    #[test]
    fn move_focus_argv_shape_for_every_direction() {
        for d in Direction::ALL {
            let argv = zellij_action_argv(VALID_SESSION, EmittableNavAction::MoveFocus(d)).expect("valid");
            assert_eq!(argv, vec!["action".to_string(), "move-focus".to_string(), d.as_str().to_string()]);
        }
    }

    #[test]
    fn every_argv_starts_with_the_action_verb() {
        let go = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(1))).expect("valid");
        let mv = zellij_action_argv(VALID_SESSION, EmittableNavAction::MoveFocus(Direction::Left)).expect("valid");
        assert_eq!(go[0], "action");
        assert_eq!(mv[0], "action");
    }

    #[test]
    fn argv_is_deterministic_for_the_same_inputs_a3() {
        let a = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(5))).expect("valid");
        let b = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(5))).expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn argv_differs_for_distinct_bay_targets() {
        let a = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(2))).expect("valid");
        let b = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(9))).expect("valid");
        assert_ne!(a, b);
    }

    #[test]
    fn argv_differs_for_distinct_directions() {
        let a = zellij_action_argv(VALID_SESSION, EmittableNavAction::MoveFocus(Direction::Left)).expect("valid");
        let b = zellij_action_argv(VALID_SESSION, EmittableNavAction::MoveFocus(Direction::Right)).expect("valid");
        assert_ne!(a, b);
    }

    #[test]
    fn argv_refuses_the_forbidden_stellar_bee_session() {
        let err = zellij_action_argv("stellar-bee", EmittableNavAction::GoToTab(bay(1))).expect_err("refused");
        assert!(matches!(err, PublishError::InvalidSession(_)));
    }

    #[test]
    fn argv_refuses_a_session_without_a_lattice_prefix() {
        let err =
            zellij_action_argv("random-human-session", EmittableNavAction::GoToTab(bay(1))).expect_err("refused");
        assert!(matches!(err, PublishError::InvalidSession(_)));
    }

    #[test]
    fn argv_accepts_the_lattice_dash_prefix_too() {
        let argv = zellij_action_argv("lattice-secondary", EmittableNavAction::GoToTab(bay(1))).expect("accepted");
        assert_eq!(argv[0], "action");
    }

    #[test]
    fn no_argv_ever_contains_any_spelling_of_focus_next_pane_a1() {
        // Exhaustive sweep over every GoToTab(1..=11) and MoveFocus(4
        // directions) combination -- the belt to `ll-gate`'s independent
        // braces (PatternId::FocusNextPane).
        let banned = [
            format!("{}{}", "focus-next", "-pane"),
            format!("{}{}", "focus_next", "_pane"),
            format!("{}{}", "FocusNext", "Pane"),
        ];
        for n in 1..=11u8 {
            let argv = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(n))).expect("valid");
            for element in &argv {
                for marker in &banned {
                    assert!(!element.contains(marker.as_str()));
                }
            }
        }
        for d in Direction::ALL {
            let argv = zellij_action_argv(VALID_SESSION, EmittableNavAction::MoveFocus(d)).expect("valid");
            for element in &argv {
                for marker in &banned {
                    assert!(!element.contains(marker.as_str()));
                }
            }
        }
    }

    #[test]
    fn no_argv_element_ever_contains_shell_metacharacters() {
        // Every argv element comes from the closed enum's own fixed
        // strings/validated numerics -- never a caller-supplied string --
        // so this is trivially true, but it is worth pinning explicitly as
        // a regression guard against a future variant accidentally
        // widening the vocabulary.
        for n in 1..=11u8 {
            let argv = zellij_action_argv(VALID_SESSION, EmittableNavAction::GoToTab(bay(n))).expect("valid");
            for element in &argv {
                for meta in [';', '|', '>', '<', '&', '$', '`'] {
                    assert!(!element.contains(meta));
                }
            }
        }
    }

    // ── ZellijActionSubstrate ────────────────────────────────────────────

    #[test]
    fn substrate_session_accessor_reflects_construction() {
        let substrate = ZellijActionSubstrate::new(RecordingRunner::default(), "lattice-p2");
        assert_eq!(substrate.session(), "lattice-p2");
    }

    #[test]
    fn emit_with_a_valid_permit_reaches_the_runner() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        substrate.emit(permitted(), EmittableNavAction::GoToTab(bay(4))).expect("emits");
        assert_eq!(runner.calls().len(), 1);
        assert_eq!(runner.calls()[0], vec!["action".to_string(), "go-to-tab".to_string(), "4".to_string()]);
    }

    #[test]
    fn a_refused_decision_never_yields_a_permit_at_all() {
        assert!(SendPermit::acquire(&refused_decision()).is_none());
    }

    #[test]
    fn emit_refuses_the_forbidden_session_without_invoking_the_runner() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), "stellar-bee");
        let err = substrate.emit(permitted(), EmittableNavAction::GoToTab(bay(1))).expect_err("refused");
        assert!(matches!(err, PublishError::InvalidSession(_)));
        assert!(runner.calls().is_empty(), "the runner must never be invoked for a forbidden session");
    }

    #[test]
    fn emit_propagates_runner_failure() {
        let substrate = ZellijActionSubstrate::new(FailingRunner, VALID_SESSION);
        let err = substrate.emit(permitted(), EmittableNavAction::MoveFocus(Direction::Up)).expect_err("fails");
        assert!(matches!(err, PublishError::Runner(_)));
    }

    #[test]
    fn action_then_return_emits_action_then_the_restore_in_order() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        substrate
            .action_then_return(permitted(), EmittableNavAction::GoToTab(bay(6)), bay(2))
            .expect("round trip");
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], vec!["action".to_string(), "go-to-tab".to_string(), "6".to_string()]);
        assert_eq!(calls[1], vec!["action".to_string(), "go-to-tab".to_string(), "2".to_string()]);
    }

    #[test]
    fn action_then_return_never_attempts_restore_if_the_primary_action_fails() {
        let substrate = ZellijActionSubstrate::new(FailingRunner, VALID_SESSION);
        let err = substrate
            .action_then_return(permitted(), EmittableNavAction::GoToTab(bay(6)), bay(2))
            .expect_err("primary fails");
        assert!(matches!(err, PublishError::Runner(_)));
    }

    #[test]
    fn action_then_return_surfaces_a_restore_step_failure_distinctly() {
        let runner = FailsAfter { remaining_successes: Mutex::new(1) };
        let substrate = ZellijActionSubstrate::new(runner, VALID_SESSION);
        let err = substrate
            .action_then_return(permitted(), EmittableNavAction::GoToTab(bay(6)), bay(2))
            .expect_err("restore fails");
        assert!(matches!(err, PublishError::Runner(_)));
    }

    #[test]
    fn action_then_return_with_move_focus_as_the_primary_action() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        substrate
            .action_then_return(permitted(), EmittableNavAction::MoveFocus(Direction::Down), bay(1))
            .expect("round trip");
        let calls = runner.calls();
        assert_eq!(calls[0], vec!["action".to_string(), "move-focus".to_string(), "down".to_string()]);
        assert_eq!(calls[1], vec!["action".to_string(), "go-to-tab".to_string(), "1".to_string()]);
    }

    // ── mint_breadcrumb_receipt ──────────────────────────────────────────

    #[test]
    fn breadcrumb_mints_exactly_one_receipt_per_call() {
        let chain_mutex = chain();
        let _ = mint_breadcrumb_receipt(&chain_mutex, "bay-1", "bay-4", NavAction::GoToTab(bay(4)), ACTOR, TS)
            .expect("mints");
        let _ = mint_breadcrumb_receipt(&chain_mutex, "bay-4", "bay-2", NavAction::GoToTab(bay(2)), ACTOR, TS)
            .expect("mints");
        assert_eq!(chain_mutex.lock().unwrap().len(), 2);
    }

    #[test]
    fn breadcrumb_receipt_has_the_nav_breadcrumb_action_pass_verdict_and_process_control_permission() {
        let chain_mutex = chain();
        let outcome =
            mint_breadcrumb_receipt(&chain_mutex, "bay-1", "bay-4", NavAction::GoToTab(bay(4)), ACTOR, TS)
                .expect("mints");
        let guard = chain_mutex.lock().unwrap();
        let receipt = &guard.receipts()[0];
        assert_eq!(receipt.action, NAV_BREADCRUMB_ACTION);
        assert_eq!(receipt.verdict, Verdict::Pass);
        assert_eq!(receipt.permission_class, ll_core::PermissionClass::ProcessControl);
        assert_eq!(receipt.id.as_str(), outcome);
    }

    #[test]
    fn breadcrumb_evidence_records_from_to_and_action() {
        let chain_mutex = chain();
        let _ = mint_breadcrumb_receipt(
            &chain_mutex,
            "bay-3",
            "bay-7",
            NavAction::MoveFocus(Direction::Left),
            ACTOR,
            TS,
        )
        .expect("mints");
        let guard = chain_mutex.lock().unwrap();
        let evidence = &guard.receipts()[0].evidence;
        assert!(evidence.iter().any(|e| e.kind == "from" && e.value == "bay-3"));
        assert!(evidence.iter().any(|e| e.kind == "to" && e.value == "bay-7"));
        assert!(evidence.iter().any(|e| e.kind == "action" && e.value == "move-focus:left"));
    }

    #[test]
    fn breadcrumb_rejects_blank_actor() {
        let err = mint_breadcrumb_receipt(&chain(), "a", "b", NavAction::GoToTab(bay(1)), "", TS).expect_err("fails");
        assert!(matches!(err, NavError::Receipt(_)));
    }

    #[test]
    fn breadcrumb_rejects_invalid_ts() {
        let err = mint_breadcrumb_receipt(&chain(), "a", "b", NavAction::GoToTab(bay(1)), ACTOR, "not-a-timestamp")
            .expect_err("fails");
        assert!(matches!(err, NavError::Receipt(_)));
    }

    #[test]
    fn a_failed_breadcrumb_does_not_grow_the_chain() {
        let chain_mutex = chain();
        let _ = mint_breadcrumb_receipt(&chain_mutex, "a", "b", NavAction::GoToTab(bay(1)), "", TS);
        assert_eq!(chain_mutex.lock().unwrap().len(), 0);
    }

    #[test]
    fn breadcrumb_receipt_ids_are_distinct_across_calls() {
        let chain_mutex = chain();
        let first = mint_breadcrumb_receipt(&chain_mutex, "a", "b", NavAction::GoToTab(bay(1)), ACTOR, TS)
            .expect("mints");
        let second = mint_breadcrumb_receipt(&chain_mutex, "b", "c", NavAction::GoToTab(bay(2)), ACTOR, TS)
            .expect("mints");
        assert_ne!(first, second);
    }

    #[test]
    fn breadcrumb_for_a_focus_slot_chord_action_still_mints_using_its_label() {
        let chain_mutex = chain();
        let _ = mint_breadcrumb_receipt(
            &chain_mutex,
            "bay-4",
            "bay-4.topright",
            NavAction::FocusSlotChord(Slot::TopRight),
            ACTOR,
            TS,
        )
        .expect("mints");
        let guard = chain_mutex.lock().unwrap();
        assert!(guard.receipts()[0].evidence.iter().any(|e| e.value == "focus-slot-chord:topright"));
    }

    // ── NavRequest builder ────────────────────────────────────────────────

    #[test]
    fn nav_request_new_defaults_to_non_dry_run_no_origin() {
        let request = NavRequest::new(NavAction::GoToTab(bay(1)), "from", "to", ACTOR, TS);
        assert!(!request.dry_run);
        assert_eq!(request.origin, None);
    }

    #[test]
    fn nav_request_with_origin_sets_the_jumplist_target() {
        let request = NavRequest::new(NavAction::GoToTab(bay(1)), "f", "t", ACTOR, TS).with_origin(bay(3));
        assert_eq!(request.origin, Some(bay(3)));
    }

    #[test]
    fn nav_request_as_dry_run_sets_the_flag() {
        let request = NavRequest::new(NavAction::GoToTab(bay(1)), "f", "t", ACTOR, TS).as_dry_run();
        assert!(request.dry_run);
    }

    // ── drill_and_record: the full orchestration ────────────────────────

    #[test]
    fn dry_run_never_invokes_the_runner_and_mints_no_receipt() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        let chain_mutex = chain();
        let request = NavRequest::new(NavAction::GoToTab(bay(4)), "a", "b", ACTOR, TS).as_dry_run();
        let outcome = drill_and_record(&substrate, &chain_mutex, None, &request).expect("dry run succeeds");
        assert!(!outcome.emitted);
        assert_eq!(outcome.receipt_id, None);
        assert!(runner.calls().is_empty());
        assert_eq!(chain_mutex.lock().unwrap().len(), 0);
    }

    #[test]
    fn non_dry_run_emittable_action_without_a_permit_is_refused() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        let chain_mutex = chain();
        let request = NavRequest::new(NavAction::GoToTab(bay(4)), "a", "b", ACTOR, TS);
        let err = drill_and_record(&substrate, &chain_mutex, None, &request).expect_err("permit required");
        assert_eq!(err, NavError::PermitRequired);
        assert!(runner.calls().is_empty());
        assert_eq!(chain_mutex.lock().unwrap().len(), 0, "a refused request must never fabricate a breadcrumb");
    }

    #[test]
    fn non_dry_run_emittable_action_with_a_permit_emits_and_records() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        let chain_mutex = chain();
        let request = NavRequest::new(NavAction::GoToTab(bay(4)), "bay-1", "bay-4", ACTOR, TS);
        let outcome = drill_and_record(&substrate, &chain_mutex, Some(permitted()), &request).expect("succeeds");
        assert!(outcome.emitted);
        assert!(outcome.receipt_id.is_some());
        assert_eq!(runner.calls().len(), 1);
        assert_eq!(chain_mutex.lock().unwrap().len(), 1);
    }

    #[test]
    fn non_dry_run_with_origin_emits_two_calls_via_action_then_return() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        let chain_mutex = chain();
        let request =
            NavRequest::new(NavAction::GoToTab(bay(5)), "bay-1", "bay-5", ACTOR, TS).with_origin(bay(1));
        let outcome = drill_and_record(&substrate, &chain_mutex, Some(permitted()), &request).expect("succeeds");
        assert!(outcome.emitted);
        assert_eq!(runner.calls().len(), 2);
    }

    #[test]
    fn non_emittable_action_never_calls_the_runner_but_still_records_when_not_dry_run() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        let chain_mutex = chain();
        let request =
            NavRequest::new(NavAction::FocusSlotChord(Slot::Glass), "bay-4", "bay-4.glass", ACTOR, TS);
        let outcome = drill_and_record(&substrate, &chain_mutex, None, &request).expect("no permit needed");
        assert!(!outcome.emitted);
        assert_eq!(outcome.chord_hint, Some("Alt+g g".to_string()));
        assert!(outcome.receipt_id.is_some());
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn non_emittable_dry_run_action_renders_the_hint_but_mints_nothing() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner.clone(), VALID_SESSION);
        let chain_mutex = chain();
        let request =
            NavRequest::new(NavAction::FocusSlotChord(Slot::Left), "a", "b", ACTOR, TS).as_dry_run();
        let outcome = drill_and_record(&substrate, &chain_mutex, None, &request).expect("succeeds");
        assert_eq!(outcome.chord_hint, Some("Alt+g l".to_string()));
        assert_eq!(outcome.receipt_id, None);
    }

    #[test]
    fn a_publish_failure_never_mints_a_receipt() {
        let substrate = ZellijActionSubstrate::new(FailingRunner, VALID_SESSION);
        let chain_mutex = chain();
        let request = NavRequest::new(NavAction::GoToTab(bay(4)), "a", "b", ACTOR, TS);
        let err = drill_and_record(&substrate, &chain_mutex, Some(permitted()), &request).expect_err("runner fails");
        assert!(matches!(err, NavError::Publish(_)));
        assert_eq!(chain_mutex.lock().unwrap().len(), 0);
    }

    #[test]
    fn an_invalid_session_failure_never_mints_a_receipt() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner, "stellar-bee");
        let chain_mutex = chain();
        let request = NavRequest::new(NavAction::GoToTab(bay(4)), "a", "b", ACTOR, TS);
        let err = drill_and_record(&substrate, &chain_mutex, Some(permitted()), &request).expect_err("refused");
        assert!(matches!(err, NavError::Publish(PublishError::InvalidSession(_))));
        assert_eq!(chain_mutex.lock().unwrap().len(), 0);
    }

    #[test]
    fn receipt_breadcrumb_evidence_matches_the_request_from_and_to() {
        let runner = RecordingRunner::default();
        let substrate = ZellijActionSubstrate::new(runner, VALID_SESSION);
        let chain_mutex = chain();
        let request = NavRequest::new(NavAction::MoveFocus(Direction::Right), "origin-pane", "right-pane", ACTOR, TS);
        let _ = drill_and_record(&substrate, &chain_mutex, Some(permitted()), &request).expect("succeeds");
        let guard = chain_mutex.lock().unwrap();
        let evidence = &guard.receipts()[0].evidence;
        assert!(evidence.iter().any(|e| e.kind == "from" && e.value == "origin-pane"));
        assert!(evidence.iter().any(|e| e.kind == "to" && e.value == "right-pane"));
    }

    #[test]
    fn drill_and_record_is_deterministic_across_two_independent_calls_with_equal_inputs() {
        let runner_a = RecordingRunner::default();
        let substrate_a = ZellijActionSubstrate::new(runner_a.clone(), VALID_SESSION);
        let chain_a = chain();
        let runner_b = RecordingRunner::default();
        let substrate_b = ZellijActionSubstrate::new(runner_b.clone(), VALID_SESSION);
        let chain_b = chain();

        let request = NavRequest::new(NavAction::GoToTab(bay(8)), "x", "y", ACTOR, TS);
        let outcome_a = drill_and_record(&substrate_a, &chain_a, Some(permitted()), &request).expect("succeeds");
        let outcome_b = drill_and_record(&substrate_b, &chain_b, Some(permitted()), &request).expect("succeeds");

        assert_eq!(outcome_a.emitted, outcome_b.emitted);
        assert_eq!(runner_a.calls(), runner_b.calls());
    }

    // ── NavError ─────────────────────────────────────────────────────────

    #[test]
    fn nav_error_display_messages_are_distinguishable_and_non_empty() {
        let publish = NavError::Publish(PublishError::Runner("boom".to_string()));
        let receipt = NavError::Receipt("bad".to_string());
        let permit = NavError::PermitRequired;
        assert!(!publish.to_string().is_empty());
        assert!(!receipt.to_string().is_empty());
        assert!(!permit.to_string().is_empty());
        assert_ne!(publish.to_string(), receipt.to_string());
        assert_ne!(receipt.to_string(), permit.to_string());
    }

    #[test]
    fn nav_error_from_publish_error_wraps_as_publish_variant() {
        let publish_err = PublishError::Runner("x".to_string());
        let nav_err: NavError = publish_err.into();
        assert!(matches!(nav_err, NavError::Publish(_)));
    }

    #[test]
    fn nav_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_err: &E) {}
        assert_error(&NavError::PermitRequired);
    }

    #[test]
    fn nav_error_is_cloneable_and_equatable() {
        let a = NavError::Receipt("x".to_string());
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- acquire_send_permit_from_authority (P6 HIGH residual paved-road) --

    #[test]
    fn acquire_send_permit_from_authority_grants_a_permit_for_a_fresh_hook_working_state() {
        let hook = HookEvent::new(AgentState::Working, 10, "Stop");
        let permit = acquire_send_permit_from_authority(Some(&hook), Some(10), 5, AgentState::Idle);
        assert!(permit.is_some());
    }

    #[test]
    fn acquire_send_permit_from_authority_refuses_a_manifest_only_snapshot_even_for_working() {
        // The real production actuation gate (unlike raw classification)
        // requires a live Hook attestation for EVERY state, including
        // `Working` -- a manifest-only snapshot (no hook at all) must never
        // grant a permit through this helper.
        let permit = acquire_send_permit_from_authority(None, Some(10), 5, AgentState::Working);
        assert!(permit.is_none());
    }

    #[test]
    fn acquire_send_permit_from_authority_refuses_a_blocked_snapshot_even_with_a_fresh_hook() {
        let hook = HookEvent::new(AgentState::Blocked, 10, "Notification");
        let permit = acquire_send_permit_from_authority(Some(&hook), Some(10), 5, AgentState::Idle);
        assert!(permit.is_none());
    }

    #[test]
    fn acquire_send_permit_from_authority_refuses_an_unknown_snapshot_even_with_a_fresh_hook() {
        let hook = HookEvent::new(AgentState::Unknown, 10, "Notification");
        let permit = acquire_send_permit_from_authority(Some(&hook), Some(10), 5, AgentState::Idle);
        assert!(permit.is_none());
    }

    #[test]
    fn acquire_send_permit_from_authority_falls_back_and_refuses_when_the_hook_is_stale() {
        let stale_hook = HookEvent::new(AgentState::Working, 0, "Stop");
        let permit = acquire_send_permit_from_authority(Some(&stale_hook), Some(1000), 5, AgentState::Idle);
        assert!(permit.is_none(), "a stale hook must fall back to the manifest, which never grants a permit");
    }

    #[test]
    fn acquire_send_permit_from_authority_matches_manual_resolve_then_acquire() {
        // Proves the helper is exactly `resolve` + `SendPermit::acquire`
        // composed over the caller's raw snapshot inputs -- never an
        // independent (and possibly divergent) re-implementation of either.
        let hook = HookEvent::new(AgentState::AwaitingInput, 10, "Notification");
        let decision = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        let expected = SendPermit::acquire(&decision).is_some();
        let actual = acquire_send_permit_from_authority(Some(&hook), Some(10), 5, AgentState::Idle).is_some();
        assert_eq!(actual, expected);
    }

    #[test]
    fn acquire_send_permit_from_authority_never_grants_more_than_a_hand_built_equivalent_decision() {
        // Defense-in-depth cross-check against this module's own
        // `refused_decision`/`permitted` fixtures: the helper's verdict for
        // the SAME logical snapshot must never diverge from -- and never be
        // more permissive than -- what `SendPermit::acquire` grants for the
        // equivalent hand-built `Decision` (mirroring
        // `ll-agent::authority::actuation`'s own
        // "never more permissive than classification" proof shape).
        let blocked = refused_decision();
        assert!(SendPermit::acquire(&blocked).is_none());
        let hook = HookEvent::new(blocked.state, 10, "Notification");
        let via_helper = acquire_send_permit_from_authority(Some(&hook), Some(10), 5, AgentState::Idle);
        assert!(via_helper.is_none());
    }

    // ── OBS Wave 4: observer-off/on equivalence (SPEC §17.3, OBS-P3-005) ──

    fn observed_taps() -> (ll_observe::P3Taps, ll_observe::BusReceiver) {
        let (tx, rx) = ll_observe::ObservationBus::bounded(64);
        let hub = ll_observe::ObservationHub::enabled(tx);
        (ll_observe::P3Taps::new(&hub).expect("static component names"), rx)
    }

    #[test]
    fn observed_permit_grant_matches_plain_and_emits_state_source_ok() {
        let hook = HookEvent::new(AgentState::Working, 10, "Stop");
        let plain = acquire_send_permit_from_authority(Some(&hook), Some(10), 5, AgentState::Idle);
        let (taps, rx) = observed_taps();
        let observed =
            acquire_send_permit_observed(Some(&hook), Some(10), 5, AgentState::Idle, Some(&taps));
        // Behavioural equivalence: observation never changes the verdict.
        assert_eq!(plain.is_some(), observed.is_some());
        assert!(observed.is_some());
        let records = rx.drain(4);
        assert_eq!(records.len(), 1, "exactly one classify record per call");
        assert_eq!(records[0].operation.as_str(), "agent.classify");
        assert_eq!(records[0].outcome, ll_observe::Outcome::Ok);
        assert!(records[0].fields.iter().any(|f| matches!(
            &f.1,
            ll_observe::ObservationField::Text(t) if t.as_str() == "working/hook"
        )));
    }

    #[test]
    fn observed_permit_refusal_matches_plain_and_emits_refused() {
        // Manifest-only snapshot: the actuation gate refuses even Working.
        let plain = acquire_send_permit_from_authority(None, Some(10), 5, AgentState::Working);
        let (taps, rx) = observed_taps();
        let observed = acquire_send_permit_observed(None, Some(10), 5, AgentState::Working, Some(&taps));
        assert_eq!(plain.is_some(), observed.is_some());
        assert!(observed.is_none());
        let records = rx.drain(4);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, ll_observe::Outcome::Refused);
        assert!(records[0].fields.iter().any(|f| matches!(
            &f.1,
            ll_observe::ObservationField::Text(t) if t.as_str() == "working/manifest"
        )));
    }

    #[test]
    fn unobserved_call_emits_nothing_and_still_refuses() {
        let (tx, rx) = ll_observe::ObservationBus::bounded(4);
        let _keep_alive = tx;
        let permit = acquire_send_permit_observed(None, Some(10), 5, AgentState::Blocked, None);
        assert!(permit.is_none());
        assert!(rx.drain(4).is_empty(), "no taps attached, no records");
    }
}
