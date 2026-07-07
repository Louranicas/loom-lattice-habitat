//! T4.4a's comms-ladder descent policy (`specs/COMMS_COORDINATION.md` §4,
//! GATE-LL-4 hermetic criterion #4).
//!
//! # T4.4a write lease
//!
//! This file is entirely T4.4a's to fill. The daemon owns ladder descent
//! (`ARCHITECTURE_CRATES.md` §2 boundary law 1); this module models the
//! decision function a daemon-owned scheduler calls: given a rung's
//! delivery outcome, decide whether to retry, descend to [`super::rung::
//! Rung::next`], or (at [`super::rung::Rung::FleetCtl`]) surface an
//! attention item. Acceptance (GATE-LL-4 hermetic criterion #4): a
//! KV-fallback dispatch must survive a daemon-kill drill — this crate's own
//! hermetic property test proves the descent function always reaches
//! [`super::rung::Rung::AtuinKv`] before giving up when rung 1 fails, and a
//! live-lane drill (out of this crate's hermetic scope) proves the durable
//! claim end to end against the real daemon binary.
//!
//! # Typed dispatch payloads, never raw text
//!
//! [`LadderRun`] wraps a [`crate::dispatch::command::DispatchCommand`] (the
//! same typed shape [`crate::dispatch::queue::DispatchQueue`]'s own rung-1
//! delivery already carries), never a bare `dispatch_id`/pane pair — the
//! "typed command (never raw text)" law
//! (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §3) governs the ladder's own
//! bookkeeping exactly as much as it governs rung-1 delivery itself.
//!
//! # Scope: a decision policy, not a live rung integration
//!
//! This module never dials `atuin kv`, PV2's UDS bus, or `fleet-ctl` — it is
//! the pure state machine a daemon-owned scheduler consults after each rung
//! attempt. [`KvMirror`] is this crate's own in-memory stand-in for the
//! durable atuin-KV mirror a live daemon would actually write to
//! (`GATE-LL-4` hermetic criterion #4's "KV dispatch survives daemon kill"
//! claim); wiring a real `atuin kv` write is a later, live-lane daemon task
//! explicitly out of this hermetic crate's scope, matching this crate's own
//! `dispatch`/`bridges` modules' composition boundary with `ll-daemon`.

use std::collections::HashMap;

use crate::dispatch::command::DispatchCommand;
use crate::ladder::rung::Rung;

/// This ladder's own per-rung retry policy: how many consecutive delivery
/// failures at one rung [`decide`] tolerates before descending to
/// [`Rung::next`]. `specs/COMMS_COORDINATION.md` §4 documents the rung
/// order and the KV-durability law, but not a specific per-rung retry
/// count — this is T4.4a's own descent-policy choice, a four-rung-scaled
/// analogue of the bridge breaker FSM's own conservative posture
/// ([`crate::bridges::breaker::FAILURE_THRESHOLD`]).
pub const MAX_RETRIES_PER_RUNG: u32 = 2;

/// The outcome of one delivery attempt at the ladder's current rung — the
/// daemon-owned scheduler's own input to [`decide`]. A pure two-state
/// signal (never a raw string or bare `bool`) so a caller cannot pass an
/// ambiguous "sort of failed" value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeliveryOutcome {
    /// The attempt at the current rung succeeded.
    Delivered,
    /// The attempt at the current rung failed.
    Failed,
}

impl DeliveryOutcome {
    /// Returns `true` only for [`Self::Delivered`].
    #[must_use]
    pub fn is_delivered(self) -> bool {
        matches!(self, Self::Delivered)
    }

    /// Returns `true` only for [`Self::Failed`].
    #[must_use]
    pub fn is_failed(self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// [`decide`]'s output: what the daemon-owned scheduler does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DescentAction {
    /// The dispatch was delivered; nothing further to decide.
    Delivered,
    /// Retry the same rung (fewer than [`MAX_RETRIES_PER_RUNG`] consecutive
    /// failures recorded there so far).
    RetrySameRung,
    /// Descend to the given next rung ([`MAX_RETRIES_PER_RUNG`] consecutive
    /// failures reached at the current rung, and a next rung exists).
    DescendTo(Rung),
    /// Every rung, including [`Rung::FleetCtl`], has been exhausted — the
    /// daemon must surface an attention item rather than keep retrying
    /// silently (see [`LadderRun::exhausted_attention_item`]).
    Exhausted,
}

impl DescentAction {
    /// Returns `true` only for [`Self::Delivered`].
    #[must_use]
    pub fn is_delivered(self) -> bool {
        matches!(self, Self::Delivered)
    }

    /// Returns `true` only for [`Self::Exhausted`].
    #[must_use]
    pub fn is_exhausted(self) -> bool {
        matches!(self, Self::Exhausted)
    }

    /// Returns the rung this action descends to, if it is
    /// [`Self::DescendTo`].
    #[must_use]
    pub fn descends_to(self) -> Option<Rung> {
        match self {
            Self::DescendTo(rung) => Some(rung),
            Self::Delivered | Self::RetrySameRung | Self::Exhausted => None,
        }
    }
}

/// The pure decision function a daemon-owned scheduler calls after every
/// rung-attempt outcome: given the rung it just tried, that attempt's
/// [`DeliveryOutcome`], and how many consecutive failures it has already
/// recorded at that rung, decide whether to retry, descend, or (once
/// [`Rung::FleetCtl`] itself has exhausted its retries) surface an
/// attention item.
#[must_use]
pub fn decide(current: Rung, outcome: DeliveryOutcome, failures_at_current_rung: u32) -> DescentAction {
    match outcome {
        DeliveryOutcome::Delivered => DescentAction::Delivered,
        DeliveryOutcome::Failed => {
            if failures_at_current_rung < MAX_RETRIES_PER_RUNG {
                DescentAction::RetrySameRung
            } else {
                match current.next() {
                    Some(next) => DescentAction::DescendTo(next),
                    None => DescentAction::Exhausted,
                }
            }
        }
    }
}

/// The attention item a daemon surfaces once a dispatch has exhausted every
/// rung of the comms ladder ([`Rung::FleetCtl`] itself also failed past
/// [`MAX_RETRIES_PER_RUNG`]). Built only by [`LadderRun::
/// exhausted_attention_item`], which never fabricates one for a run that
/// has not genuinely reached that terminal state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExhaustedAttentionItem {
    /// The exhausted dispatch's stable identifier.
    pub dispatch_id: String,
    /// The pane the exhausted dispatch targeted.
    pub pane_id: String,
    /// Every rung this run attempted, in descent order — equals
    /// [`Rung::ALL`] exactly whenever a run has genuinely exhausted every
    /// rung via repeated [`DeliveryOutcome::Failed`] outcomes alone.
    pub attempted_rungs: Vec<Rung>,
}

/// Errors [`LadderRun::mirror`] can return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DescentError {
    /// The given rung is not documented to survive a total daemon/service
    /// death ([`Rung::survives_daemon_kill`] returned `false`) — mirroring
    /// it here would fabricate a durability claim this crate never proved.
    #[error("rung {0} is not asserted to survive a daemon kill; refusing to mirror it")]
    RungNotDurable(Rung),
}

/// One durable KV-mirror record — the payload atuin KV would persist once a
/// dispatch's ladder run reaches a rung [`Rung::survives_daemon_kill`]
/// asserts durable. This crate never shells out to the real `atuin kv` CLI
/// (that live-lane wiring is the daemon's, out of this hermetic crate's
/// scope — see this module's own doc header); this type is the in-memory
/// model [`KvMirror`] and this crate's own hermetic tests reconstruct a
/// live daemon-kill drill against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvMirrorRecord {
    /// The mirrored dispatch's stable identifier (mirrors
    /// [`DispatchCommand::dispatch_id`]).
    pub dispatch_id: String,
    /// The full typed command mirrored — never a raw string.
    pub command: DispatchCommand,
    /// The rung this record was mirrored at.
    pub rung_at_mirror: Rung,
}

/// An in-memory stand-in for atuin KV's durable dispatch mirror — the
/// "survives daemon kill" half of GATE-LL-4 hermetic criterion #4. Keyed by
/// `dispatch_id`; a fresh insert replaces any prior record for the same
/// dispatch (the ladder only ever mirrors its own current rung, never a
/// history of every rung it passed through).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvMirror {
    records: HashMap<String, KvMirrorRecord>,
}

impl KvMirror {
    /// Builds an empty mirror.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts (or replaces) `record`, keyed by its own `dispatch_id`.
    pub fn insert(&mut self, record: KvMirrorRecord) {
        self.records.insert(record.dispatch_id.clone(), record);
    }

    /// Looks up a mirrored record by dispatch id.
    #[must_use]
    pub fn get(&self, dispatch_id: &str) -> Option<&KvMirrorRecord> {
        self.records.get(dispatch_id)
    }

    /// Returns `true` if a record for `dispatch_id` is currently mirrored.
    #[must_use]
    pub fn contains(&self, dispatch_id: &str) -> bool {
        self.records.contains_key(dispatch_id)
    }

    /// Returns the number of currently mirrored records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if no records are currently mirrored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// One dispatch's live journey down the comms ladder: the daemon-owned,
/// process-local tracker [`decide`]'s decisions drive. Wraps a typed
/// [`DispatchCommand`] (see this module's own "typed dispatch payloads"
/// doc section) rather than a bare id/pane pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LadderRun {
    command: DispatchCommand,
    current_rung: Rung,
    failures_at_current_rung: u32,
    history: Vec<Rung>,
    sealed: bool,
    exhausted: bool,
}

impl LadderRun {
    /// Starts a fresh ladder run for `command`, at [`Rung::ZellijPipe`] —
    /// the ladder's own top rung; every dispatch starts at the fastest one.
    #[must_use]
    pub fn new(command: DispatchCommand) -> Self {
        Self {
            command,
            current_rung: Rung::ZellijPipe,
            failures_at_current_rung: 0,
            history: vec![Rung::ZellijPipe],
            sealed: false,
            exhausted: false,
        }
    }

    /// Returns the dispatch id this run tracks.
    #[must_use]
    pub fn dispatch_id(&self) -> &str {
        &self.command.dispatch_id
    }

    /// Returns the typed command this run carries.
    #[must_use]
    pub fn command(&self) -> &DispatchCommand {
        &self.command
    }

    /// Returns the rung this run is currently attempting.
    #[must_use]
    pub fn current_rung(&self) -> Rung {
        self.current_rung
    }

    /// Returns the number of consecutive failures recorded at
    /// [`Self::current_rung`] so far.
    #[must_use]
    pub fn failures_at_current_rung(&self) -> u32 {
        self.failures_at_current_rung
    }

    /// Returns every rung this run has attempted, in descent order. Always
    /// a non-empty, strictly-ascending-by-ordinal prefix of [`Rung::ALL`]
    /// — the ladder never skips a rung.
    #[must_use]
    pub fn history(&self) -> &[Rung] {
        &self.history
    }

    /// Returns `true` once this run's dispatch has been delivered.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Returns `true` once this run has exhausted every rung, including
    /// [`Rung::FleetCtl`].
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Records one delivery attempt's outcome at [`Self::current_rung`],
    /// applying [`decide`] and advancing this run's state. A no-op that
    /// returns [`DescentAction::Delivered`] again if this run is already
    /// sealed (idempotent against a caller that mistakenly re-records a
    /// delivered dispatch).
    pub fn record(&mut self, outcome: DeliveryOutcome) -> DescentAction {
        if self.sealed {
            return DescentAction::Delivered;
        }
        let action = decide(self.current_rung, outcome, self.failures_at_current_rung);
        match action {
            DescentAction::Delivered => {
                self.sealed = true;
                self.failures_at_current_rung = 0;
            }
            DescentAction::RetrySameRung => {
                self.failures_at_current_rung = self.failures_at_current_rung.saturating_add(1);
            }
            DescentAction::DescendTo(next) => {
                self.current_rung = next;
                self.failures_at_current_rung = 0;
                self.history.push(next);
            }
            DescentAction::Exhausted => {
                self.exhausted = true;
            }
        }
        action
    }

    /// Builds the attention item a caller surfaces once this run has
    /// genuinely reached [`Self::is_exhausted`] — `None` for a run that is
    /// still retrying or descending (never fabricates one early).
    #[must_use]
    pub fn exhausted_attention_item(&self) -> Option<ExhaustedAttentionItem> {
        if self.exhausted {
            Some(ExhaustedAttentionItem {
                dispatch_id: self.command.dispatch_id.clone(),
                pane_id: self.command.pane_id.clone(),
                attempted_rungs: self.history.clone(),
            })
        } else {
            None
        }
    }

    /// Snapshots this run's durable KV-mirror record — the payload atuin KV
    /// would persist for the one rung documented to survive a total
    /// daemon/service death ([`Rung::AtuinKv`]).
    ///
    /// # Errors
    ///
    /// Returns [`DescentError::RungNotDurable`] if [`Self::current_rung`]
    /// does not [`Rung::survives_daemon_kill`] — this run has not reached
    /// the one rung this crate is prepared to assert survives a kill (or
    /// has moved past it, in a way this type never re-derives).
    pub fn mirror(&self) -> Result<KvMirrorRecord, DescentError> {
        if self.current_rung.survives_daemon_kill() {
            Ok(KvMirrorRecord {
                dispatch_id: self.command.dispatch_id.clone(),
                command: self.command.clone(),
                rung_at_mirror: self.current_rung,
            })
        } else {
            Err(DescentError::RungNotDurable(self.current_rung))
        }
    }

    /// Reconstructs a [`LadderRun`] purely from a durable [`KvMirrorRecord`]
    /// — what a restarted daemon does after a total-process kill destroyed
    /// every other in-memory ladder-run tracker (GATE-LL-4 hermetic
    /// criterion #4). The reconstructed run's [`Self::history`] is derived,
    /// never fabricated: because ladder descent is strictly sequential
    /// ([`Rung::next`]'s fixed chain), reaching `record.rung_at_mirror`
    /// proves every earlier rung in [`Rung::ALL`] order was already
    /// attempted.
    #[must_use]
    pub fn resume_from_mirror(record: &KvMirrorRecord) -> Self {
        let attempted = usize::from(record.rung_at_mirror.ordinal());
        let history = Rung::ALL[..attempted].to_vec();
        Self {
            command: record.command.clone(),
            current_rung: record.rung_at_mirror,
            failures_at_current_rung: 0,
            history,
            sealed: false,
            exhausted: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decide, DeliveryOutcome, DescentAction, DescentError, KvMirror, LadderRun, MAX_RETRIES_PER_RUNG,
    };
    use crate::blackboard::store::BlackboardStore;
    use crate::blackboard::schema::DispatchQueueRow;
    use crate::dispatch::command::DispatchCommand;
    use crate::ladder::rung::Rung;

    fn command(dispatch_id: &str) -> DispatchCommand {
        DispatchCommand::new(dispatch_id, "pane-1", "hello", 0)
    }

    // ---- DeliveryOutcome ----------------------------------------------------

    #[test]
    fn delivery_outcome_is_delivered_true_only_for_delivered() {
        assert!(DeliveryOutcome::Delivered.is_delivered());
        assert!(!DeliveryOutcome::Failed.is_delivered());
    }

    #[test]
    fn delivery_outcome_is_failed_true_only_for_failed() {
        assert!(DeliveryOutcome::Failed.is_failed());
        assert!(!DeliveryOutcome::Delivered.is_failed());
    }

    // ---- decide(): Delivered short-circuits regardless of rung/failures -----

    #[test]
    fn decide_delivered_outcome_always_returns_delivered() {
        for rung in Rung::ALL {
            for failures in [0, 1, 2, 5, 100] {
                assert_eq!(decide(rung, DeliveryOutcome::Delivered, failures), DescentAction::Delivered);
            }
        }
    }

    // ---- decide(): Failed, under the retry cap -------------------------------

    #[test]
    fn decide_failed_under_retry_cap_retries_the_same_rung() {
        for failures in 0..MAX_RETRIES_PER_RUNG {
            assert_eq!(
                decide(Rung::ZellijPipe, DeliveryOutcome::Failed, failures),
                DescentAction::RetrySameRung
            );
        }
    }

    // ---- decide(): Failed, at the retry cap ----------------------------------

    #[test]
    fn decide_failed_at_retry_cap_descends_from_zellij_pipe_to_atuin_kv() {
        assert_eq!(
            decide(Rung::ZellijPipe, DeliveryOutcome::Failed, MAX_RETRIES_PER_RUNG),
            DescentAction::DescendTo(Rung::AtuinKv)
        );
    }

    #[test]
    fn decide_failed_at_retry_cap_descends_from_atuin_kv_to_pv2_uds() {
        assert_eq!(
            decide(Rung::AtuinKv, DeliveryOutcome::Failed, MAX_RETRIES_PER_RUNG),
            DescentAction::DescendTo(Rung::Pv2Uds)
        );
    }

    #[test]
    fn decide_failed_at_retry_cap_descends_from_pv2_uds_to_fleet_ctl() {
        assert_eq!(
            decide(Rung::Pv2Uds, DeliveryOutcome::Failed, MAX_RETRIES_PER_RUNG),
            DescentAction::DescendTo(Rung::FleetCtl)
        );
    }

    #[test]
    fn decide_failed_at_retry_cap_on_fleet_ctl_exhausts() {
        assert_eq!(
            decide(Rung::FleetCtl, DeliveryOutcome::Failed, MAX_RETRIES_PER_RUNG),
            DescentAction::Exhausted
        );
    }

    #[test]
    fn decide_failed_well_past_the_retry_cap_still_descends_once_not_repeatedly() {
        // failures_at_current_rung far exceeding the cap must still yield
        // exactly one descent step, never skip further down the ladder.
        assert_eq!(
            decide(Rung::ZellijPipe, DeliveryOutcome::Failed, 999),
            DescentAction::DescendTo(Rung::AtuinKv)
        );
    }

    // ---- DescentAction helpers ------------------------------------------------

    #[test]
    fn descent_action_is_delivered_true_only_for_delivered() {
        assert!(DescentAction::Delivered.is_delivered());
        assert!(!DescentAction::RetrySameRung.is_delivered());
        assert!(!DescentAction::DescendTo(Rung::AtuinKv).is_delivered());
        assert!(!DescentAction::Exhausted.is_delivered());
    }

    #[test]
    fn descent_action_is_exhausted_true_only_for_exhausted() {
        assert!(DescentAction::Exhausted.is_exhausted());
        assert!(!DescentAction::Delivered.is_exhausted());
        assert!(!DescentAction::RetrySameRung.is_exhausted());
        assert!(!DescentAction::DescendTo(Rung::AtuinKv).is_exhausted());
    }

    #[test]
    fn descent_action_descends_to_returns_the_rung_only_for_descend_to() {
        assert_eq!(DescentAction::DescendTo(Rung::Pv2Uds).descends_to(), Some(Rung::Pv2Uds));
        assert_eq!(DescentAction::Delivered.descends_to(), None);
        assert_eq!(DescentAction::RetrySameRung.descends_to(), None);
        assert_eq!(DescentAction::Exhausted.descends_to(), None);
    }

    // ---- LadderRun::new --------------------------------------------------------

    #[test]
    fn new_run_starts_at_zellij_pipe() {
        let run = LadderRun::new(command("d1"));
        assert_eq!(run.current_rung(), Rung::ZellijPipe);
    }

    #[test]
    fn new_run_history_is_exactly_zellij_pipe() {
        let run = LadderRun::new(command("d1"));
        assert_eq!(run.history(), &[Rung::ZellijPipe]);
    }

    #[test]
    fn new_run_has_zero_failures_and_is_neither_sealed_nor_exhausted() {
        let run = LadderRun::new(command("d1"));
        assert_eq!(run.failures_at_current_rung(), 0);
        assert!(!run.is_sealed());
        assert!(!run.is_exhausted());
    }

    #[test]
    fn new_run_dispatch_id_and_command_match_the_input() {
        let run = LadderRun::new(command("d-42"));
        assert_eq!(run.dispatch_id(), "d-42");
        assert_eq!(run.command().dispatch_id, "d-42");
        assert_eq!(run.command().pane_id, "pane-1");
    }

    // ---- LadderRun::record(): retry / descend / deliver / exhaust ----------------

    #[test]
    fn record_failed_under_cap_increments_the_failure_counter_and_stays_on_rung() {
        let mut run = LadderRun::new(command("d1"));
        let action = run.record(DeliveryOutcome::Failed);
        assert_eq!(action, DescentAction::RetrySameRung);
        assert_eq!(run.current_rung(), Rung::ZellijPipe);
        assert_eq!(run.failures_at_current_rung(), 1);
    }

    #[test]
    fn record_failed_at_cap_descends_and_resets_the_failure_counter() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        let action = run.record(DeliveryOutcome::Failed);
        assert_eq!(action, DescentAction::DescendTo(Rung::AtuinKv));
        assert_eq!(run.current_rung(), Rung::AtuinKv);
        assert_eq!(run.failures_at_current_rung(), 0);
    }

    #[test]
    fn record_descend_pushes_the_new_rung_onto_history() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        assert_eq!(run.history(), &[Rung::ZellijPipe, Rung::AtuinKv]);
    }

    #[test]
    fn record_delivered_seals_the_run() {
        let mut run = LadderRun::new(command("d1"));
        let action = run.record(DeliveryOutcome::Delivered);
        assert_eq!(action, DescentAction::Delivered);
        assert!(run.is_sealed());
    }

    #[test]
    fn record_delivered_mid_descent_seals_regardless_of_current_rung() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        assert_eq!(run.current_rung(), Rung::AtuinKv);
        run.record(DeliveryOutcome::Delivered);
        assert!(run.is_sealed());
        assert_eq!(run.current_rung(), Rung::AtuinKv);
    }

    #[test]
    fn record_after_sealed_is_a_no_op_and_returns_delivered_again() {
        let mut run = LadderRun::new(command("d1"));
        run.record(DeliveryOutcome::Delivered);
        let history_before = run.history().to_vec();
        let action = run.record(DeliveryOutcome::Failed);
        assert_eq!(action, DescentAction::Delivered);
        assert_eq!(run.history(), history_before.as_slice());
        assert_eq!(run.failures_at_current_rung(), 0);
    }

    #[test]
    fn a_full_descent_to_fleet_ctl_then_exhaustion_visits_every_rung_in_order() {
        let mut run = LadderRun::new(command("d1"));
        let attempts_to_exhaust = (MAX_RETRIES_PER_RUNG as usize + 1) * 4;
        let mut last_action = DescentAction::RetrySameRung;
        for _ in 0..attempts_to_exhaust {
            last_action = run.record(DeliveryOutcome::Failed);
        }
        assert_eq!(last_action, DescentAction::Exhausted);
        assert!(run.is_exhausted());
        assert_eq!(run.history(), Rung::ALL.as_slice());
    }

    #[test]
    fn record_after_exhausted_stays_exhausted_and_does_not_grow_history_further() {
        let mut run = LadderRun::new(command("d1"));
        let attempts_to_exhaust = (MAX_RETRIES_PER_RUNG as usize + 1) * 4;
        for _ in 0..attempts_to_exhaust {
            run.record(DeliveryOutcome::Failed);
        }
        let history_before = run.history().to_vec();
        let action = run.record(DeliveryOutcome::Failed);
        assert_eq!(action, DescentAction::Exhausted);
        assert_eq!(run.history(), history_before.as_slice());
    }

    // ---- LadderRun::exhausted_attention_item ------------------------------------

    #[test]
    fn exhausted_attention_item_is_none_on_a_fresh_run() {
        let run = LadderRun::new(command("d1"));
        assert!(run.exhausted_attention_item().is_none());
    }

    #[test]
    fn exhausted_attention_item_is_none_while_merely_retrying_or_descending() {
        let mut run = LadderRun::new(command("d1"));
        run.record(DeliveryOutcome::Failed);
        assert!(run.exhausted_attention_item().is_none());
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        assert_eq!(run.current_rung(), Rung::AtuinKv);
        assert!(run.exhausted_attention_item().is_none());
    }

    #[test]
    fn exhausted_attention_item_is_some_once_genuinely_exhausted() {
        let mut run = LadderRun::new(command("d-exhaust"));
        let attempts_to_exhaust = (MAX_RETRIES_PER_RUNG as usize + 1) * 4;
        for _ in 0..attempts_to_exhaust {
            run.record(DeliveryOutcome::Failed);
        }
        let item = run.exhausted_attention_item().expect("run genuinely exhausted");
        assert_eq!(item.dispatch_id, "d-exhaust");
        assert_eq!(item.pane_id, "pane-1");
        assert_eq!(item.attempted_rungs, Rung::ALL.to_vec());
    }

    // ---- properties: descent never skips a rung, always reaches AtuinKv ---------

    #[test]
    fn history_is_always_a_strict_prefix_of_rung_all_across_many_failure_counts() {
        for num_failures in 0..40 {
            let mut run = LadderRun::new(command("d1"));
            for _ in 0..num_failures {
                run.record(DeliveryOutcome::Failed);
            }
            let expected_len = run.history().len();
            assert_eq!(run.history(), &Rung::ALL[..expected_len], "num_failures={num_failures}");
        }
    }

    #[test]
    fn descent_always_visits_atuin_kv_before_ever_becoming_exhausted() {
        for num_failures in 0..40 {
            let mut run = LadderRun::new(command("d1"));
            let mut became_exhausted = false;
            for _ in 0..num_failures {
                let action = run.record(DeliveryOutcome::Failed);
                if action.is_exhausted() {
                    became_exhausted = true;
                }
            }
            if became_exhausted {
                assert!(
                    run.history().contains(&Rung::AtuinKv),
                    "num_failures={num_failures} exhausted without ever visiting AtuinKv"
                );
            }
        }
    }

    #[test]
    fn current_rung_ordinal_never_exceeds_history_length() {
        for num_failures in 0..30 {
            let mut run = LadderRun::new(command("d1"));
            for _ in 0..num_failures {
                run.record(DeliveryOutcome::Failed);
            }
            assert_eq!(usize::from(run.current_rung().ordinal()), run.history().len());
        }
    }

    // ---- LadderRun::mirror() ----------------------------------------------------

    #[test]
    fn mirror_refuses_at_zellij_pipe() {
        let run = LadderRun::new(command("d1"));
        let err = run.mirror().expect_err("ZellijPipe does not survive a daemon kill");
        assert_eq!(err, DescentError::RungNotDurable(Rung::ZellijPipe));
    }

    #[test]
    fn mirror_succeeds_at_atuin_kv() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        assert_eq!(run.current_rung(), Rung::AtuinKv);
        let record = run.mirror().expect("AtuinKv survives a daemon kill");
        assert_eq!(record.dispatch_id, "d1");
        assert_eq!(record.rung_at_mirror, Rung::AtuinKv);
    }

    #[test]
    fn mirror_refuses_at_pv2_uds() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..(MAX_RETRIES_PER_RUNG as usize + 1) * 2 {
            run.record(DeliveryOutcome::Failed);
        }
        assert_eq!(run.current_rung(), Rung::Pv2Uds);
        let err = run.mirror().expect_err("Pv2Uds is not asserted durable");
        assert_eq!(err, DescentError::RungNotDurable(Rung::Pv2Uds));
    }

    #[test]
    fn mirror_refuses_at_fleet_ctl() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..(MAX_RETRIES_PER_RUNG as usize + 1) * 3 {
            run.record(DeliveryOutcome::Failed);
        }
        assert_eq!(run.current_rung(), Rung::FleetCtl);
        let err = run.mirror().expect_err("FleetCtl is not asserted durable");
        assert_eq!(err, DescentError::RungNotDurable(Rung::FleetCtl));
    }

    #[test]
    fn mirror_carries_the_full_typed_command_not_just_the_id() {
        let mut run = LadderRun::new(DispatchCommand::new("d1", "pane-9", "payload text", 7));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        let record = run.mirror().expect("AtuinKv survives a daemon kill");
        assert_eq!(record.command.pane_id, "pane-9");
        assert_eq!(record.command.payload, "payload text");
        assert_eq!(record.command.queued_at_ms, 7);
    }

    // ---- LadderRun::resume_from_mirror -------------------------------------------

    #[test]
    fn resume_from_mirror_restores_the_mirrored_rung_and_dispatch_id() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        let record = run.mirror().expect("valid");
        let resumed = LadderRun::resume_from_mirror(&record);
        assert_eq!(resumed.current_rung(), Rung::AtuinKv);
        assert_eq!(resumed.dispatch_id(), "d1");
    }

    #[test]
    fn resume_from_mirror_derives_history_as_every_rung_up_to_and_including_the_mirrored_one() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        let record = run.mirror().expect("valid");
        let resumed = LadderRun::resume_from_mirror(&record);
        assert_eq!(resumed.history(), &[Rung::ZellijPipe, Rung::AtuinKv]);
    }

    #[test]
    fn resume_from_mirror_starts_unsealed_and_unexhausted_with_zero_failures() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        let record = run.mirror().expect("valid");
        let resumed = LadderRun::resume_from_mirror(&record);
        assert!(!resumed.is_sealed());
        assert!(!resumed.is_exhausted());
        assert_eq!(resumed.failures_at_current_rung(), 0);
    }

    #[test]
    fn resume_from_mirror_can_continue_and_eventually_deliver() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        let record = run.mirror().expect("valid");
        let mut resumed = LadderRun::resume_from_mirror(&record);
        let action = resumed.record(DeliveryOutcome::Delivered);
        assert_eq!(action, DescentAction::Delivered);
        assert!(resumed.is_sealed());
    }

    // ---- KvMirror ----------------------------------------------------------------

    #[test]
    fn kv_mirror_starts_empty() {
        let mirror = KvMirror::new();
        assert!(mirror.is_empty());
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn kv_mirror_insert_then_get_round_trips() {
        let mut run = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run.record(DeliveryOutcome::Failed);
        }
        let record = run.mirror().expect("valid");
        let mut mirror = KvMirror::new();
        mirror.insert(record.clone());
        assert_eq!(mirror.get("d1"), Some(&record));
        assert!(mirror.contains("d1"));
        assert_eq!(mirror.len(), 1);
        assert!(!mirror.is_empty());
    }

    #[test]
    fn kv_mirror_get_on_an_unknown_dispatch_id_is_none() {
        let mirror = KvMirror::new();
        assert!(mirror.get("ghost").is_none());
        assert!(!mirror.contains("ghost"));
    }

    #[test]
    fn kv_mirror_insert_replaces_a_prior_record_for_the_same_dispatch_id() {
        let mut run1 = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run1.record(DeliveryOutcome::Failed);
        }
        let first = run1.mirror().expect("valid");

        let mut mirror = KvMirror::new();
        mirror.insert(first);

        let mut run2 = LadderRun::new(DispatchCommand::new("d1", "pane-2", "different", 99));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run2.record(DeliveryOutcome::Failed);
        }
        let second = run2.mirror().expect("valid");
        mirror.insert(second.clone());

        assert_eq!(mirror.len(), 1, "same dispatch_id must replace, not accumulate");
        assert_eq!(mirror.get("d1"), Some(&second));
    }

    #[test]
    fn kv_mirror_holds_multiple_independent_dispatches() {
        let mut mirror = KvMirror::new();
        for id in ["d1", "d2", "d3"] {
            let mut run = LadderRun::new(command(id));
            for _ in 0..=MAX_RETRIES_PER_RUNG {
                run.record(DeliveryOutcome::Failed);
            }
            mirror.insert(run.mirror().expect("valid"));
        }
        assert_eq!(mirror.len(), 3);
        for id in ["d1", "d2", "d3"] {
            assert!(mirror.contains(id));
        }
    }

    // ---- the hermetic daemon-kill drill (GATE-LL-4 hermetic criterion #4) --------

    #[test]
    fn kv_dispatch_survives_daemon_kill_and_resumes_from_the_mirrored_rung() {
        let store = BlackboardStore::new();
        let mut kv_mirror = KvMirror::new();

        // "Daemon alive" scope: drive dispatch "d1" down to AtuinKv, mirror
        // it into the durable KV stand-in, and record it in the blackboard's
        // own dispatch_queue table (also durable — T4.1's own store).
        {
            store.upsert_dispatch(DispatchQueueRow {
                dispatch_id: "d1".to_string(),
                task_id: None,
                seat_id: Some("pane-1".to_string()),
                sealed: false,
                queued_at: "2026-07-07T00:00:00Z".to_string(),
                pacing_ms: 150,
            });
            let mut run = LadderRun::new(command("d1"));
            for _ in 0..=MAX_RETRIES_PER_RUNG {
                run.record(DeliveryOutcome::Failed);
            }
            assert_eq!(run.current_rung(), Rung::AtuinKv);
            let mirror_record = run.mirror().expect("AtuinKv survives a daemon kill");
            kv_mirror.insert(mirror_record);
            // `run` — the daemon's own in-memory ladder-run tracker — is
            // dropped here, simulating the daemon process dying mid-flight.
        }

        // "Daemon killed": the transient LadderRun is gone. Only the two
        // durable halves survive: `store`'s dispatch_queue table and
        // `kv_mirror` (the atuin-KV stand-in).
        let row = store.get_dispatch("d1").expect("dispatch_queue row survives a daemon kill");
        assert!(!row.sealed, "an in-flight dispatch must not appear falsely sealed after a kill");
        let mirrored = kv_mirror.get("d1").expect("the KV mirror record survives a daemon kill");
        assert_eq!(mirrored.rung_at_mirror, Rung::AtuinKv);

        // "Daemon restart": reconstruct a fresh LadderRun purely from what
        // survived, then prove it can still make forward progress.
        let mut resumed = LadderRun::resume_from_mirror(mirrored);
        assert_eq!(resumed.current_rung(), Rung::AtuinKv);
        assert_eq!(resumed.dispatch_id(), "d1");
        assert!(!resumed.is_sealed());
        assert_eq!(resumed.history(), &[Rung::ZellijPipe, Rung::AtuinKv]);

        let action = resumed.record(DeliveryOutcome::Delivered);
        assert_eq!(action, DescentAction::Delivered);
        store.upsert_dispatch(DispatchQueueRow {
            dispatch_id: "d1".to_string(),
            task_id: None,
            seat_id: Some("pane-1".to_string()),
            sealed: true,
            queued_at: "2026-07-07T00:00:00Z".to_string(),
            pacing_ms: 150,
        });
        let sealed_row = store.get_dispatch("d1").expect("row still present");
        assert!(sealed_row.sealed, "a resumed run that delivers must eventually seal its durable row");
    }

    #[test]
    fn kv_dispatch_survives_daemon_kill_for_multiple_independent_dispatches() {
        let store = BlackboardStore::new();
        let mut kv_mirror = KvMirror::new();

        for id in ["a1", "a2"] {
            store.upsert_dispatch(DispatchQueueRow {
                dispatch_id: id.to_string(),
                task_id: None,
                seat_id: Some("pane-1".to_string()),
                sealed: false,
                queued_at: "2026-07-07T00:00:00Z".to_string(),
                pacing_ms: 150,
            });
            let mut run = LadderRun::new(command(id));
            for _ in 0..=MAX_RETRIES_PER_RUNG {
                run.record(DeliveryOutcome::Failed);
            }
            kv_mirror.insert(run.mirror().expect("valid"));
        }

        for id in ["a1", "a2"] {
            let row = store.get_dispatch(id).expect("row survives");
            assert!(!row.sealed);
            let mirrored = kv_mirror.get(id).expect("mirror survives");
            let resumed = LadderRun::resume_from_mirror(mirrored);
            assert_eq!(resumed.dispatch_id(), id);
            assert_eq!(resumed.current_rung(), Rung::AtuinKv);
        }
    }

    // ---- Debug/Clone/Eq scaffolding ----------------------------------------------

    #[test]
    fn ladder_run_is_clone_and_debug() {
        let run = LadderRun::new(command("d1"));
        let cloned = run.clone();
        assert_eq!(run, cloned);
        assert!(!format!("{run:?}").is_empty());
    }

    #[test]
    fn kv_mirror_record_equality_is_structural() {
        let mut run_a = LadderRun::new(command("d1"));
        let mut run_b = LadderRun::new(command("d1"));
        for _ in 0..=MAX_RETRIES_PER_RUNG {
            run_a.record(DeliveryOutcome::Failed);
            run_b.record(DeliveryOutcome::Failed);
        }
        assert_eq!(run_a.mirror().expect("valid"), run_b.mirror().expect("valid"));
    }

    #[test]
    fn descent_error_display_names_the_offending_rung() {
        let err = DescentError::RungNotDurable(Rung::ZellijPipe);
        assert!(err.to_string().contains("zellij_pipe"));
    }
}
