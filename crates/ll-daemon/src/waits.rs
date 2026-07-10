//! Event-driven waits (T3.5): a server-side blocking wait over a shared
//! [`Condvar`]/[`Mutex`] pair — never a busy-poll loop.
//!
//! # Why a blocking wait is safe here
//!
//! `runtime.rs`'s accept loop spawns one worker thread per connection,
//! sharing a single `Arc<ApiState>` (and therefore a single
//! [`WaitLedger`]) across all of them. A `wait.pane`/`wait.output` call
//! blocking inside [`WaitLedger::wait_until`] therefore only ever parks
//! *that connection's own worker thread* — it never blocks the accept loop,
//! the probe loop, or any other connection's dispatch. This is what makes a
//! genuinely blocking, event-driven wait feasible without starving the rest
//! of the daemon.
//!
//! # Timeout is a receipted outcome, not a swallowed error
//!
//! A wait that never sees its predicate become true before `deadline`
//! elapses is not an error: it is an honest, evidenced fact about the
//! world at that moment. [`WaitLedger::wait_until`] therefore mints a
//! `"wait.timeout"` receipt with [`Verdict::Partial`] on that path — the
//! same way it mints a `"wait.satisfied"` receipt with [`Verdict::Pass`]
//! when the predicate is (or becomes) true — rather than ever returning a
//! bare error that a caller could mistake for "the wait itself failed".

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Instant;

use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use serde_json::Value;

use crate::hub::TopicHub;

/// The `lattice://` topic [`WaitPredicate::PaneState`] is checked against:
/// per-seat rows carrying at least `{"pane_id": ..., "state": ...}`
/// (mirrors `ll_daemon::api`'s private `PANE_TOPIC` constant — restated here
/// rather than imported, the same "restate, don't cross-import a single
/// string literal" convention `ll_cli::client::SOCKET_FILE_NAME` already
/// establishes for `ll_daemon::socket::SOCKET_FILE_NAME`).
pub const PANE_STATE_TOPIC: &str = "lattice://fleet/seats";

/// The `lattice://` topic [`WaitPredicate::Output`] is checked against:
/// per-seat "last meaningful output line" rows carrying at least
/// `{"pane_id": ..., "line": ...}`.
pub const OUTPUT_DIGEST_TOPIC: &str = "lattice://fleet/outputs_digest";

/// The receipted action minted when a wait's predicate is satisfied
/// (immediately, or after being woken by [`WaitLedger::notify`]).
const WAIT_SATISFIED_ACTION: &str = "wait.satisfied";

/// The receipted action minted when a wait's deadline elapses before its
/// predicate is ever satisfied.
const WAIT_TIMEOUT_ACTION: &str = "wait.timeout";

/// A prefix [`WaitLedger::wait_until`] uses for `receipt_id` on the (rare,
/// caller-input-driven) path where minting the receipt itself fails — e.g.
/// `ts` is not a well-formed RFC 3339 timestamp, or `actor` is blank. This
/// keeps [`WaitLedger::wait_until`] total (it never panics) while still
/// being honest that no receipt was actually appended to the chain, rather
/// than silently fabricating a `receipt_id` that looks real.
const MINT_FAILED_PREFIX: &str = "wait-mint-failed:";

/// A condition a [`WaitLedger::wait_until`] call blocks on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitPredicate {
    /// Wait for the pane/seat identified by `pane_id` to report the wire
    /// state `until` on [`PANE_STATE_TOPIC`].
    PaneState {
        /// The pane/seat identifier to check.
        pane_id: String,
        /// The target wire state string (e.g. `"working"`, `"idle"`).
        until: String,
    },
    /// Wait for the pane identified by `pane_id`'s latest captured output
    /// line (on [`OUTPUT_DIGEST_TOPIC`]) to contain the substring
    /// `contains`.
    Output {
        /// The pane identifier to check.
        pane_id: String,
        /// The substring the pane's latest output line must contain.
        contains: String,
    },
}

impl WaitPredicate {
    /// Returns this predicate's kind as a stable, machine-readable string
    /// (`"pane_state"`/`"output"`) — recorded as receipt evidence.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            WaitPredicate::PaneState { .. } => "pane_state",
            WaitPredicate::Output { .. } => "output",
        }
    }

    /// Returns the pane/seat identifier this predicate checks, regardless
    /// of variant.
    #[must_use]
    pub fn pane_id(&self) -> &str {
        match self {
            WaitPredicate::PaneState { pane_id, .. } | WaitPredicate::Output { pane_id, .. } => pane_id,
        }
    }

    /// Returns this predicate's target value (`until` for
    /// [`WaitPredicate::PaneState`], `contains` for [`WaitPredicate::Output`]).
    #[must_use]
    pub fn target(&self) -> &str {
        match self {
            WaitPredicate::PaneState { until, .. } => until,
            WaitPredicate::Output { contains, .. } => contains,
        }
    }

    /// Builds the receipt evidence rows describing this predicate.
    fn evidence(&self) -> Vec<Evidence> {
        vec![
            Evidence::new("predicate_kind", self.kind()),
            Evidence::new("pane_id", self.pane_id()),
            Evidence::new("target", self.target()),
        ]
    }
}

/// The outcome of one [`WaitLedger::wait_until`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitOutcome {
    /// `true` if the predicate was observed true (immediately, or after
    /// being woken by a [`WaitLedger::notify`] before the deadline).
    pub reached: bool,
    /// `true` if the deadline elapsed before the predicate was ever
    /// observed true. Mutually exclusive with `reached`.
    pub timed_out: bool,
    /// The identifier of the `"wait.satisfied"`/`"wait.timeout"` receipt
    /// minted for this call, or a [`MINT_FAILED_PREFIX`]-prefixed
    /// diagnostic string on the (input-driven) path where minting itself
    /// failed.
    pub receipt_id: String,
}

impl WaitOutcome {
    /// Returns the receipt-mint failure reason, if no receipt was appended.
    #[must_use]
    pub fn receipt_mint_failure(&self) -> Option<&str> {
        self.receipt_id.strip_prefix(MINT_FAILED_PREFIX)
    }
}

/// Per-ledger bookkeeping behind [`WaitLedger`]'s [`Mutex`]: a generation
/// counter bumped by every [`WaitLedger::notify`] call, giving tests (and
/// future diagnostics) an observable proof that a notify genuinely occurred.
#[derive(Debug, Default)]
struct WaitState {
    generation: u64,
}

/// The event-driven wait ledger: a [`Condvar`]/[`Mutex`] pair one or more
/// connection worker threads block on via [`WaitLedger::wait_until`] until
/// either their predicate becomes true or their individual deadline
/// elapses. [`WaitLedger::notify`] wakes every currently blocked waiter to
/// re-check its own predicate — never a fixed-cadence poll loop.
#[derive(Debug, Default)]
pub struct WaitLedger {
    inner: Mutex<WaitState>,
    cv: Condvar,
    /// OBS Wave 4 (`OBS-P3-001`): optional wait-lifecycle observation.
    /// `None` (the default) is the production no-op; behavior is proven
    /// byte-identical by the off/on equivalence tests below.
    observation: Option<ll_observe::P3Taps>,
}

impl WaitLedger {
    /// Builds a fresh ledger with no waiters and generation `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// OBS Wave 4: attaches the P3 observation facade. Observation failure
    /// can never affect a wait: emits are non-blocking and their outcomes
    /// are discarded here by design (`OBS-ARCH-001`/`002`).
    #[must_use]
    pub fn with_observation(mut self, taps: ll_observe::P3Taps) -> Self {
        self.observation = Some(taps);
        self
    }

    /// OBS Wave 4 helper: emits one wait-lifecycle event when observation
    /// is attached; a plain branch otherwise.
    fn observe_wait(&self, event: &'static str, outcome: ll_observe::Outcome, duration_nanos: Option<u64>) {
        if let Some(obs) = &self.observation {
            let _ = obs.wait_event(event, outcome, duration_nanos);
        }
    }

    /// Returns the current notify generation (bumped once per
    /// [`WaitLedger::notify`] call) — exposed for tests/diagnostics, not
    /// part of the wire protocol.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).generation
    }

    /// Blocks the calling thread until `pred` is observed true against
    /// `hub`'s latest frames, or `deadline` elapses, whichever comes first —
    /// then mints the corresponding receipt into `chain` and returns the
    /// outcome.
    ///
    /// Event-driven, never a busy-poll: if `pred` is not already satisfied,
    /// this parks on an internal [`Condvar`] via `wait_timeout`, waking only
    /// when [`WaitLedger::notify`] is called (from any thread sharing this
    /// ledger) or when the remaining time to `deadline` elapses. Every wake
    /// re-checks `pred` against `hub`'s current state before either
    /// returning or waiting again for the (now-shorter) remaining duration.
    #[must_use]
    pub fn wait_until(
        &self,
        hub: &TopicHub,
        pred: &WaitPredicate,
        deadline: Instant,
        chain: &Mutex<ReceiptChain>,
        actor: &str,
        ts: &str,
    ) -> WaitOutcome {
        // OBS Wave 4: registration + monotonic wait duration. Every emit
        // happens OUTSIDE the ledger lock (registration before it is taken,
        // outcomes after the relevant drop) and is discarded by design.
        let wait_started = Instant::now();
        self.observe_wait(
            ll_observe::bands::p3_event::WAIT_REGISTERED,
            ll_observe::Outcome::Ok,
            None,
        );
        let elapsed = |started: Instant| {
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
        };
        if predicate_satisfied(hub, pred) {
            self.observe_wait(
                ll_observe::bands::p3_event::WAIT_SATISFIED,
                ll_observe::Outcome::Ok,
                Some(elapsed(wait_started)),
            );
            return Self::mint_outcome(pred, chain, actor, ts, true);
        }
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            // LLBUG-005 (lost-wakeup close): re-check the predicate UNDER the
            // ledger lock at the TOP of every iteration -- including before
            // the FIRST `wait_timeout`. The lock-free check above races the
            // publisher: `api::publish_and_notify` writes the hub state (making
            // the predicate true) and only THEN calls `notify()`, which bumps
            // `generation` + `notify_all` while holding THIS lock. If that
            // publish+notify lands in the window between the lock-free check
            // and this point, the old code went straight into `wait_timeout`
            // and blocked for the full `deadline` on a notification that had
            // already fired. Checking here, under the same lock `notify()`
            // serializes on, observes the now-satisfied predicate and returns
            // at once: `notify()` cannot have run between this check and the
            // `wait_timeout` below (it needs the lock we hold), and any
            // notify that ran before we took the lock is reflected in the hub
            // state this check reads.
            if predicate_satisfied(hub, pred) {
                drop(guard);
                self.observe_wait(
                    ll_observe::bands::p3_event::WAIT_SATISFIED,
                    ll_observe::Outcome::Ok,
                    Some(elapsed(wait_started)),
                );
                return Self::mint_outcome(pred, chain, actor, ts, true);
            }
            let now = Instant::now();
            if now >= deadline {
                drop(guard);
                self.observe_wait(
                    ll_observe::bands::p3_event::WAIT_TIMEOUT,
                    ll_observe::Outcome::Timeout,
                    Some(elapsed(wait_started)),
                );
                return Self::mint_outcome(pred, chain, actor, ts, false);
            }
            let remaining = deadline - now;
            let (next_guard, _wait_result) =
                self.cv.wait_timeout(guard, remaining).unwrap_or_else(PoisonError::into_inner);
            guard = next_guard;
            // Woken by `notify()`, a spurious wakeup, or the timeout elapsing:
            // loop back so the top-of-loop predicate re-check (above) decides
            // whether to return satisfied, time out, or wait the (now-shorter)
            // remaining duration again.
        }
    }

    /// Wakes every thread currently blocked in [`WaitLedger::wait_until`] on
    /// this ledger so each re-checks its own predicate. Safe (a no-op, not
    /// an error) to call when no thread is currently waiting.
    pub fn notify(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.generation = guard.generation.wrapping_add(1);
        drop(guard);
        self.cv.notify_all();
    }

    /// Mints the `"wait.satisfied"`/`"wait.timeout"` receipt for one
    /// [`Self::wait_until`] call and builds the resulting [`WaitOutcome`].
    /// An associated function (not a method): it never touches `self`, only
    /// the (separate) receipt chain lock.
    fn mint_outcome(pred: &WaitPredicate, chain: &Mutex<ReceiptChain>, actor: &str, ts: &str, satisfied: bool) -> WaitOutcome {
        let (action, verdict): (&'static str, Verdict) = if satisfied {
            (WAIT_SATISFIED_ACTION, Verdict::Pass)
        } else {
            (WAIT_TIMEOUT_ACTION, Verdict::Partial)
        };
        let mut chain_guard = chain.lock().unwrap_or_else(PoisonError::into_inner);
        let receipt_id = mint_receipt(&mut chain_guard, actor, ts, action, verdict, pred.evidence())
            .unwrap_or_else(|reason| format!("{MINT_FAILED_PREFIX}{reason}"));
        WaitOutcome {
            reached: satisfied,
            timed_out: !satisfied,
            receipt_id,
        }
    }
}

/// Reads `topic`'s latest frame off `hub` and, if its payload is a JSON
/// array, returns a clone of that array's rows. `None` if the topic has
/// never been published to, or its payload is not an array.
fn topic_rows(hub: &TopicHub, topic: &str) -> Option<Vec<Value>> {
    hub.latest(topic)?.payload.as_array().cloned()
}

/// Checks `pred` against `hub`'s current best-known state.
fn predicate_satisfied(hub: &TopicHub, pred: &WaitPredicate) -> bool {
    match pred {
        WaitPredicate::PaneState { pane_id, until } => topic_rows(hub, PANE_STATE_TOPIC).is_some_and(|rows| {
            rows.iter().any(|row| {
                row.get("pane_id").and_then(Value::as_str) == Some(pane_id.as_str())
                    && row.get("state").and_then(Value::as_str) == Some(until.as_str())
            })
        }),
        WaitPredicate::Output { pane_id, contains } => topic_rows(hub, OUTPUT_DIGEST_TOPIC).is_some_and(|rows| {
            rows.iter().any(|row| {
                row.get("pane_id").and_then(Value::as_str) == Some(pane_id.as_str())
                    && row
                        .get("line")
                        .and_then(Value::as_str)
                        .is_some_and(|line| line.contains(contains.as_str()))
            })
        }),
    }
}

/// Mints and appends one receipt into `chain`, returning its freshly
/// assigned identifier as a plain `String` (this module's callers report
/// failures via a diagnostic-prefixed `receipt_id` rather than propagating
/// a `Result`, since [`WaitLedger::wait_until`]'s signature is fixed by the
/// wire-facing contract it serves — see [`MINT_FAILED_PREFIX`]).
fn mint_receipt(
    chain: &mut ReceiptChain,
    actor: &str,
    ts: &str,
    action: &'static str,
    verdict: Verdict,
    evidence: Vec<Evidence>,
) -> Result<String, String> {
    if chain.len() >= crate::MAX_RUNTIME_RECEIPTS {
        return Err("runtime receipt capacity reached".to_string());
    }
    let receipt_id = ReceiptId::new(format!("wait-{:04}", chain.len())).map_err(|err| err.to_string())?;
    let id_text = receipt_id.as_str().to_string();
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts.to_string(),
        actor.to_string(),
        action,
        PermissionClass::Read,
        verdict,
        evidence,
    )
    .map_err(|err| err.to_string())?;
    chain.append(receipt).map_err(|err| err.to_string())?;
    Ok(id_text)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use ll_core::{ReceiptChain, Verdict};
    use serde_json::json;

    use super::{WaitLedger, WaitPredicate, MINT_FAILED_PREFIX};
    use crate::hub::TopicHub;
    use crate::topics::FrameState;

    const CHECKPOINT_INTERVAL: usize = 1_000;

    fn chain() -> Mutex<ReceiptChain> {
        Mutex::new(ReceiptChain::new(CHECKPOINT_INTERVAL).expect("valid interval"))
    }

    fn pane_state_pred(pane_id: &str, until: &str) -> WaitPredicate {
        WaitPredicate::PaneState {
            pane_id: pane_id.to_string(),
            until: until.to_string(),
        }
    }

    fn output_pred(pane_id: &str, contains: &str) -> WaitPredicate {
        WaitPredicate::Output {
            pane_id: pane_id.to_string(),
            contains: contains.to_string(),
        }
    }

    fn publish_pane_rows(hub: &TopicHub, rows: serde_json::Value) {
        hub.publish(super::PANE_STATE_TOPIC, FrameState::Live, rows)
            .expect("fleet/seats is a valid, active topic");
    }

    fn publish_output_rows(hub: &TopicHub, rows: serde_json::Value) {
        hub.publish(super::OUTPUT_DIGEST_TOPIC, FrameState::Live, rows)
            .expect("fleet/outputs_digest is a valid, active topic");
    }

    // ---- WaitPredicate accessors -----------------------------------------

    #[test]
    fn pane_state_predicate_reports_its_kind_pane_id_and_target() {
        let pred = pane_state_pred("pane-1", "working");
        assert_eq!(pred.kind(), "pane_state");
        assert_eq!(pred.pane_id(), "pane-1");
        assert_eq!(pred.target(), "working");
    }

    #[test]
    fn output_predicate_reports_its_kind_pane_id_and_target() {
        let pred = output_pred("pane-2", "done");
        assert_eq!(pred.kind(), "output");
        assert_eq!(pred.pane_id(), "pane-2");
        assert_eq!(pred.target(), "done");
    }

    #[test]
    fn wait_predicate_is_cloneable_and_structurally_comparable() {
        let a = pane_state_pred("pane-1", "working");
        let b = a.clone();
        assert_eq!(a, b);
        assert_ne!(a, pane_state_pred("pane-1", "idle"));
    }

    // ---- already-satisfied path -------------------------------------------

    #[test]
    fn already_satisfied_pane_state_returns_reached_without_blocking() {
        let hub = TopicHub::new();
        publish_pane_rows(&hub, json!([{"pane_id": "pane-1", "state": "working"}]));
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-1", "working"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.reached);
        assert!(!outcome.timed_out);
    }

    #[test]
    fn already_satisfied_mints_a_wait_satisfied_receipt_with_pass_verdict() {
        let hub = TopicHub::new();
        publish_pane_rows(&hub, json!([{"pane_id": "pane-1", "state": "working"}]));
        let ledger = WaitLedger::new();
        let chain_mutex = chain();
        let deadline = Instant::now() + Duration::from_secs(30);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-1", "working"), deadline, &chain_mutex, "tester", "2026-07-06T00:00:00Z");
        let guard = chain_mutex.lock().expect("lock");
        assert_eq!(guard.len(), 1);
        let receipt = &guard.receipts()[0];
        assert_eq!(receipt.action, "wait.satisfied");
        assert_eq!(receipt.verdict, Verdict::Pass);
        assert_eq!(receipt.id.as_str(), outcome.receipt_id);
    }

    #[test]
    fn already_satisfied_output_predicate_returns_reached() {
        let hub = TopicHub::new();
        publish_output_rows(&hub, json!([{"pane_id": "pane-3", "line": "build finished ok"}]));
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        let outcome = ledger.wait_until(&hub, &output_pred("pane-3", "finished"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.reached);
    }

    #[test]
    fn receipt_actor_and_ts_are_recorded_verbatim_on_the_minted_receipt() {
        let hub = TopicHub::new();
        publish_pane_rows(&hub, json!([{"pane_id": "pane-1", "state": "working"}]));
        let ledger = WaitLedger::new();
        let chain_mutex = chain();
        let deadline = Instant::now() + Duration::from_secs(30);
        let _ = ledger.wait_until(&hub, &pane_state_pred("pane-1", "working"), deadline, &chain_mutex, "some-actor", "2026-07-06T01:02:03Z");
        let guard = chain_mutex.lock().expect("lock");
        assert_eq!(guard.receipts()[0].actor, "some-actor");
        assert_eq!(guard.receipts()[0].ts, "2026-07-06T01:02:03Z");
    }

    #[test]
    fn receipt_evidence_includes_predicate_kind_pane_id_and_target() {
        let hub = TopicHub::new();
        publish_pane_rows(&hub, json!([{"pane_id": "pane-7", "state": "seated"}]));
        let ledger = WaitLedger::new();
        let chain_mutex = chain();
        let deadline = Instant::now() + Duration::from_secs(30);
        let _ = ledger.wait_until(&hub, &pane_state_pred("pane-7", "seated"), deadline, &chain_mutex, "tester", "2026-07-06T00:00:00Z");
        let guard = chain_mutex.lock().expect("lock");
        let evidence = &guard.receipts()[0].evidence;
        assert!(evidence.iter().any(|e| e.kind == "predicate_kind" && e.value == "pane_state"));
        assert!(evidence.iter().any(|e| e.kind == "pane_id" && e.value == "pane-7"));
        assert!(evidence.iter().any(|e| e.kind == "target" && e.value == "seated"));
    }

    // ---- timeout path (receipted, not a swallowed error) ------------------

    #[test]
    fn a_deadline_already_in_the_past_with_an_unsatisfied_predicate_times_out_immediately() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let deadline = Instant::now().checked_sub(Duration::from_millis(10)).unwrap();
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);
        assert!(!outcome.reached);
    }

    #[test]
    fn timeout_mints_a_wait_timeout_receipt_with_partial_verdict() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let chain_mutex = chain();
        let deadline = Instant::now() + Duration::from_millis(30);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain_mutex, "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);
        let guard = chain_mutex.lock().expect("lock");
        assert_eq!(guard.len(), 1);
        assert_eq!(guard.receipts()[0].action, "wait.timeout");
        assert_eq!(guard.receipts()[0].verdict, Verdict::Partial);
        assert_eq!(guard.receipts()[0].id.as_str(), outcome.receipt_id);
    }

    #[test]
    fn timeout_is_never_reported_as_reached_and_never_both() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_millis(20);
        let outcome = ledger.wait_until(&hub, &output_pred("pane-x", "done"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(!outcome.reached);
        assert!(outcome.timed_out);
        assert!(outcome.reached != outcome.timed_out);
    }

    #[test]
    fn chain_length_grows_by_exactly_one_receipt_per_wait_call() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let chain_mutex = chain();
        for _ in 0..3 {
            let deadline = Instant::now() + Duration::from_millis(10);
            let _ = ledger.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain_mutex, "tester", "2026-07-06T00:00:00Z");
        }
        assert_eq!(chain_mutex.lock().expect("lock").len(), 3);
    }

    #[test]
    fn successive_timeout_receipt_ids_are_distinct() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let chain_mutex = chain();
        let deadline = Instant::now() + Duration::from_millis(10);
        let first = ledger.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain_mutex, "tester", "2026-07-06T00:00:00Z");
        let deadline = Instant::now() + Duration::from_millis(10);
        let second = ledger.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain_mutex, "tester", "2026-07-06T00:00:00Z");
        assert_ne!(first.receipt_id, second.receipt_id);
    }

    #[test]
    fn wait_elapsed_time_is_close_to_the_configured_deadline_when_never_satisfied() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(80);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        let elapsed = started.elapsed();
        assert!(outcome.timed_out);
        assert!(elapsed >= Duration::from_millis(70), "returned too early: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(500), "returned far too late (looks like a busy poll): {elapsed:?}");
    }

    // ---- mint failure is honest, not a panic/fabrication ------------------

    #[test]
    fn a_blank_actor_yields_a_mint_failed_prefixed_receipt_id_not_a_panic() {
        let hub = TopicHub::new();
        publish_pane_rows(&hub, json!([{"pane_id": "pane-1", "state": "working"}]));
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-1", "working"), deadline, &chain(), "", "2026-07-06T00:00:00Z");
        assert!(outcome.reached, "the predicate outcome is still reported honestly");
        assert!(outcome.receipt_id.starts_with(MINT_FAILED_PREFIX));
    }

    #[test]
    fn an_invalid_ts_yields_a_mint_failed_prefixed_receipt_id_not_a_panic() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-1", "working"), deadline, &chain(), "tester", "not-a-timestamp");
        assert!(outcome.timed_out);
        assert!(outcome.receipt_id.starts_with(MINT_FAILED_PREFIX));
    }

    // ---- notify: event-driven wakeup, not busy-poll -----------------------

    #[test]
    fn notify_wakes_a_blocked_waiter_well_before_its_deadline() {
        let hub = TopicHub::new();
        let ledger = Arc::new(WaitLedger::new());
        let chain_mutex = Arc::new(chain());

        let waiter_hub = hub.clone();
        let waiter_ledger = Arc::clone(&ledger);
        let waiter_chain = Arc::clone(&chain_mutex);
        let handle = thread::spawn(move || {
            let started = Instant::now();
            let deadline = started + Duration::from_secs(10);
            let outcome = waiter_ledger.wait_until(
                &waiter_hub,
                &pane_state_pred("pane-late", "seated"),
                deadline,
                &waiter_chain,
                "tester",
                "2026-07-06T00:00:00Z",
            );
            (outcome, started.elapsed())
        });

        thread::sleep(Duration::from_millis(60));
        publish_pane_rows(&hub, json!([{"pane_id": "pane-late", "state": "seated"}]));
        ledger.notify();

        let (outcome, elapsed) = handle.join().expect("waiter thread does not panic");
        assert!(outcome.reached);
        assert!(
            elapsed < Duration::from_secs(2),
            "notify should wake the waiter almost immediately, not after the 10s deadline: {elapsed:?}"
        );
    }

    #[test]
    fn a_notify_with_the_predicate_still_unmet_does_not_return_early() {
        let hub = TopicHub::new();
        let ledger = Arc::new(WaitLedger::new());
        let chain_mutex = Arc::new(chain());

        let waiter_hub = hub.clone();
        let waiter_ledger = Arc::clone(&ledger);
        let waiter_chain = Arc::clone(&chain_mutex);
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(150);
            waiter_ledger.wait_until(
                &waiter_hub,
                &pane_state_pred("pane-never", "seated"),
                deadline,
                &waiter_chain,
                "tester",
                "2026-07-06T00:00:00Z",
            )
        });

        thread::sleep(Duration::from_millis(20));
        // A notify fires, but the pane never actually reaches the target
        // state -- the waiter must keep waiting, not return prematurely.
        ledger.notify();

        let outcome = handle.join().expect("waiter thread does not panic");
        assert!(outcome.timed_out);
        assert!(!outcome.reached);
    }

    #[test]
    fn generation_starts_at_zero() {
        assert_eq!(WaitLedger::new().generation(), 0);
    }

    #[test]
    fn generation_increments_on_each_notify_call() {
        let ledger = WaitLedger::new();
        ledger.notify();
        assert_eq!(ledger.generation(), 1);
        ledger.notify();
        ledger.notify();
        assert_eq!(ledger.generation(), 3);
    }

    #[test]
    fn notify_with_no_waiters_does_not_panic() {
        let ledger = WaitLedger::new();
        ledger.notify();
        assert_eq!(ledger.generation(), 1);
    }

    #[test]
    fn two_concurrent_waiters_on_different_panes_are_each_woken_independently() {
        let hub = TopicHub::new();
        let ledger = Arc::new(WaitLedger::new());
        let chain_a = Arc::new(chain());
        let chain_b = Arc::new(chain());

        let hub_a = hub.clone();
        let ledger_a = Arc::clone(&ledger);
        let first_chain_handle = Arc::clone(&chain_a);
        let handle_a = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(400);
            ledger_a.wait_until(&hub_a, &pane_state_pred("pane-a", "seated"), deadline, &first_chain_handle, "tester", "2026-07-06T00:00:00Z")
        });

        let hub_b = hub.clone();
        let ledger_b = Arc::clone(&ledger);
        let second_chain_handle = Arc::clone(&chain_b);
        let handle_b = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(80);
            ledger_b.wait_until(&hub_b, &pane_state_pred("pane-b", "seated"), deadline, &second_chain_handle, "tester", "2026-07-06T00:00:00Z")
        });

        thread::sleep(Duration::from_millis(20));
        // Only pane-a reaches its target; pane-b's predicate is never
        // satisfied and must time out on its own shorter deadline.
        publish_pane_rows(&hub, json!([{"pane_id": "pane-a", "state": "seated"}]));
        ledger.notify();

        let outcome_a = handle_a.join().expect("waiter a does not panic");
        let outcome_b = handle_b.join().expect("waiter b does not panic");
        assert!(outcome_a.reached);
        assert!(outcome_b.timed_out);
    }

    // ---- predicate checks against the hub ---------------------------------

    #[test]
    fn pane_state_predicate_is_false_before_any_publish() {
        let hub = TopicHub::new();
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-1", "working"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);
    }

    #[test]
    fn pane_state_predicate_is_false_when_pane_id_does_not_match() {
        let hub = TopicHub::new();
        publish_pane_rows(&hub, json!([{"pane_id": "pane-other", "state": "working"}]));
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        let outcome = ledger.wait_until(&hub, &pane_state_pred("pane-1", "working"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);
    }

    #[test]
    fn output_predicate_is_false_when_the_substring_is_absent() {
        let hub = TopicHub::new();
        publish_output_rows(&hub, json!([{"pane_id": "pane-3", "line": "still building"}]));
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        let outcome = ledger.wait_until(&hub, &output_pred("pane-3", "finished"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);
    }

    #[test]
    fn output_predicate_is_false_when_the_payload_is_not_an_array() {
        let hub = TopicHub::new();
        hub.publish(super::OUTPUT_DIGEST_TOPIC, FrameState::Live, json!({"not": "an array"}))
            .expect("valid topic");
        let ledger = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        let outcome = ledger.wait_until(&hub, &output_pred("pane-3", "finished"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);
    }

    // ---- struct plumbing ----------------------------------------------------

    #[test]
    fn new_and_default_start_with_generation_zero() {
        assert_eq!(WaitLedger::new().generation(), WaitLedger::default().generation());
    }

    #[test]
    fn wait_outcome_is_cloneable_and_structurally_comparable() {
        let a = super::WaitOutcome {
            reached: true,
            timed_out: false,
            receipt_id: "wait-0000".to_string(),
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn pane_state_topic_constant_matches_the_registered_fleet_seats_topic() {
        assert_eq!(super::PANE_STATE_TOPIC, "lattice://fleet/seats");
        assert!(crate::topics::is_registered_topic(super::PANE_STATE_TOPIC));
    }

    #[test]
    fn output_digest_topic_constant_matches_the_registered_outputs_digest_topic() {
        assert_eq!(super::OUTPUT_DIGEST_TOPIC, "lattice://fleet/outputs_digest");
        assert!(crate::topics::is_registered_topic(super::OUTPUT_DIGEST_TOPIC));
    }

    // ── OBS Wave 4: observer-off/on equivalence (SPEC §17.3, OBS-P3-001) ──
    fn observed_ledger() -> (WaitLedger, ll_observe::BusReceiver) {
        let (tx, rx) = ll_observe::ObservationBus::bounded(1024);
        let obs_hub = ll_observe::ObservationHub::enabled(tx);
        let taps = ll_observe::P3Taps::new(&obs_hub).expect("static component names");
        (WaitLedger::new().with_observation(taps), rx)
    }

    #[test]
    fn observed_satisfied_wait_behaves_identically_and_emits_lifecycle() {
        let hub = TopicHub::new();
        publish_pane_rows(&hub, json!([{"pane_id": "pane-1", "state": "working"}]));
        let plain = WaitLedger::new();
        let (observed, rx) = observed_ledger();
        let pred = pane_state_pred("pane-1", "working");
        let deadline = Instant::now() + Duration::from_secs(30);
        let plain_chain = chain();
        let observed_chain = chain();

        let a = plain.wait_until(&hub, &pred, deadline, &plain_chain, "tester", "2026-07-06T00:00:00Z");
        let b = observed.wait_until(&hub, &pred, deadline, &observed_chain, "tester", "2026-07-06T00:00:00Z");

        // Behavioural equivalence: outcome flags and receipt actions match.
        assert_eq!(a.reached, b.reached);
        assert_eq!(a.timed_out, b.timed_out);
        let pg = plain_chain.lock().expect("lock");
        let og = observed_chain.lock().expect("lock");
        assert_eq!(pg.len(), og.len());
        assert_eq!(pg.receipts()[0].action, og.receipts()[0].action);

        // Lifecycle telemetry: registration then satisfaction, in order.
        let records = rx.drain(16);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].operation.as_str(), "wait.registered");
        assert_eq!(records[1].operation.as_str(), "wait.satisfied");
    }

    #[test]
    fn observed_timeout_emits_registration_then_timeout_with_duration() {
        let hub = TopicHub::new();
        let (observed, rx) = observed_ledger();
        let deadline = Instant::now() + Duration::from_millis(20);
        let outcome = observed.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);

        let records = rx.drain(16);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].operation.as_str(), "wait.registered");
        assert_eq!(records[1].operation.as_str(), "wait.timeout");
        assert_eq!(records[1].outcome, ll_observe::Outcome::Timeout);
        // A timeout that waited ~20ms carries a monotonic, non-zero duration.
        assert!(records[1].fields.iter().any(|f| matches!(
            f.1,
            ll_observe::ObservationField::DurationNanos(n) if n > 0
        )));
    }

    #[test]
    fn unobserved_ledger_emits_nothing_and_still_times_out() {
        let hub = TopicHub::new();
        let (tx, rx) = ll_observe::ObservationBus::bounded(16);
        // The sender is alive but NO ledger holds taps into it.
        let _keep_alive = tx;
        let plain = WaitLedger::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        let outcome = plain.wait_until(&hub, &pane_state_pred("pane-x", "working"), deadline, &chain(), "tester", "2026-07-06T00:00:00Z");
        assert!(outcome.timed_out);
        assert!(rx.drain(16).is_empty(), "no observation attached, no records");
    }
}
