//! T4.2's dispatch queue engine — typed command → queue → pacing →
//! `SendPermit`-gated delivery → [`super::sink::ReadbackSink`]-sealed
//! receipt (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §3).
//!
//! # T4.2 write lease
//!
//! This file (plus [`super::command`], and this crate's own
//! `tests/dispatch_seal.rs`) is entirely T4.2's to fill. Required
//! properties (GATE-LL-4 hermetic criterion #2): 150ms-class pacing with
//! latest-wins coalescing; a concurrent-writer property test proving zero
//! interleaved writes to the same pane; every delivery gated by a
//! [`super::permit::SendPermit`] (never re-checking
//! `ll_agent::authority::actuation::actuation_send_permitted` directly —
//! acquire the token, then act only if `Some`); every delivery sealed
//! through [`super::sink::ReadbackSink`]; an unsealed-past-timeout dispatch
//! must mint an attention item (composes [`crate::attention_budget`],
//! T3.7 — read-only, per that module's own frozen contract).
//!
//! # Design (as-built)
//!
//! [`DispatchQueue`] holds one [`PaneSlot`] per pane, each behind its own
//! `Mutex`: [`DispatchQueue::enqueue`] coalesces a pane's pending command
//! latest-wins (an earlier not-yet-dispatched command for the same pane is
//! silently replaced, never queued alongside it — [`EnqueueOutcome::Coalesced`]
//! reports what was dropped). [`DispatchQueue::dispatch_one`] holds that
//! same per-pane lock for the ENTIRE attempt — pacing check, permit
//! acquisition, the [`super::sink::ReadbackSink::seal`] call, and receipt
//! minting all happen while the lock is held — which is exactly what makes
//! same-pane serialization a property of the design rather than a
//! convention: two concurrent [`DispatchQueue::dispatch_one`] calls for the
//! *same* pane physically cannot have their sink calls interleave (the
//! second blocks on the pane's `Mutex` until the first returns); two calls
//! for *different* panes proceed fully concurrently (each pane's `Mutex` is
//! independent). [`DispatchQueue`] also owns its own `receipts`
//! [`ReceiptChain`] (composed, never re-implemented — mirrors
//! [`crate::blackboard::store::BlackboardStore`]'s own `Mutex<ReceiptChain>`
//! field), minting a `"dispatch.*"` receipt for every outcome that reaches
//! a permit decision.
//!
//! # Pacing (the tick-clock scar, again)
//!
//! Same as every other real-clock-touching law in this crate (and the
//! injection.db `causal_chain` incident this habitat already carries scar
//! tissue for): [`DispatchQueue::dispatch_one`]'s `now_ms` is
//! `Option<u64>`, and an absent clock is treated conservatively, never
//! fabricated. A pane's very FIRST-ever dispatch attempt has nothing to
//! pace against, so it proceeds regardless of whether a clock reading is
//! available; every attempt AFTER that requires a real `now_ms` reading at
//! least [`PACING_MS`] past the pane's last attempt — an absent clock on a
//! pane that has already sent once is treated as "not yet ready"
//! ([`DispatchOutcome::Paced`]), never as "ready".

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use ll_agent::authority::precedence::Decision;
use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

use super::command::DispatchCommand;
use super::error::DispatchError;
use super::permit::SendPermit;
use super::sink::{ReadbackSealReceipt, ReadbackSink};
use crate::attention::Priority;
use crate::attention_budget::{escalate, HandSignal};

/// The 150ms-class pacing floor between successive delivery attempts to
/// the SAME pane (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §3). A pane's
/// first-ever attempt is exempt (see the module docs' pacing section).
pub const PACING_MS: u64 = 150;

/// The `receipts` chain's default Merkle-checkpoint interval — mirrors
/// [`crate::blackboard::store`]'s own `CHECKPOINT_INTERVAL` convention, so
/// this queue's hash-chain anchors at the same cadence as every other
/// in-process chain in the lattice.
const CHECKPOINT_INTERVAL: usize = 1_000;

/// The `lattice.receipt.v1` `action` minted when a permit was denied
/// ([`DispatchOutcome::Refused`]).
const DISPATCH_REFUSED_ACTION: &str = "dispatch.refused";
/// The `lattice.receipt.v1` `action` minted when delivery sealed
/// ([`DispatchOutcome::Delivered`]).
const DISPATCH_SEALED_ACTION: &str = "dispatch.sealed";
/// The `lattice.receipt.v1` `action` minted when delivery's readback timed
/// out unsealed ([`DispatchOutcome::TimedOut`]).
const DISPATCH_TIMED_OUT_ACTION: &str = "dispatch.timed_out";
/// The `lattice.receipt.v1` `action` minted when the sink actively refused
/// to seal ([`DispatchOutcome::SinkRefused`]).
const DISPATCH_SINK_REFUSED_ACTION: &str = "dispatch.sink_refused";

/// One pane's dispatch-queue bookkeeping: at most one not-yet-dispatched
/// command (latest-wins coalescing) plus the tick of its last delivery
/// attempt (pacing).
#[derive(Debug, Default)]
struct PaneSlot {
    pending: Option<DispatchCommand>,
    last_attempt_ms: Option<u64>,
}

/// The outcome of [`DispatchQueue::enqueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a Coalesced outcome means an earlier command for this pane was silently dropped"]
pub enum EnqueueOutcome {
    /// No command was already pending for this pane; `command` now is.
    Queued,
    /// A different, not-yet-dispatched command was already pending for
    /// this pane; it has been replaced (latest-wins coalescing) and its
    /// `dispatch_id` is reported here so callers can log/audit the drop.
    Coalesced {
        /// The `dispatch_id` of the command that was replaced.
        replaced_dispatch_id: String,
    },
}

/// The outcome of [`DispatchQueue::dispatch_one`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a dispatch outcome may report a refusal or an escalation that must not be dropped"]
pub enum DispatchOutcome {
    /// No command was pending for this pane.
    NothingQueued,
    /// A command is pending but same-pane pacing has not yet elapsed; it
    /// remains queued (still coalescable) for a later attempt.
    Paced,
    /// [`super::permit::SendPermit::acquire`] returned `None` for the
    /// [`Decision`] presented — the command was refused before it ever
    /// reached [`super::sink::ReadbackSink`]. Zero bytes were sent.
    Refused {
        /// The refused command's `dispatch_id`.
        dispatch_id: String,
        /// The pane the refused command targeted.
        pane_id: String,
        /// The `"dispatch.refused"` receipt id minted for this refusal.
        receipt_id: String,
    },
    /// The command was delivered to [`super::sink::ReadbackSink`] and its
    /// readback sealed successfully.
    Delivered {
        /// The delivered command's `dispatch_id`.
        dispatch_id: String,
        /// The pane the command was delivered to.
        pane_id: String,
        /// The `"dispatch.sealed"` receipt id minted for this delivery.
        receipt_id: String,
        /// The sink's own seal receipt.
        seal: ReadbackSealReceipt,
        /// The number of payload bytes sent.
        bytes_sent: usize,
    },
    /// The command was delivered, but its readback never sealed before the
    /// sink's timeout — an attention escalation was minted (composes
    /// [`crate::attention_budget::escalation::escalate`], never
    /// re-implementing it).
    TimedOut {
        /// The timed-out command's `dispatch_id`.
        dispatch_id: String,
        /// The pane the command was delivered to.
        pane_id: String,
        /// The `"dispatch.timed_out"` receipt id minted for this timeout.
        receipt_id: String,
        /// The number of payload bytes sent (delivery itself happened;
        /// only the readback seal timed out).
        bytes_sent: usize,
        /// The attention escalation minted for this unsealed dispatch.
        escalation: HandSignal,
    },
    /// [`super::sink::ReadbackSink`] actively refused to seal (e.g. the
    /// target pane vanished) — distinct from a timeout.
    SinkRefused {
        /// The refused command's `dispatch_id`.
        dispatch_id: String,
        /// The pane the command was delivered to.
        pane_id: String,
        /// The `"dispatch.sink_refused"` receipt id minted for this
        /// refusal.
        receipt_id: String,
        /// The number of payload bytes sent (delivery itself happened;
        /// only the sink's seal was refused).
        bytes_sent: usize,
        /// The sink's own refusal reason.
        reason: String,
    },
    /// Delivery reached (or was refused by) [`super::sink::ReadbackSink`],
    /// but minting this queue's own audit receipt for that outcome failed
    /// (e.g. a malformed `ts`). Never silently dropped — surfaced as its
    /// own outcome so a caller cannot mistake "no receipt" for "nothing
    /// happened".
    ReceiptMintFailed {
        /// The affected command's `dispatch_id`.
        dispatch_id: String,
        /// The pane the command targeted.
        pane_id: String,
        /// The number of payload bytes sent before minting failed.
        bytes_sent: usize,
        /// Why minting failed.
        reason: String,
    },
}

impl DispatchOutcome {
    /// Returns the number of payload bytes this outcome actually sent to a
    /// pane. Zero for [`Self::NothingQueued`], [`Self::Paced`], and
    /// [`Self::Refused`] (a refusal never reaches
    /// [`super::sink::ReadbackSink`] at all); the command's payload length
    /// for every outcome that did reach the sink, regardless of whether the
    /// seal itself succeeded.
    #[must_use]
    pub fn bytes_sent(&self) -> usize {
        match self {
            Self::NothingQueued | Self::Paced | Self::Refused { .. } => 0,
            Self::Delivered { bytes_sent, .. }
            | Self::TimedOut { bytes_sent, .. }
            | Self::SinkRefused { bytes_sent, .. }
            | Self::ReceiptMintFailed { bytes_sent, .. } => *bytes_sent,
        }
    }

    /// Returns `true` only for [`Self::Delivered`].
    #[must_use]
    pub fn is_delivered(&self) -> bool {
        matches!(self, Self::Delivered { .. })
    }

    /// Returns `true` only for [`Self::Refused`].
    #[must_use]
    pub fn is_refused(&self) -> bool {
        matches!(self, Self::Refused { .. })
    }

    /// Returns the affected command's `dispatch_id`, if this outcome
    /// concerns a specific command (`None` for [`Self::NothingQueued`] and
    /// [`Self::Paced`]).
    #[must_use]
    pub fn dispatch_id(&self) -> Option<&str> {
        match self {
            Self::NothingQueued | Self::Paced => None,
            Self::Refused { dispatch_id, .. }
            | Self::Delivered { dispatch_id, .. }
            | Self::TimedOut { dispatch_id, .. }
            | Self::SinkRefused { dispatch_id, .. }
            | Self::ReceiptMintFailed { dispatch_id, .. } => Some(dispatch_id.as_str()),
        }
    }
}

/// T4.2's dispatch queue: one [`PaneSlot`] per pane (coalescing + pacing),
/// gated by [`super::permit::SendPermit`], sealed through
/// [`super::sink::ReadbackSink`], audited into its own `receipts`
/// [`ReceiptChain`]. See the module docs for the full design.
#[derive(Debug)]
pub struct DispatchQueue {
    slots: Mutex<BTreeMap<String, Arc<Mutex<PaneSlot>>>>,
    receipts: Mutex<ReceiptChain>,
}

impl Default for DispatchQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl DispatchQueue {
    /// Builds an empty dispatch queue: no panes, and a `receipts` chain
    /// anchoring a Merkle checkpoint every [`CHECKPOINT_INTERVAL`]
    /// receipts.
    #[must_use]
    pub fn new() -> Self {
        // Mirrors `crate::blackboard::store::BlackboardStore::new`'s own
        // idiom exactly: CHECKPOINT_INTERVAL is a fixed non-zero constant,
        // so `ReceiptChain::new` can never actually reject it.
        let Ok(chain) = ReceiptChain::new(CHECKPOINT_INTERVAL) else {
            unreachable!("CHECKPOINT_INTERVAL is a fixed non-zero constant");
        };
        Self {
            slots: Mutex::new(BTreeMap::new()),
            receipts: Mutex::new(chain),
        }
    }

    /// Builds an empty dispatch queue whose `receipts` table anchors a
    /// Merkle checkpoint every `checkpoint_interval` receipts instead of
    /// the default [`CHECKPOINT_INTERVAL`].
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError::ReceiptChain`] if `checkpoint_interval` is
    /// zero (the same rule [`ReceiptChain::new`] enforces).
    pub fn with_checkpoint_interval(checkpoint_interval: usize) -> Result<Self, DispatchError> {
        let chain = ReceiptChain::new(checkpoint_interval).map_err(|err| DispatchError::ReceiptChain(err.to_string()))?;
        Ok(Self {
            slots: Mutex::new(BTreeMap::new()),
            receipts: Mutex::new(chain),
        })
    }

    /// Returns the pane's slot, creating an empty one if this is the first
    /// time `pane_id` has been seen.
    fn pane_slot(&self, pane_id: &str) -> Arc<Mutex<PaneSlot>> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(slots.entry(pane_id.to_string()).or_insert_with(|| Arc::new(Mutex::new(PaneSlot::default()))))
    }

    /// Enqueues `command`, coalescing latest-wins against any already
    /// not-yet-dispatched command for the same pane (see
    /// [`EnqueueOutcome`]).
    pub fn enqueue(&self, command: DispatchCommand) -> EnqueueOutcome {
        let slot = self.pane_slot(&command.pane_id);
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.pending.replace(command) {
            Some(replaced) => EnqueueOutcome::Coalesced {
                replaced_dispatch_id: replaced.dispatch_id,
            },
            None => EnqueueOutcome::Queued,
        }
    }

    /// Returns the `dispatch_id` of the command currently pending for
    /// `pane_id`, if any (never pops it).
    #[must_use]
    pub fn pending_dispatch_id(&self, pane_id: &str) -> Option<String> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = slots.get(pane_id)?;
        let guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pending.as_ref().map(|command| command.dispatch_id.clone())
    }

    /// Returns the number of distinct panes this queue has ever seen
    /// (whether or not they currently have a pending command).
    #[must_use]
    pub fn pane_count(&self) -> usize {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns the number of entries (receipts plus any Merkle anchors)
    /// currently sealed in this queue's own `receipts` chain.
    #[must_use]
    pub fn receipt_count(&self) -> usize {
        self.receipts.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns every `action` minted into this queue's `receipts` chain so
    /// far, in chain order.
    #[must_use]
    pub fn list_receipt_actions(&self) -> Vec<String> {
        self.receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .receipts()
            .iter()
            .map(|receipt| receipt.action.clone())
            .collect()
    }

    /// Verifies this queue's `receipts` hash-chain from genesis — composes
    /// [`ReceiptChain::verify_full`].
    ///
    /// # Errors
    ///
    /// Returns the stringified error if the chain is empty or its
    /// hash-linkage/Merkle-root verification fails.
    pub fn verify_receipts(&self) -> Result<(), String> {
        self.receipts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .verify_full()
            .map_err(|err| err.to_string())
    }

    /// Mints a `"dispatch.*"` receipt into this queue's own `receipts`
    /// chain (composes [`ll_core::ReceiptChain::append`] — never
    /// re-implementing hash-chain linkage, mirroring
    /// [`crate::attention::silence::ack`]'s own pattern), returning its
    /// minted [`ReceiptId`] as a string.
    fn mint(&self, action: &'static str, verdict: Verdict, evidence: Vec<Evidence>, actor: &str, ts: &str) -> Result<String, DispatchError> {
        let mut chain = self.receipts.lock().unwrap_or_else(PoisonError::into_inner);
        let id = ReceiptId::new(format!("dispatch-{:04}", chain.len())).map_err(|err| DispatchError::ReceiptChain(err.to_string()))?;
        let receipt = LatticeReceipt::new(id.clone(), ts, actor, action, PermissionClass::ProcessControl, verdict, evidence)
            .map_err(|err| DispatchError::ReceiptChain(err.to_string()))?;
        chain.append(receipt).map_err(|err| DispatchError::ReceiptChain(err.to_string()))?;
        Ok(id.as_str().to_string())
    }

    /// Returns `true` if a delivery attempt to a pane whose last attempt
    /// was `last_attempt_ms` is allowed to proceed at `now_ms` — see the
    /// module docs' pacing section for the fail-safe rule.
    fn is_ready(last_attempt_ms: Option<u64>, now_ms: Option<u64>) -> bool {
        match (last_attempt_ms, now_ms) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(last), Some(now)) => now.saturating_sub(last) >= PACING_MS,
        }
    }

    /// Attempts to dispatch `pane_id`'s pending command (if any and if
    /// pacing allows): acquires a [`super::permit::SendPermit`] for
    /// `decision` (never re-checking
    /// `ll_agent::authority::actuation::actuation_send_permitted` a second,
    /// independent time — [`super::permit::SendPermit::acquire`] IS that
    /// check), and — only if a permit was granted — hands the command to
    /// [`Self::deliver`], which is the only place in this crate that calls
    /// `sink.seal`. Holds `pane_id`'s slot lock for the ENTIRE attempt
    /// (pacing check through receipt minting) — see the module docs for
    /// why this is what makes same-pane serialization a property of the
    /// design, not a convention.
    pub fn dispatch_one(
        &self,
        pane_id: &str,
        now_ms: Option<u64>,
        decision: &Decision,
        sink: &dyn ReadbackSink,
        actor: &str,
        ts: &str,
    ) -> DispatchOutcome {
        let slot = {
            let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(slot) = slots.get(pane_id) else {
                return DispatchOutcome::NothingQueued;
            };
            Arc::clone(slot)
        };
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.pending.is_none() {
            return DispatchOutcome::NothingQueued;
        }
        if !Self::is_ready(guard.last_attempt_ms, now_ms) {
            return DispatchOutcome::Paced;
        }
        let Some(command) = guard.pending.take() else {
            return DispatchOutcome::NothingQueued;
        };
        let dispatch_id = command.dispatch_id.clone();
        let pane = command.pane_id.clone();

        let Some(permit) = SendPermit::acquire(decision) else {
            let evidence = vec![
                Evidence::new("dispatch_id", dispatch_id.clone()),
                Evidence::new("pane_id", pane.clone()),
                Evidence::new("state", decision.state.as_str()),
                Evidence::new("source", decision.source.as_str()),
            ];
            return match self.mint(DISPATCH_REFUSED_ACTION, Verdict::Blocked, evidence, actor, ts) {
                Ok(receipt_id) => DispatchOutcome::Refused {
                    dispatch_id,
                    pane_id: pane,
                    receipt_id,
                },
                Err(err) => DispatchOutcome::ReceiptMintFailed {
                    dispatch_id,
                    pane_id: pane,
                    bytes_sent: 0,
                    reason: err.to_string(),
                },
            };
        };

        // Pacing marks the pane's clock only once an actual delivery
        // attempt (permit granted) proceeds — a refusal never touches the
        // pane, so it must never consume pacing budget.
        guard.last_attempt_ms = now_ms.or(guard.last_attempt_ms);

        self.deliver(&command, permit, sink, actor, ts, now_ms)
    }

    /// The sole place in this crate that calls `sink.seal` — its signature
    /// requires an actual [`super::permit::SendPermit`] value, which can
    /// only have come from a successful
    /// [`super::permit::SendPermit::acquire`] call (see that type's
    /// `compile_fail` doctest): there is no code path, anywhere, that
    /// reaches [`super::sink::ReadbackSink::seal`] without first having
    /// satisfied `ll_agent::authority::actuation::actuation_send_permitted`
    /// (conductor ruling seq 3036, D2 — "bypass = compile-impossible").
    fn deliver(
        &self,
        command: &DispatchCommand,
        _permit: SendPermit,
        sink: &dyn ReadbackSink,
        actor: &str,
        ts: &str,
        now_ms: Option<u64>,
    ) -> DispatchOutcome {
        let dispatch_id = command.dispatch_id.clone();
        let pane = command.pane_id.clone();
        let bytes_sent = command.payload_len();

        match sink.seal(&dispatch_id, actor, ts) {
            Ok(seal) => {
                let evidence = vec![
                    Evidence::new("dispatch_id", dispatch_id.clone()),
                    Evidence::new("pane_id", pane.clone()),
                    Evidence::new("seal_receipt_id", seal.receipt_id.clone()),
                    Evidence::new("bytes_sent", bytes_sent.to_string()),
                ];
                match self.mint(DISPATCH_SEALED_ACTION, Verdict::Pass, evidence, actor, ts) {
                    Ok(receipt_id) => DispatchOutcome::Delivered {
                        dispatch_id,
                        pane_id: pane,
                        receipt_id,
                        seal,
                        bytes_sent,
                    },
                    Err(err) => DispatchOutcome::ReceiptMintFailed {
                        dispatch_id,
                        pane_id: pane,
                        bytes_sent,
                        reason: err.to_string(),
                    },
                }
            }
            Err(DispatchError::UnsealedTimeout(_)) => {
                // Compose the as-built attention_budget escalation (T3.7)
                // rather than re-implementing aging math here: the
                // dispatch's queued_at_ms is the signal's raised_at, and
                // escalate() ratchets its priority purely from elapsed
                // time (real-clock fail-safe: an absent now_ms ages
                // nothing, exactly as escalate() itself documents).
                let mut signal = HandSignal::new(command.queued_at_ms, Priority::Info);
                escalate(now_ms, std::slice::from_mut(&mut signal));
                let evidence = vec![
                    Evidence::new("dispatch_id", dispatch_id.clone()),
                    Evidence::new("pane_id", pane.clone()),
                    Evidence::new("escalated_priority", signal.priority.as_str()),
                ];
                match self.mint(DISPATCH_TIMED_OUT_ACTION, Verdict::Fail, evidence, actor, ts) {
                    Ok(receipt_id) => DispatchOutcome::TimedOut {
                        dispatch_id,
                        pane_id: pane,
                        receipt_id,
                        bytes_sent,
                        escalation: signal,
                    },
                    Err(err) => DispatchOutcome::ReceiptMintFailed {
                        dispatch_id,
                        pane_id: pane,
                        bytes_sent,
                        reason: err.to_string(),
                    },
                }
            }
            Err(DispatchError::SinkRefused(_, reason)) => {
                let evidence = vec![
                    Evidence::new("dispatch_id", dispatch_id.clone()),
                    Evidence::new("pane_id", pane.clone()),
                    Evidence::new("reason", reason.clone()),
                ];
                match self.mint(DISPATCH_SINK_REFUSED_ACTION, Verdict::Fail, evidence, actor, ts) {
                    Ok(receipt_id) => DispatchOutcome::SinkRefused {
                        dispatch_id,
                        pane_id: pane,
                        receipt_id,
                        bytes_sent,
                        reason,
                    },
                    Err(err) => DispatchOutcome::ReceiptMintFailed {
                        dispatch_id,
                        pane_id: pane,
                        bytes_sent,
                        reason: err.to_string(),
                    },
                }
            }
            // `ReadbackSink::seal`'s own `# Errors` contract documents only
            // `UnsealedTimeout`/`SinkRefused`; `DispatchError::ReceiptChain`
            // exists for this queue's OWN `mint` calls, never for a sink
            // implementation to return. Since `seal` is a trait method a
            // caller could still (mis)implement to return it, this arm
            // stays exhaustive and honest rather than unreachable!()-ing on
            // untrusted trait-object input: treat it as an active sink
            // refusal (never silently swallowed) so no future
            // `DispatchError` variant can vanish behind an unmatched arm.
            Err(err @ DispatchError::ReceiptChain(_)) => {
                let reason = err.to_string();
                let evidence = vec![
                    Evidence::new("dispatch_id", dispatch_id.clone()),
                    Evidence::new("pane_id", pane.clone()),
                    Evidence::new("reason", reason.clone()),
                ];
                match self.mint(DISPATCH_SINK_REFUSED_ACTION, Verdict::Fail, evidence, actor, ts) {
                    Ok(receipt_id) => DispatchOutcome::SinkRefused {
                        dispatch_id,
                        pane_id: pane,
                        receipt_id,
                        bytes_sent,
                        reason,
                    },
                    Err(mint_err) => DispatchOutcome::ReceiptMintFailed {
                        dispatch_id,
                        pane_id: pane,
                        bytes_sent,
                        reason: mint_err.to_string(),
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ll_agent::authority::precedence::{resolve, AuthoritySource, Decision, HookEvent};
    use ll_agent::manifests::snapshot::AgentState;

    use super::{DispatchOutcome, DispatchQueue, EnqueueOutcome, PACING_MS};
    use crate::dispatch::command::DispatchCommand;
    use crate::dispatch::error::DispatchError;
    use crate::dispatch::sink::{ReadbackSealReceipt, ReadbackSink};

    const TS: &str = "2026-07-07T00:00:00Z";

    /// A hermetic double that always seals successfully.
    struct AlwaysSeals;
    impl ReadbackSink for AlwaysSeals {
        fn seal(&self, dispatch_id: &str, _actor: &str, _ts: &str) -> Result<ReadbackSealReceipt, DispatchError> {
            Ok(ReadbackSealReceipt::new(dispatch_id.to_string(), format!("seal-{dispatch_id}")))
        }
    }

    /// A hermetic double that always times out unsealed.
    struct NeverSeals;
    impl ReadbackSink for NeverSeals {
        fn seal(&self, dispatch_id: &str, _actor: &str, _ts: &str) -> Result<ReadbackSealReceipt, DispatchError> {
            Err(DispatchError::UnsealedTimeout(dispatch_id.to_string()))
        }
    }

    /// A hermetic double that always actively refuses.
    struct RefusingSink;
    impl ReadbackSink for RefusingSink {
        fn seal(&self, dispatch_id: &str, _actor: &str, _ts: &str) -> Result<ReadbackSealReceipt, DispatchError> {
            Err(DispatchError::SinkRefused(dispatch_id.to_string(), "pane gone".to_string()))
        }
    }

    /// Builds a real `Decision` the same way `resolve` itself would.
    fn decision(state: AgentState, source: AuthoritySource) -> Decision {
        match source {
            AuthoritySource::Hook => {
                let hook = HookEvent::new(state, 10, "test-hook");
                resolve(Some(&hook), Some(10), 0, AgentState::Unknown)
            }
            AuthoritySource::Manifest => resolve(None, Some(10), 0, state),
        }
    }

    fn permitted_decision() -> Decision {
        decision(AgentState::Working, AuthoritySource::Hook)
    }

    fn refused_decision() -> Decision {
        decision(AgentState::Working, AuthoritySource::Manifest)
    }

    // ---- construction -------------------------------------------------------

    #[test]
    fn new_queue_has_zero_panes_and_zero_receipts() {
        let queue = DispatchQueue::new();
        assert_eq!(queue.pane_count(), 0);
        assert_eq!(queue.receipt_count(), 0);
    }

    #[test]
    fn default_builds_an_empty_queue_too() {
        let queue = DispatchQueue::default();
        assert_eq!(queue.pane_count(), 0);
    }

    #[test]
    fn with_checkpoint_interval_rejects_zero() {
        let err = DispatchQueue::with_checkpoint_interval(0).expect_err("must fail");
        assert!(matches!(err, DispatchError::ReceiptChain(_)));
    }

    #[test]
    fn with_checkpoint_interval_accepts_a_positive_value() {
        assert!(DispatchQueue::with_checkpoint_interval(4).is_ok());
    }

    // ---- enqueue: coalescing --------------------------------------------------

    #[test]
    fn first_enqueue_for_a_pane_is_queued() {
        let queue = DispatchQueue::new();
        let outcome = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        assert_eq!(outcome, EnqueueOutcome::Queued);
    }

    #[test]
    fn second_enqueue_before_dispatch_coalesces_latest_wins() {
        let queue = DispatchQueue::new();
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "first", 0));
        let outcome = queue.enqueue(DispatchCommand::new("d2", "pane-1", "second", 0));
        assert_eq!(
            outcome,
            EnqueueOutcome::Coalesced {
                replaced_dispatch_id: "d1".to_string()
            }
        );
    }

    #[test]
    fn coalescing_drops_the_earlier_payload_never_delivers_it() {
        let queue = DispatchQueue::new();
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "first", 0));
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-1", "second", 0));
        let sink = AlwaysSeals;
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(outcome.dispatch_id(), Some("d2"));
        // The first command is gone: a second dispatch attempt finds
        // nothing pending.
        let second_attempt = queue.dispatch_one("pane-1", Some(1_000_000), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(second_attempt, DispatchOutcome::NothingQueued);
    }

    #[test]
    fn different_panes_never_coalesce_with_one_another() {
        let queue = DispatchQueue::new();
        let a = queue.enqueue(DispatchCommand::new("d1", "pane-a", "hi", 0));
        let b = queue.enqueue(DispatchCommand::new("d2", "pane-b", "hi", 0));
        assert_eq!(a, EnqueueOutcome::Queued);
        assert_eq!(b, EnqueueOutcome::Queued);
        assert_eq!(queue.pane_count(), 2);
    }

    #[test]
    fn pending_dispatch_id_reflects_current_pending_command() {
        let queue = DispatchQueue::new();
        assert_eq!(queue.pending_dispatch_id("pane-1"), None);
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        assert_eq!(queue.pending_dispatch_id("pane-1"), Some("d1".to_string()));
        let sink = AlwaysSeals;
        let _ = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(queue.pending_dispatch_id("pane-1"), None);
    }

    #[test]
    fn pending_dispatch_id_updates_after_coalescing() {
        let queue = DispatchQueue::new();
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "first", 0));
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-1", "second", 0));
        assert_eq!(queue.pending_dispatch_id("pane-1"), Some("d2".to_string()));
    }

    // ---- dispatch_one: nothing queued -----------------------------------------

    #[test]
    fn dispatch_one_on_an_unknown_pane_is_nothing_queued() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let outcome = queue.dispatch_one("nope", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(outcome, DispatchOutcome::NothingQueued);
    }

    #[test]
    fn dispatch_one_twice_in_a_row_without_reenqueue_is_nothing_queued_the_second_time() {
        let queue = DispatchQueue::new();
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let sink = AlwaysSeals;
        let first = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert!(first.is_delivered());
        let second = queue.dispatch_one("pane-1", Some(1_000_000), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(second, DispatchOutcome::NothingQueued);
    }

    // ---- dispatch_one: pacing --------------------------------------------------

    #[test]
    fn dispatch_one_first_ever_send_succeeds_even_with_no_clock() {
        let queue = DispatchQueue::new();
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let sink = AlwaysSeals;
        let outcome = queue.dispatch_one("pane-1", None, &permitted_decision(), &sink, "tester", TS);
        assert!(outcome.is_delivered());
    }

    #[test]
    fn dispatch_one_second_send_too_soon_is_paced() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let _ = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-1", "hi2", 0));
        let outcome = queue.dispatch_one("pane-1", Some(PACING_MS - 1), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(outcome, DispatchOutcome::Paced);
    }

    #[test]
    fn dispatch_one_paced_command_remains_pending_for_a_later_attempt() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let _ = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-1", "hi2", 0));
        let _ = queue.dispatch_one("pane-1", Some(1), &permitted_decision(), &sink, "tester", TS); // paced
        assert_eq!(queue.pending_dispatch_id("pane-1"), Some("d2".to_string()));
        let outcome = queue.dispatch_one("pane-1", Some(PACING_MS), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(outcome.dispatch_id(), Some("d2"));
        assert!(outcome.is_delivered());
    }

    #[test]
    fn dispatch_one_exactly_at_pacing_boundary_is_ready() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let _ = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-1", "hi2", 0));
        let outcome = queue.dispatch_one("pane-1", Some(PACING_MS), &permitted_decision(), &sink, "tester", TS);
        assert!(outcome.is_delivered());
    }

    #[test]
    fn dispatch_one_second_send_with_no_clock_is_paced_fail_safe() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let _ = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-1", "hi2", 0));
        let outcome = queue.dispatch_one("pane-1", None, &permitted_decision(), &sink, "tester", TS);
        assert_eq!(outcome, DispatchOutcome::Paced);
    }

    #[test]
    fn different_panes_pace_independently() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-a", "hi", 0));
        let _ = queue.dispatch_one("pane-a", Some(0), &permitted_decision(), &sink, "tester", TS);
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-b", "hi", 0));
        // pane-b has never been dispatched before: its first attempt is
        // unpaced regardless of pane-a's recent activity.
        let outcome = queue.dispatch_one("pane-b", Some(1), &permitted_decision(), &sink, "tester", TS);
        assert!(outcome.is_delivered());
    }

    // ---- dispatch_one: refusal (SendPermit denied) ----------------------------

    #[test]
    fn dispatch_one_refuses_a_manifest_only_decision_and_sends_zero_bytes() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "rm -rf /", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &refused_decision(), &sink, "tester", TS);
        assert!(outcome.is_refused());
        assert_eq!(outcome.bytes_sent(), 0);
    }

    #[test]
    fn dispatch_one_refusal_mints_a_dispatch_refused_receipt() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let _ = queue.dispatch_one("pane-1", Some(0), &refused_decision(), &sink, "tester", TS);
        assert_eq!(queue.receipt_count(), 1);
        assert_eq!(queue.list_receipt_actions(), vec!["dispatch.refused".to_string()]);
    }

    #[test]
    fn dispatch_one_refuses_blocked_state_even_with_a_hook_source() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let d = decision(AgentState::Blocked, AuthoritySource::Hook);
        let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);
        assert!(outcome.is_refused());
    }

    #[test]
    fn dispatch_one_refuses_unknown_state_even_with_a_hook_source() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let d = decision(AgentState::Unknown, AuthoritySource::Hook);
        let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);
        assert!(outcome.is_refused());
    }

    #[test]
    fn dispatch_one_refusal_does_not_advance_pacing() {
        // A refusal never touches the pane, so it must not consume pacing
        // budget: the very next attempt (even a moment later) must still
        // be treated as this pane's unpaced "first ever send".
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let _ = queue.dispatch_one("pane-1", Some(0), &refused_decision(), &sink, "tester", TS);
        let _ = queue.enqueue(DispatchCommand::new("d2", "pane-1", "hi2", 1));
        let outcome = queue.dispatch_one("pane-1", Some(1), &permitted_decision(), &sink, "tester", TS);
        assert!(outcome.is_delivered());
    }

    // ---- dispatch_one: delivered -----------------------------------------------

    #[test]
    fn dispatch_one_delivers_and_reports_correct_bytes_sent() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hello", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(outcome.bytes_sent(), 5);
    }

    #[test]
    fn dispatch_one_delivered_mints_a_dispatch_sealed_receipt() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let _ = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(queue.list_receipt_actions(), vec!["dispatch.sealed".to_string()]);
    }

    #[test]
    fn dispatch_one_delivered_carries_the_sinks_seal_receipt() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        match outcome {
            DispatchOutcome::Delivered { seal, .. } => {
                assert_eq!(seal.dispatch_id, "d1");
                assert_eq!(seal.receipt_id, "seal-d1");
            }
            other => panic!("expected Delivered, got {other:?}"),
        }
    }

    // ---- dispatch_one: unsealed timeout -----------------------------------------

    #[test]
    fn dispatch_one_unsealed_timeout_mints_a_dispatch_timed_out_receipt() {
        let queue = DispatchQueue::new();
        let sink = NeverSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert!(matches!(outcome, DispatchOutcome::TimedOut { .. }));
        assert_eq!(queue.list_receipt_actions(), vec!["dispatch.timed_out".to_string()]);
    }

    #[test]
    fn dispatch_one_unsealed_timeout_still_reports_bytes_sent() {
        let queue = DispatchQueue::new();
        let sink = NeverSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hello", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert_eq!(outcome.bytes_sent(), 5);
    }

    #[test]
    fn dispatch_one_unsealed_timeout_escalates_priority_from_elapsed_age() {
        let queue = DispatchQueue::new();
        let sink = NeverSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let outcome = queue.dispatch_one("pane-1", Some(1_000_000), &permitted_decision(), &sink, "tester", TS);
        match outcome {
            DispatchOutcome::TimedOut { escalation, .. } => {
                assert_eq!(escalation.priority, crate::attention::Priority::Alarm);
            }
            other => panic!("expected TimedOut, got {other:?}"),
        }
    }

    #[test]
    fn dispatch_one_unsealed_timeout_with_no_clock_never_escalates_the_signal() {
        let queue = DispatchQueue::new();
        let sink = NeverSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let outcome = queue.dispatch_one("pane-1", None, &permitted_decision(), &sink, "tester", TS);
        match outcome {
            DispatchOutcome::TimedOut { escalation, .. } => {
                assert_eq!(escalation.priority, crate::attention::Priority::Info);
            }
            other => panic!("expected TimedOut, got {other:?}"),
        }
    }

    // ---- dispatch_one: sink refused ----------------------------------------------

    #[test]
    fn dispatch_one_sink_refused_mints_a_dispatch_sink_refused_receipt_with_reason() {
        let queue = DispatchQueue::new();
        let sink = RefusingSink;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        match outcome {
            DispatchOutcome::SinkRefused { reason, .. } => assert_eq!(reason, "pane gone"),
            other => panic!("expected SinkRefused, got {other:?}"),
        }
        assert_eq!(queue.list_receipt_actions(), vec!["dispatch.sink_refused".to_string()]);
    }

    // ---- receipt-mint failure (never silently swallowed) -----------------------

    #[test]
    fn a_malformed_ts_on_refusal_surfaces_receipt_mint_failed_never_a_silent_refusal() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &refused_decision(), &sink, "tester", "not-a-timestamp");
        assert!(matches!(outcome, DispatchOutcome::ReceiptMintFailed { .. }));
        assert_eq!(outcome.bytes_sent(), 0);
        assert_eq!(queue.receipt_count(), 0, "a failed mint must not grow the chain");
    }

    #[test]
    fn a_malformed_ts_on_delivery_surfaces_receipt_mint_failed_with_bytes_sent_preserved() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hello", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", "not-a-timestamp");
        assert!(matches!(outcome, DispatchOutcome::ReceiptMintFailed { .. }));
        assert_eq!(outcome.bytes_sent(), 5);
    }

    // ---- receipt chain: composition + verification -------------------------------

    #[test]
    fn receipt_chain_composes_multiple_outcomes_and_verifies() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        for (i, tick) in (0..3).zip([0u64, 200, 400]) {
            let _ = queue.enqueue(DispatchCommand::new(format!("d{i}"), "pane-1", "hi", tick));
            let outcome = queue.dispatch_one("pane-1", Some(tick), &permitted_decision(), &sink, "tester", TS);
            assert!(outcome.is_delivered(), "iteration {i}: {outcome:?}");
        }
        assert_eq!(queue.receipt_count(), 3);
        assert!(queue.verify_receipts().is_ok());
    }

    #[test]
    fn receipt_chain_verify_fails_on_an_empty_chain() {
        let queue = DispatchQueue::new();
        assert!(queue.verify_receipts().is_err());
    }

    // ---- bytes_sent / helper accessors across every variant -----------------------

    #[test]
    fn bytes_sent_is_zero_for_nothing_queued_and_paced() {
        assert_eq!(DispatchOutcome::NothingQueued.bytes_sent(), 0);
        assert_eq!(DispatchOutcome::Paced.bytes_sent(), 0);
    }

    #[test]
    fn dispatch_id_accessor_is_none_for_nothing_queued_and_paced() {
        assert_eq!(DispatchOutcome::NothingQueued.dispatch_id(), None);
        assert_eq!(DispatchOutcome::Paced.dispatch_id(), None);
    }

    #[test]
    fn pacing_constant_is_the_documented_150ms_class_value() {
        assert_eq!(PACING_MS, 150);
    }

    #[test]
    fn is_delivered_and_is_refused_are_mutually_exclusive_for_delivered_outcome() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &permitted_decision(), &sink, "tester", TS);
        assert!(outcome.is_delivered());
        assert!(!outcome.is_refused());
    }

    // ---- HookEvent-driven decisions (mirrors ll-agent's own precedence tests) ------

    #[test]
    fn a_fresh_hook_backed_working_decision_is_delivered() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let hook = HookEvent::new(AgentState::Working, 10, "Stop");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);
        assert!(outcome.is_delivered());
    }

    #[test]
    fn a_stale_hook_falls_back_to_manifest_and_is_refused() {
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("d1", "pane-1", "hi", 0));
        let stale_hook = HookEvent::new(AgentState::Idle, 0, "Stop");
        let d = resolve(Some(&stale_hook), Some(1000), 10, AgentState::Working);
        let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);
        assert!(outcome.is_refused());
    }
}
