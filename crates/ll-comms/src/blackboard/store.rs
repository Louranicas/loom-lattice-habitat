//! T4.1's blackboard store — the mutable, in-process holder of the 12
//! tables ([`super::schema`]'s row types).
//!
//! [`BlackboardStore`] composes one [`KeyedTable`] per upsert-by-key table
//! (`bays`, `panes`, `looms`, `seats`, `tasks`, `dispatch_queue`,
//! `attention_ledger`, `claims_leases`, `service_health`, `consent_audit`) —
//! a `Mutex`-guarded `BTreeMap<String, Row>`, mirroring
//! `ll_daemon::readback::ReadbackLedger`'s locking discipline (recover from a
//! poisoned lock via [`PoisonError::into_inner`] rather than propagate the
//! poison or panic — a prior panicking caller must never wedge every later,
//! otherwise-healthy caller out of the table). `events`
//! ([`super::schema::TableName::is_append_only`]) is a strictly-growing
//! `Vec` with no removal method anywhere on this type — insert-only *by
//! construction of the public API*, not by convention. `receipts` composes
//! [`ll_core::ReceiptChain`] directly (never re-implementing hash-chain
//! linkage or Merkle-checkpoint sealing): its only mutating entry point is
//! [`BlackboardStore::append_receipt`], and — exactly like `events` —
//! no method on this type removes a sealed receipt.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use ll_core::{LatticeReceipt, ReceiptChain};

use super::schema::{
    AttentionLedgerRow, BayRow, ClaimsLeaseRow, ConsentAuditRow, DispatchQueueRow, EventRow, LoomRow, PaneRow,
    ReceiptRow, SeatRow, ServiceHealthRow, TableName, TaskRow,
};

/// The `receipts` table's default Merkle-checkpoint interval — mirrors
/// `ll_daemon`'s `ReadbackLedger`/`ApiState`/`WaitLedger` convention
/// (`CHECKPOINT_INTERVAL = 1_000`), so the blackboard's own hash-chain
/// anchors at the same cadence as every other in-process chain in the
/// lattice.
const CHECKPOINT_INTERVAL: usize = 1_000;

/// A [`BlackboardStore`] operation was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlackboardError {
    /// An insert targeted a key a strictly-insert-only table
    /// ([`TableName::Events`] or [`TableName::Receipts`]) already holds.
    /// Every other table upserts by key instead (see
    /// [`BlackboardStore::upsert_bay`] and its per-table siblings) — only
    /// these two ever reject a duplicate key outright.
    #[error("{table} already has a row keyed '{key}' (insert-only: no upsert path)")]
    DuplicateKey {
        /// The table the duplicate insert targeted.
        table: TableName,
        /// The key that was already present.
        key: String,
    },
    /// The underlying [`ll_core::ReceiptChain`] rejected an operation (a
    /// stringified [`ll_core::CoreError`]) — either
    /// [`BlackboardStore::with_checkpoint_interval`] was built with a zero
    /// interval, or [`BlackboardStore::append_receipt`]'s receipt failed
    /// [`ll_core::LatticeReceipt::validate`].
    #[error("receipts table rejected the operation: {0}")]
    ReceiptChain(String),
}

/// A generic upsert-by-key table: a `Mutex`-guarded `BTreeMap<String, Row>`.
/// Not `pub` — every table this backs is exposed through
/// [`BlackboardStore`]'s own typed, per-table methods, never this generic
/// shape directly (keeps each table's key field name/semantics explicit at
/// the call site instead of behind a generic key-extraction trait).
#[derive(Debug)]
struct KeyedTable<Row> {
    rows: Mutex<BTreeMap<String, Row>>,
}

impl<Row> KeyedTable<Row> {
    /// Builds an empty table.
    fn new() -> Self {
        Self {
            rows: Mutex::new(BTreeMap::new()),
        }
    }

    /// Inserts (or replaces) the row keyed `key`, returning the row it
    /// replaced, if any.
    fn upsert(&self, key: String, row: Row) -> Option<Row> {
        let mut guard = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(key, row)
    }

    /// Removes the row keyed `key`, returning it if present.
    fn remove(&self, key: &str) -> Option<Row> {
        let mut guard = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(key)
    }

    /// Returns the number of rows currently stored.
    fn len(&self) -> usize {
        let guard = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }
}

impl<Row: Clone> KeyedTable<Row> {
    /// Looks up the row keyed `key`, cloning it out from behind the lock.
    fn get(&self, key: &str) -> Option<Row> {
        let guard = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }

    /// Lists every row currently stored, in key order (`BTreeMap` order —
    /// lexicographic by the table's key field, not insertion order).
    fn list(&self) -> Vec<Row> {
        let guard = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        guard.values().cloned().collect()
    }
}

/// Projects a sealed [`LatticeReceipt`] into this table's [`ReceiptRow`]
/// view — composition, never re-derivation: `hash_self` is copied verbatim
/// from whatever [`ll_core::ReceiptChain::append`] already sealed, not
/// recomputed here.
fn receipt_row_from(receipt: LatticeReceipt) -> ReceiptRow {
    ReceiptRow {
        receipt_id: receipt.id.as_str().to_string(),
        action: receipt.action,
        permission_class: receipt.permission_class,
        verdict: receipt.verdict.as_str().to_string(),
        hash_self: receipt.hash_self,
    }
}

/// T4.1's blackboard: the mutable, in-process holder of the lattice's 12
/// tables. See the module docs for the append-only law governing `events`
/// and `receipts`; every other table upserts by its natural key.
#[derive(Debug)]
pub struct BlackboardStore {
    bays: KeyedTable<BayRow>,
    panes: KeyedTable<PaneRow>,
    looms: KeyedTable<LoomRow>,
    seats: KeyedTable<SeatRow>,
    tasks: KeyedTable<TaskRow>,
    dispatch_queue: KeyedTable<DispatchQueueRow>,
    attention_ledger: KeyedTable<AttentionLedgerRow>,
    claims_leases: KeyedTable<ClaimsLeaseRow>,
    service_health: KeyedTable<ServiceHealthRow>,
    consent_audit: KeyedTable<ConsentAuditRow>,
    events: Mutex<Vec<EventRow>>,
    receipts: Mutex<ReceiptChain>,
}

impl Default for BlackboardStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BlackboardStore {
    /// Builds every keyed table's empty backing store plus an empty
    /// `events` log, given an already-constructed `receipts` chain.
    fn build(receipts: ReceiptChain) -> Self {
        Self {
            bays: KeyedTable::new(),
            panes: KeyedTable::new(),
            looms: KeyedTable::new(),
            seats: KeyedTable::new(),
            tasks: KeyedTable::new(),
            dispatch_queue: KeyedTable::new(),
            attention_ledger: KeyedTable::new(),
            claims_leases: KeyedTable::new(),
            service_health: KeyedTable::new(),
            consent_audit: KeyedTable::new(),
            events: Mutex::new(Vec::new()),
            receipts: Mutex::new(receipts),
        }
    }

    /// Builds an empty blackboard: every table starts empty, and `receipts`
    /// anchors a Merkle checkpoint every [`CHECKPOINT_INTERVAL`] receipts.
    #[must_use]
    pub fn new() -> Self {
        let Ok(chain) = ReceiptChain::new(CHECKPOINT_INTERVAL) else {
            unreachable!("CHECKPOINT_INTERVAL is a fixed non-zero constant");
        };
        Self::build(chain)
    }

    /// Builds an empty blackboard whose `receipts` table anchors a Merkle
    /// checkpoint every `checkpoint_interval` receipts instead of the
    /// default [`CHECKPOINT_INTERVAL`] — primarily useful for tests that
    /// want to exercise anchor-minting without appending a thousand
    /// receipts first.
    ///
    /// # Errors
    ///
    /// Returns [`BlackboardError::ReceiptChain`] if `checkpoint_interval` is
    /// zero (the same rule [`ll_core::ReceiptChain::new`] enforces).
    pub fn with_checkpoint_interval(checkpoint_interval: usize) -> Result<Self, BlackboardError> {
        let chain =
            ReceiptChain::new(checkpoint_interval).map_err(|err| BlackboardError::ReceiptChain(err.to_string()))?;
        Ok(Self::build(chain))
    }

    // ---- bays ---------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by [`BayRow::bay_id`]. Returns the
    /// row it replaced, if any.
    pub fn upsert_bay(&self, row: BayRow) -> Option<BayRow> {
        let key = row.bay_id.clone();
        self.bays.upsert(key, row)
    }

    /// Looks up a bay row by id.
    #[must_use]
    pub fn get_bay(&self, bay_id: &str) -> Option<BayRow> {
        self.bays.get(bay_id)
    }

    /// Removes a bay row by id, returning it if present.
    pub fn remove_bay(&self, bay_id: &str) -> Option<BayRow> {
        self.bays.remove(bay_id)
    }

    /// Lists every bay row currently stored.
    #[must_use]
    pub fn list_bays(&self) -> Vec<BayRow> {
        self.bays.list()
    }

    /// Returns the number of bay rows currently stored.
    #[must_use]
    pub fn bay_count(&self) -> usize {
        self.bays.len()
    }

    // ---- panes ----------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by [`PaneRow::pane_id`]. Returns the
    /// row it replaced, if any.
    pub fn upsert_pane(&self, row: PaneRow) -> Option<PaneRow> {
        let key = row.pane_id.clone();
        self.panes.upsert(key, row)
    }

    /// Looks up a pane row by id.
    #[must_use]
    pub fn get_pane(&self, pane_id: &str) -> Option<PaneRow> {
        self.panes.get(pane_id)
    }

    /// Removes a pane row by id, returning it if present.
    pub fn remove_pane(&self, pane_id: &str) -> Option<PaneRow> {
        self.panes.remove(pane_id)
    }

    /// Lists every pane row currently stored.
    #[must_use]
    pub fn list_panes(&self) -> Vec<PaneRow> {
        self.panes.list()
    }

    /// Returns the number of pane rows currently stored.
    #[must_use]
    pub fn pane_count(&self) -> usize {
        self.panes.len()
    }

    // ---- looms ----------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by [`LoomRow::loom_id`]. Returns the
    /// row it replaced, if any.
    pub fn upsert_loom(&self, row: LoomRow) -> Option<LoomRow> {
        let key = row.loom_id.clone();
        self.looms.upsert(key, row)
    }

    /// Looks up a loom row by id.
    #[must_use]
    pub fn get_loom(&self, loom_id: &str) -> Option<LoomRow> {
        self.looms.get(loom_id)
    }

    /// Removes a loom row by id, returning it if present.
    pub fn remove_loom(&self, loom_id: &str) -> Option<LoomRow> {
        self.looms.remove(loom_id)
    }

    /// Lists every loom row currently stored.
    #[must_use]
    pub fn list_looms(&self) -> Vec<LoomRow> {
        self.looms.list()
    }

    /// Returns the number of loom rows currently stored.
    #[must_use]
    pub fn loom_count(&self) -> usize {
        self.looms.len()
    }

    // ---- seats ------------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by [`SeatRow::seat_id`]. Returns the
    /// row it replaced, if any.
    pub fn upsert_seat(&self, row: SeatRow) -> Option<SeatRow> {
        let key = row.seat_id.clone();
        self.seats.upsert(key, row)
    }

    /// Looks up a seat row by id.
    #[must_use]
    pub fn get_seat(&self, seat_id: &str) -> Option<SeatRow> {
        self.seats.get(seat_id)
    }

    /// Removes a seat row by id, returning it if present.
    pub fn remove_seat(&self, seat_id: &str) -> Option<SeatRow> {
        self.seats.remove(seat_id)
    }

    /// Lists every seat row currently stored.
    #[must_use]
    pub fn list_seats(&self) -> Vec<SeatRow> {
        self.seats.list()
    }

    /// Returns the number of seat rows currently stored.
    #[must_use]
    pub fn seat_count(&self) -> usize {
        self.seats.len()
    }

    // ---- tasks ------------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by [`TaskRow::task_id`]. Returns the
    /// row it replaced, if any.
    pub fn upsert_task(&self, row: TaskRow) -> Option<TaskRow> {
        let key = row.task_id.clone();
        self.tasks.upsert(key, row)
    }

    /// Looks up a task row by id.
    #[must_use]
    pub fn get_task(&self, task_id: &str) -> Option<TaskRow> {
        self.tasks.get(task_id)
    }

    /// Removes a task row by id, returning it if present.
    pub fn remove_task(&self, task_id: &str) -> Option<TaskRow> {
        self.tasks.remove(task_id)
    }

    /// Lists every task row currently stored.
    #[must_use]
    pub fn list_tasks(&self) -> Vec<TaskRow> {
        self.tasks.list()
    }

    /// Returns the number of task rows currently stored.
    #[must_use]
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    // ---- dispatch_queue -----------------------------------------------------------

    /// Inserts or replaces `row`, keyed by
    /// [`DispatchQueueRow::dispatch_id`]. Returns the row it replaced, if
    /// any.
    pub fn upsert_dispatch(&self, row: DispatchQueueRow) -> Option<DispatchQueueRow> {
        let key = row.dispatch_id.clone();
        self.dispatch_queue.upsert(key, row)
    }

    /// Looks up a dispatch-queue row by id.
    #[must_use]
    pub fn get_dispatch(&self, dispatch_id: &str) -> Option<DispatchQueueRow> {
        self.dispatch_queue.get(dispatch_id)
    }

    /// Removes a dispatch-queue row by id, returning it if present.
    pub fn remove_dispatch(&self, dispatch_id: &str) -> Option<DispatchQueueRow> {
        self.dispatch_queue.remove(dispatch_id)
    }

    /// Lists every dispatch-queue row currently stored.
    #[must_use]
    pub fn list_dispatch_queue(&self) -> Vec<DispatchQueueRow> {
        self.dispatch_queue.list()
    }

    /// Returns the number of dispatch-queue rows currently stored.
    #[must_use]
    pub fn dispatch_count(&self) -> usize {
        self.dispatch_queue.len()
    }

    // ---- attention_ledger ---------------------------------------------------------

    /// Inserts or replaces `row`, keyed by
    /// [`AttentionLedgerRow::pane_id`]. Returns the row it replaced, if
    /// any. Distinct from [`crate::attention::AttentionLedger`] (the T3.3
    /// in-memory ledger this table persists a durable mirror of) — this
    /// method only ever stores whatever row it is handed.
    pub fn upsert_attention_row(&self, row: AttentionLedgerRow) -> Option<AttentionLedgerRow> {
        let key = row.pane_id.clone();
        self.attention_ledger.upsert(key, row)
    }

    /// Looks up an attention-ledger row by pane id.
    #[must_use]
    pub fn get_attention_row(&self, pane_id: &str) -> Option<AttentionLedgerRow> {
        self.attention_ledger.get(pane_id)
    }

    /// Removes an attention-ledger row by pane id, returning it if present.
    pub fn remove_attention_row(&self, pane_id: &str) -> Option<AttentionLedgerRow> {
        self.attention_ledger.remove(pane_id)
    }

    /// Lists every attention-ledger row currently stored.
    #[must_use]
    pub fn list_attention_rows(&self) -> Vec<AttentionLedgerRow> {
        self.attention_ledger.list()
    }

    /// Returns the number of attention-ledger rows currently stored.
    #[must_use]
    pub fn attention_row_count(&self) -> usize {
        self.attention_ledger.len()
    }

    // ---- claims_leases --------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by [`ClaimsLeaseRow::lease_id`].
    /// Returns the row it replaced, if any. ARMING LAW: this method (and
    /// this whole table) mirrors an already-performed atuin-KV **read** —
    /// nothing in this crate writes `factory.authorize.*` state; callers
    /// supply `row.arming_state` from their own out-of-band read.
    ///
    /// # Trust boundary (P4 HIGH-1 note, non-blocking)
    ///
    /// This method performs **no** validation of `row.arming_state` or
    /// `row.arming_key` — it stores exactly whatever it is handed, "armed"
    /// included. That is by design: the row's *content* is not the trust
    /// boundary here, *possession of a `&BlackboardStore` handle* is.
    /// `BlackboardStore` is daemon-owned; the daemon process is the only
    /// intended caller of `upsert_claims_lease` (mirroring its own
    /// out-of-band `atuin kv get factory.authorize.*` read), and it is the
    /// daemon's process/handle containment — never a check inside this
    /// method — that keeps arbitrary in-process code from calling this and
    /// self-arming. This is documentary, not enforced by the type system:
    /// anything holding a `&BlackboardStore` can upsert any row it likes.
    /// The load-bearing enforcement lives one layer up, in
    /// [`crate::consent::envelope`]'s law 2 and its `pub(crate)` seal
    /// (`ArmedExternalWrite`/`decide` cannot be reached from outside this
    /// crate at all) — [`crate::consent::admit`] is the only path that ever
    /// turns a stored row into an admission decision, and it always reads
    /// the row back out of the store itself rather than trusting a caller's
    /// copy. Left `pub` (not narrowed to `pub(crate)`): a workspace grep at
    /// the time of this note found zero non-test external callers today,
    /// but this method's own doc has always framed the daemon (a sibling
    /// crate, not yet wired as of P4) as its intended caller — narrowing it
    /// now would have to be reversed at that wiring step for no security
    /// gain, since the enforcement this crate can actually make load-bearing
    /// lives in `consent::envelope`, not here.
    pub fn upsert_claims_lease(&self, row: ClaimsLeaseRow) -> Option<ClaimsLeaseRow> {
        let key = row.lease_id.clone();
        self.claims_leases.upsert(key, row)
    }

    /// Looks up a claims-lease row by id.
    #[must_use]
    pub fn get_claims_lease(&self, lease_id: &str) -> Option<ClaimsLeaseRow> {
        self.claims_leases.get(lease_id)
    }

    /// Removes a claims-lease row by id, returning it if present.
    pub fn remove_claims_lease(&self, lease_id: &str) -> Option<ClaimsLeaseRow> {
        self.claims_leases.remove(lease_id)
    }

    /// Lists every claims-lease row currently stored.
    #[must_use]
    pub fn list_claims_leases(&self) -> Vec<ClaimsLeaseRow> {
        self.claims_leases.list()
    }

    /// Returns the number of claims-lease rows currently stored.
    #[must_use]
    pub fn claims_lease_count(&self) -> usize {
        self.claims_leases.len()
    }

    // ---- service_health -------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by
    /// [`ServiceHealthRow::bridge_id`]. Returns the row it replaced, if
    /// any.
    pub fn upsert_service_health(&self, row: ServiceHealthRow) -> Option<ServiceHealthRow> {
        let key = row.bridge_id.clone();
        self.service_health.upsert(key, row)
    }

    /// Looks up a service-health row by bridge id.
    #[must_use]
    pub fn get_service_health(&self, bridge_id: &str) -> Option<ServiceHealthRow> {
        self.service_health.get(bridge_id)
    }

    /// Removes a service-health row by bridge id, returning it if present.
    pub fn remove_service_health(&self, bridge_id: &str) -> Option<ServiceHealthRow> {
        self.service_health.remove(bridge_id)
    }

    /// Lists every service-health row currently stored.
    #[must_use]
    pub fn list_service_health(&self) -> Vec<ServiceHealthRow> {
        self.service_health.list()
    }

    /// Returns the number of service-health rows currently stored.
    #[must_use]
    pub fn service_health_count(&self) -> usize {
        self.service_health.len()
    }

    // ---- consent_audit --------------------------------------------------------------

    /// Inserts or replaces `row`, keyed by
    /// [`ConsentAuditRow::decision_id`]. Returns the row it replaced, if
    /// any.
    pub fn upsert_consent_audit(&self, row: ConsentAuditRow) -> Option<ConsentAuditRow> {
        let key = row.decision_id.clone();
        self.consent_audit.upsert(key, row)
    }

    /// Looks up a consent-audit row by decision id.
    #[must_use]
    pub fn get_consent_audit(&self, decision_id: &str) -> Option<ConsentAuditRow> {
        self.consent_audit.get(decision_id)
    }

    /// Removes a consent-audit row by decision id, returning it if present.
    pub fn remove_consent_audit(&self, decision_id: &str) -> Option<ConsentAuditRow> {
        self.consent_audit.remove(decision_id)
    }

    /// Lists every consent-audit row currently stored.
    #[must_use]
    pub fn list_consent_audit(&self) -> Vec<ConsentAuditRow> {
        self.consent_audit.list()
    }

    /// Returns the number of consent-audit rows currently stored.
    #[must_use]
    pub fn consent_audit_count(&self) -> usize {
        self.consent_audit.len()
    }

    // ---- events (append-only) -------------------------------------------------------

    /// Appends `row` to the append-only `events` log, keyed by
    /// [`EventRow::event_id`]. **No removal method for `events` exists
    /// anywhere on this type** — insert-only by construction of this public
    /// API, not by convention.
    ///
    /// # Errors
    ///
    /// Returns [`BlackboardError::DuplicateKey`] if an event with the same
    /// `event_id` has already been appended.
    pub fn append_event(&self, row: EventRow) -> Result<(), BlackboardError> {
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.iter().any(|existing| existing.event_id == row.event_id) {
            return Err(BlackboardError::DuplicateKey {
                table: TableName::Events,
                key: row.event_id,
            });
        }
        guard.push(row);
        Ok(())
    }

    /// Lists every event appended so far, in append order.
    #[must_use]
    pub fn list_events(&self) -> Vec<EventRow> {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }

    /// Returns the number of events appended so far.
    #[must_use]
    pub fn event_count(&self) -> usize {
        self.events.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    // ---- receipts (hash-chain, append-only) -----------------------------------------

    /// Appends `receipt` to the `receipts` hash-chain — composing
    /// [`ll_core::ReceiptChain::append`] (never re-implementing hash
    /// linkage or Merkle-checkpoint sealing) — then projects the now-sealed
    /// receipt into this table's [`ReceiptRow`] view. **No removal method
    /// for `receipts` exists anywhere on this type** — append-only by the
    /// underlying chain's own construction, exactly like `events`.
    ///
    /// # Errors
    ///
    /// Returns [`BlackboardError::DuplicateKey`] if a receipt with the same
    /// id has already been appended to this chain, or
    /// [`BlackboardError::ReceiptChain`] if [`ll_core::ReceiptChain::append`]
    /// rejects `receipt` (e.g. it fails [`ll_core::LatticeReceipt::validate`]).
    pub fn append_receipt(&self, receipt: LatticeReceipt) -> Result<ReceiptRow, BlackboardError> {
        let mut guard = self.receipts.lock().unwrap_or_else(PoisonError::into_inner);
        let duplicate = guard.receipts().iter().any(|existing| existing.id == receipt.id);
        if duplicate {
            return Err(BlackboardError::DuplicateKey {
                table: TableName::Receipts,
                key: receipt.id.as_str().to_string(),
            });
        }
        let outcome = guard.append(receipt).map_err(|err| BlackboardError::ReceiptChain(err.to_string()))?;
        let sealed = guard.receipts().get(outcome.index).cloned();
        drop(guard);
        sealed
            .map(receipt_row_from)
            .ok_or_else(|| BlackboardError::ReceiptChain("receipt vanished immediately after being sealed".to_string()))
    }

    /// Lists every entry currently sealed in the `receipts` chain — plain
    /// receipts and any Merkle-checkpoint anchors
    /// [`ll_core::ReceiptChain::append`] interleaved — projected into this
    /// table's [`ReceiptRow`] view, in chain order.
    #[must_use]
    pub fn list_receipts(&self) -> Vec<ReceiptRow> {
        let guard = self.receipts.lock().unwrap_or_else(PoisonError::into_inner);
        guard.receipts().iter().cloned().map(receipt_row_from).collect()
    }

    /// Looks up a single sealed receipt by id in the authoritative
    /// `receipts` hash-chain, or `None` if no receipt with that id has ever
    /// been sealed here.
    ///
    /// # P4 HIGH-B (closed): the sole receipt-authority lookup
    ///
    /// This is the **only** channel [`crate::consent::admit`] consults to
    /// ground an `evolution_apply` admission — `admit` takes a caller-
    /// supplied `evolution_receipt_id: Option<&str>` (a bare identifier, not
    /// a `ReceiptRow` value or an already-built
    /// [`crate::consent::envelope::EvolutionApplyBundle`]) and resolves the
    /// actual row through this method. A caller can hand-build any
    /// `ReceiptRow` value it likes (the type has public fields, for
    /// legitimate serialization/wire use elsewhere), but that forged value
    /// is never what `admit` reads: `admit` reads back *this chain's own*
    /// sealed entry for the id, which only exists if it was actually
    /// [`BlackboardStore::append_receipt`]ed — the same "the store decides,
    /// never the caller's copy" pattern
    /// [`BlackboardStore::get_claims_lease`] already establishes for arming.
    #[must_use]
    pub fn get_receipt(&self, receipt_id: &str) -> Option<ReceiptRow> {
        let guard = self.receipts.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .receipts()
            .iter()
            .find(|receipt| receipt.id.as_str() == receipt_id)
            .cloned()
            .map(receipt_row_from)
    }

    /// Returns the number of entries (receipts plus any anchors) currently
    /// sealed in the `receipts` chain.
    #[must_use]
    pub fn receipt_count(&self) -> usize {
        self.receipts.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Verifies the `receipts` hash-chain from genesis — composes
    /// [`ll_core::ReceiptChain::verify_full`].
    ///
    /// # Errors
    ///
    /// Returns the stringified [`ll_core::CoreError`] from
    /// [`ll_core::ReceiptChain::verify_full`] if the chain is empty or its
    /// hash-linkage/Merkle-root verification fails.
    pub fn verify_receipts(&self) -> Result<(), String> {
        let guard = self.receipts.lock().unwrap_or_else(PoisonError::into_inner);
        guard.verify_full().map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};

    use super::{BlackboardError, BlackboardStore};
    use crate::attention::Priority;
    use crate::blackboard::schema::{
        AttentionLedgerRow, BayRow, ClaimsLeaseRow, ConsentAuditRow, DispatchQueueRow, EventRow, LoomRow, PaneRow,
        SeatRow, ServiceHealthRow, TableName, TaskRow,
    };

    const TS: &str = "2026-07-07T00:00:00Z";

    fn receipt(id: &str) -> LatticeReceipt {
        LatticeReceipt::new(
            ReceiptId::new(id).expect("valid id"),
            TS,
            "tester",
            "test.action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![Evidence::new("kind", "value")],
        )
        .expect("valid receipt")
    }

    // ---- construction ---------------------------------------------------------

    #[test]
    fn new_store_has_zero_rows_everywhere() {
        let store = BlackboardStore::new();
        assert_eq!(store.bay_count(), 0);
        assert_eq!(store.pane_count(), 0);
        assert_eq!(store.loom_count(), 0);
        assert_eq!(store.seat_count(), 0);
        assert_eq!(store.task_count(), 0);
        assert_eq!(store.dispatch_count(), 0);
        assert_eq!(store.attention_row_count(), 0);
        assert_eq!(store.claims_lease_count(), 0);
        assert_eq!(store.service_health_count(), 0);
        assert_eq!(store.consent_audit_count(), 0);
        assert_eq!(store.event_count(), 0);
        assert_eq!(store.receipt_count(), 0);
    }

    #[test]
    fn default_builds_an_empty_store_too() {
        let store = BlackboardStore::default();
        assert_eq!(store.bay_count(), 0);
        assert_eq!(store.receipt_count(), 0);
    }

    #[test]
    fn with_checkpoint_interval_rejects_zero() {
        let err = BlackboardStore::with_checkpoint_interval(0).expect_err("must fail");
        assert!(matches!(err, BlackboardError::ReceiptChain(_)));
    }

    #[test]
    fn with_checkpoint_interval_accepts_a_positive_value() {
        assert!(BlackboardStore::with_checkpoint_interval(4).is_ok());
    }

    // ---- bays: round trip / upsert / remove ------------------------------------

    #[test]
    fn bay_round_trip() {
        let store = BlackboardStore::new();
        let row = BayRow {
            bay_id: "bay-1".to_string(),
            permission_envelope: PermissionClass::Read,
            alarm_budget: 3,
            manifest_validated: true,
        };
        assert_eq!(store.upsert_bay(row.clone()), None);
        assert_eq!(store.get_bay("bay-1"), Some(row.clone()));
        assert_eq!(store.list_bays(), vec![row]);
        assert_eq!(store.bay_count(), 1);
    }

    #[test]
    fn bay_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        let first = BayRow {
            bay_id: "bay-1".to_string(),
            permission_envelope: PermissionClass::Read,
            alarm_budget: 3,
            manifest_validated: false,
        };
        let second = BayRow {
            manifest_validated: true,
            alarm_budget: 5,
            ..first.clone()
        };
        let replaced = store.upsert_bay(first);
        assert_eq!(replaced, None);
        let replaced = store.upsert_bay(second.clone());
        assert_eq!(replaced.map(|r| r.alarm_budget), Some(3));
        assert_eq!(store.bay_count(), 1);
        assert_eq!(store.get_bay("bay-1"), Some(second));
    }

    #[test]
    fn bay_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        let row = BayRow {
            bay_id: "bay-1".to_string(),
            permission_envelope: PermissionClass::Read,
            alarm_budget: 1,
            manifest_validated: false,
        };
        store.upsert_bay(row.clone());
        assert_eq!(store.remove_bay("bay-1"), Some(row));
        assert_eq!(store.get_bay("bay-1"), None);
        assert_eq!(store.remove_bay("bay-1"), None);
        assert_eq!(store.get_bay("unknown"), None);
    }

    // ---- panes ------------------------------------------------------------------

    fn pane(id: &str, bay: &str) -> PaneRow {
        PaneRow {
            pane_id: id.to_string(),
            bay_id: bay.to_string(),
            slot: 0,
            friendly_name: "pane".to_string(),
            foreground_process: None,
            locked: false,
        }
    }

    #[test]
    fn pane_round_trip() {
        let store = BlackboardStore::new();
        let row = pane("pane-1", "bay-1");
        store.upsert_pane(row.clone());
        assert_eq!(store.get_pane("pane-1"), Some(row.clone()));
        assert_eq!(store.list_panes(), vec![row]);
        assert_eq!(store.pane_count(), 1);
    }

    #[test]
    fn pane_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_pane(pane("pane-1", "bay-1"));
        let mut updated = pane("pane-1", "bay-1");
        updated.locked = true;
        store.upsert_pane(updated.clone());
        assert_eq!(store.pane_count(), 1);
        assert_eq!(store.get_pane("pane-1"), Some(updated));
    }

    #[test]
    fn pane_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_pane(pane("pane-1", "bay-1"));
        assert!(store.remove_pane("pane-1").is_some());
        assert_eq!(store.remove_pane("pane-1"), None);
        assert_eq!(store.get_pane("pane-1"), None);
    }

    // ---- looms ------------------------------------------------------------------

    fn loom(id: &str) -> LoomRow {
        LoomRow {
            loom_id: id.to_string(),
            contract_hash: "hash".to_string(),
            genome_ref: "genome".to_string(),
            lifecycle_state: "drafted".to_string(),
            seat_pane_id: None,
            actuator: "zellij".to_string(),
        }
    }

    #[test]
    fn loom_round_trip() {
        let store = BlackboardStore::new();
        let row = loom("loom-1");
        store.upsert_loom(row.clone());
        assert_eq!(store.get_loom("loom-1"), Some(row.clone()));
        assert_eq!(store.list_looms(), vec![row]);
        assert_eq!(store.loom_count(), 1);
    }

    #[test]
    fn loom_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_loom(loom("loom-1"));
        let mut updated = loom("loom-1");
        updated.lifecycle_state = "seated".to_string();
        updated.seat_pane_id = Some("pane-1".to_string());
        store.upsert_loom(updated.clone());
        assert_eq!(store.loom_count(), 1);
        assert_eq!(store.get_loom("loom-1"), Some(updated));
    }

    #[test]
    fn loom_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_loom(loom("loom-1"));
        assert!(store.remove_loom("loom-1").is_some());
        assert_eq!(store.remove_loom("loom-1"), None);
        assert_eq!(store.get_loom("nope"), None);
    }

    // ---- seats ------------------------------------------------------------------

    fn seat(id: &str) -> SeatRow {
        SeatRow {
            seat_id: id.to_string(),
            loom_id: "loom-1".to_string(),
            pane_id: "pane-1".to_string(),
            actuator: "zellij".to_string(),
            seated_at: TS.to_string(),
            unseated_at: None,
        }
    }

    #[test]
    fn seat_round_trip() {
        let store = BlackboardStore::new();
        let row = seat("seat-1");
        store.upsert_seat(row.clone());
        assert_eq!(store.get_seat("seat-1"), Some(row.clone()));
        assert_eq!(store.list_seats(), vec![row]);
        assert_eq!(store.seat_count(), 1);
    }

    #[test]
    fn seat_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_seat(seat("seat-1"));
        let mut updated = seat("seat-1");
        updated.unseated_at = Some(TS.to_string());
        store.upsert_seat(updated.clone());
        assert_eq!(store.seat_count(), 1);
        assert_eq!(store.get_seat("seat-1"), Some(updated));
    }

    #[test]
    fn seat_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_seat(seat("seat-1"));
        assert!(store.remove_seat("seat-1").is_some());
        assert_eq!(store.remove_seat("seat-1"), None);
        assert_eq!(store.get_seat("nope"), None);
    }

    // ---- tasks ------------------------------------------------------------------

    fn task(id: &str) -> TaskRow {
        TaskRow {
            task_id: id.to_string(),
            spec: "spec".to_string(),
            acceptance: "acceptance".to_string(),
            owner_loom_id: None,
            state: "queued".to_string(),
            receipt_ids: vec![],
        }
    }

    #[test]
    fn task_round_trip() {
        let store = BlackboardStore::new();
        let row = task("task-1");
        store.upsert_task(row.clone());
        assert_eq!(store.get_task("task-1"), Some(row.clone()));
        assert_eq!(store.list_tasks(), vec![row]);
        assert_eq!(store.task_count(), 1);
    }

    #[test]
    fn task_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_task(task("task-1"));
        let mut updated = task("task-1");
        updated.state = "in_progress".to_string();
        updated.owner_loom_id = Some("loom-1".to_string());
        store.upsert_task(updated.clone());
        assert_eq!(store.task_count(), 1);
        assert_eq!(store.get_task("task-1"), Some(updated));
    }

    #[test]
    fn task_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_task(task("task-1"));
        assert!(store.remove_task("task-1").is_some());
        assert_eq!(store.remove_task("task-1"), None);
        assert_eq!(store.get_task("nope"), None);
    }

    // ---- dispatch_queue -----------------------------------------------------------

    fn dispatch(id: &str) -> DispatchQueueRow {
        DispatchQueueRow {
            dispatch_id: id.to_string(),
            task_id: Some("task-1".to_string()),
            seat_id: Some("seat-1".to_string()),
            sealed: false,
            queued_at: TS.to_string(),
            pacing_ms: 150,
        }
    }

    #[test]
    fn dispatch_round_trip() {
        let store = BlackboardStore::new();
        let row = dispatch("dispatch-1");
        store.upsert_dispatch(row.clone());
        assert_eq!(store.get_dispatch("dispatch-1"), Some(row.clone()));
        assert_eq!(store.list_dispatch_queue(), vec![row]);
        assert_eq!(store.dispatch_count(), 1);
    }

    #[test]
    fn dispatch_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_dispatch(dispatch("dispatch-1"));
        let mut updated = dispatch("dispatch-1");
        updated.sealed = true;
        store.upsert_dispatch(updated.clone());
        assert_eq!(store.dispatch_count(), 1);
        assert_eq!(store.get_dispatch("dispatch-1"), Some(updated));
    }

    #[test]
    fn dispatch_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_dispatch(dispatch("dispatch-1"));
        assert!(store.remove_dispatch("dispatch-1").is_some());
        assert_eq!(store.remove_dispatch("dispatch-1"), None);
        assert_eq!(store.get_dispatch("nope"), None);
    }

    // ---- attention_ledger ---------------------------------------------------------

    fn attention_row(pane_id: &str) -> AttentionLedgerRow {
        AttentionLedgerRow {
            pane_id: pane_id.to_string(),
            bay_id: "bay-1".to_string(),
            priority: Priority::Info,
            source: "hook".to_string(),
            seen: false,
            acked: false,
            silence_receipt_id: None,
        }
    }

    #[test]
    fn attention_row_round_trip() {
        let store = BlackboardStore::new();
        let row = attention_row("pane-1");
        store.upsert_attention_row(row.clone());
        assert_eq!(store.get_attention_row("pane-1"), Some(row.clone()));
        assert_eq!(store.list_attention_rows(), vec![row]);
        assert_eq!(store.attention_row_count(), 1);
    }

    #[test]
    fn attention_row_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_attention_row(attention_row("pane-1"));
        let mut updated = attention_row("pane-1");
        updated.priority = Priority::Alarm;
        updated.acked = true;
        store.upsert_attention_row(updated.clone());
        assert_eq!(store.attention_row_count(), 1);
        assert_eq!(store.get_attention_row("pane-1"), Some(updated));
    }

    #[test]
    fn attention_row_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_attention_row(attention_row("pane-1"));
        assert!(store.remove_attention_row("pane-1").is_some());
        assert_eq!(store.remove_attention_row("pane-1"), None);
        assert_eq!(store.get_attention_row("nope"), None);
    }

    // ---- claims_leases --------------------------------------------------------------

    fn claims_lease(id: &str) -> ClaimsLeaseRow {
        ClaimsLeaseRow {
            lease_id: id.to_string(),
            campaign: "loomlattice-habitat".to_string(),
            holder: "fiber-t4.1".to_string(),
            arming_key: Some("factory.authorize.loomlattice-habitat".to_string()),
            arming_state: "armed".to_string(),
        }
    }

    #[test]
    fn claims_lease_round_trip() {
        let store = BlackboardStore::new();
        let row = claims_lease("lease-1");
        store.upsert_claims_lease(row.clone());
        assert_eq!(store.get_claims_lease("lease-1"), Some(row.clone()));
        assert_eq!(store.list_claims_leases(), vec![row]);
        assert_eq!(store.claims_lease_count(), 1);
    }

    #[test]
    fn claims_lease_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_claims_lease(claims_lease("lease-1"));
        let mut updated = claims_lease("lease-1");
        updated.arming_state = "unset".to_string();
        store.upsert_claims_lease(updated.clone());
        assert_eq!(store.claims_lease_count(), 1);
        assert_eq!(store.get_claims_lease("lease-1"), Some(updated));
    }

    #[test]
    fn claims_lease_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_claims_lease(claims_lease("lease-1"));
        assert!(store.remove_claims_lease("lease-1").is_some());
        assert_eq!(store.remove_claims_lease("lease-1"), None);
        assert_eq!(store.get_claims_lease("nope"), None);
    }

    // ---- service_health -------------------------------------------------------------

    fn service_health(bridge_id: &str) -> ServiceHealthRow {
        ServiceHealthRow {
            bridge_id: bridge_id.to_string(),
            state: "healthy".to_string(),
            latency_ms: Some(12),
            breaker_state: "closed".to_string(),
            last_receipt_id: None,
        }
    }

    #[test]
    fn service_health_round_trip() {
        let store = BlackboardStore::new();
        let row = service_health("orac");
        store.upsert_service_health(row.clone());
        assert_eq!(store.get_service_health("orac"), Some(row.clone()));
        assert_eq!(store.list_service_health(), vec![row]);
        assert_eq!(store.service_health_count(), 1);
    }

    #[test]
    fn service_health_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_service_health(service_health("orac"));
        let mut updated = service_health("orac");
        updated.state = "degraded".to_string();
        updated.breaker_state = "open".to_string();
        store.upsert_service_health(updated.clone());
        assert_eq!(store.service_health_count(), 1);
        assert_eq!(store.get_service_health("orac"), Some(updated));
    }

    #[test]
    fn service_health_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_service_health(service_health("orac"));
        assert!(store.remove_service_health("orac").is_some());
        assert_eq!(store.remove_service_health("orac"), None);
        assert_eq!(store.get_service_health("nope"), None);
    }

    // ---- consent_audit --------------------------------------------------------------

    fn consent_audit(id: &str) -> ConsentAuditRow {
        ConsentAuditRow {
            decision_id: id.to_string(),
            bay_id: "bay-1".to_string(),
            permission_class: PermissionClass::Read,
            decision: "auto".to_string(),
            reason: None,
        }
    }

    #[test]
    fn consent_audit_round_trip() {
        let store = BlackboardStore::new();
        let row = consent_audit("decision-1");
        store.upsert_consent_audit(row.clone());
        assert_eq!(store.get_consent_audit("decision-1"), Some(row.clone()));
        assert_eq!(store.list_consent_audit(), vec![row]);
        assert_eq!(store.consent_audit_count(), 1);
    }

    #[test]
    fn consent_audit_upsert_replaces_by_key() {
        let store = BlackboardStore::new();
        store.upsert_consent_audit(consent_audit("decision-1"));
        let mut updated = consent_audit("decision-1");
        updated.decision = "refused".to_string();
        updated.reason = Some("bay envelope violation".to_string());
        store.upsert_consent_audit(updated.clone());
        assert_eq!(store.consent_audit_count(), 1);
        assert_eq!(store.get_consent_audit("decision-1"), Some(updated));
    }

    #[test]
    fn consent_audit_remove_and_missing_lookup() {
        let store = BlackboardStore::new();
        store.upsert_consent_audit(consent_audit("decision-1"));
        assert!(store.remove_consent_audit("decision-1").is_some());
        assert_eq!(store.remove_consent_audit("decision-1"), None);
        assert_eq!(store.get_consent_audit("nope"), None);
    }

    // ---- events: append-only enforcement ---------------------------------------------

    fn event(id: &str) -> EventRow {
        EventRow {
            event_id: id.to_string(),
            topic: "lattice://spine".to_string(),
            ts: TS.to_string(),
            payload_summary: "seat re-registered".to_string(),
        }
    }

    #[test]
    fn event_append_and_list_round_trip() {
        let store = BlackboardStore::new();
        store.append_event(event("evt-1")).expect("appends");
        assert_eq!(store.list_events(), vec![event("evt-1")]);
        assert_eq!(store.event_count(), 1);
    }

    #[test]
    fn events_preserve_append_order() {
        let store = BlackboardStore::new();
        store.append_event(event("evt-1")).expect("appends");
        store.append_event(event("evt-2")).expect("appends");
        store.append_event(event("evt-3")).expect("appends");
        let ids: Vec<String> = store.list_events().into_iter().map(|e| e.event_id).collect();
        assert_eq!(ids, vec!["evt-1", "evt-2", "evt-3"]);
    }

    #[test]
    fn duplicate_event_id_is_rejected() {
        let store = BlackboardStore::new();
        store.append_event(event("evt-1")).expect("first append succeeds");
        let err = store.append_event(event("evt-1")).expect_err("must reject duplicate");
        assert_eq!(
            err,
            BlackboardError::DuplicateKey {
                table: TableName::Events,
                key: "evt-1".to_string()
            }
        );
        // The rejected duplicate must not have grown the log.
        assert_eq!(store.event_count(), 1);
    }

    #[test]
    fn events_table_exposes_no_removal_method() {
        // Documentation-as-test: the only mutating entry points for events
        // are `append_event` (insert) and the read-only `list_events`/
        // `event_count` — proven here by simply never having anything else
        // to call. A future accidental `remove_event` addition would need
        // a corresponding new test; this one guards the CURRENT surface.
        let store = BlackboardStore::new();
        store.append_event(event("evt-1")).expect("appends");
        store.append_event(event("evt-2")).expect("appends");
        assert_eq!(store.event_count(), 2);
        assert_eq!(store.event_count(), 2, "reading twice must never shrink the log");
    }

    // ---- receipts: hash-chain composition + append-only enforcement ------------------

    #[test]
    fn receipt_append_and_list_round_trip() {
        let store = BlackboardStore::new();
        let row = store.append_receipt(receipt("r-1")).expect("appends");
        assert_eq!(row.receipt_id, "r-1");
        assert_eq!(row.action, "test.action");
        assert_eq!(row.permission_class, PermissionClass::Read);
        assert_eq!(row.verdict, "pass");
        assert!(row.hash_self.is_some(), "append must seal hash_self");
        assert_eq!(store.list_receipts(), vec![row]);
        assert_eq!(store.receipt_count(), 1);
    }

    #[test]
    fn receipt_append_seals_hash_prev_hash_self_chain_linkage() {
        let store = BlackboardStore::new();
        let first = store.append_receipt(receipt("r-1")).expect("appends");
        let second = store.append_receipt(receipt("r-2")).expect("appends");
        assert_ne!(first.hash_self, second.hash_self);
        assert!(store.verify_receipts().is_ok());
    }

    // ---- get_receipt: the P4 HIGH-B authoritative lookup ------------------------------

    #[test]
    fn get_receipt_finds_a_sealed_receipt_by_id() {
        let store = BlackboardStore::new();
        let sealed = store.append_receipt(receipt("r-1")).expect("appends");
        assert_eq!(store.get_receipt("r-1"), Some(sealed));
    }

    #[test]
    fn get_receipt_returns_none_for_an_id_never_appended() {
        // The P4 HIGH-B attack case at the store layer: an id an attacker
        // knows (or guesses) but that was never actually sealed into this
        // chain resolves to nothing -- the id alone is inert, exactly like
        // `get_claims_lease` for an unregistered lease id.
        let store = BlackboardStore::new();
        store.append_receipt(receipt("r-1")).expect("appends");
        assert_eq!(store.get_receipt("forged-receipt"), None);
    }

    #[test]
    fn get_receipt_does_not_confuse_two_distinct_sealed_receipts() {
        let store = BlackboardStore::new();
        let first = store.append_receipt(receipt("r-1")).expect("appends");
        let second = store.append_receipt(receipt("r-2")).expect("appends");
        assert_eq!(store.get_receipt("r-1"), Some(first));
        assert_eq!(store.get_receipt("r-2"), Some(second));
    }

    #[test]
    fn duplicate_receipt_id_is_rejected() {
        let store = BlackboardStore::new();
        store.append_receipt(receipt("r-1")).expect("first append succeeds");
        let err = store.append_receipt(receipt("r-1")).expect_err("must reject duplicate");
        assert_eq!(
            err,
            BlackboardError::DuplicateKey {
                table: TableName::Receipts,
                key: "r-1".to_string()
            }
        );
        assert_eq!(store.receipt_count(), 1);
    }

    #[test]
    fn invalid_receipt_surfaces_a_receipt_chain_error() {
        let store = BlackboardStore::new();
        let mut bad = receipt("r-1");
        bad.actor = String::new();
        let err = store.append_receipt(bad).expect_err("blank actor must fail validation");
        assert!(matches!(err, BlackboardError::ReceiptChain(_)));
        assert_eq!(store.receipt_count(), 0, "a failed append must not grow the chain");
    }

    #[test]
    fn receipt_chain_mints_a_merkle_anchor_at_the_configured_interval() {
        let store = BlackboardStore::with_checkpoint_interval(2).expect("valid interval");
        store.append_receipt(receipt("r-1")).expect("appends");
        // Below the interval: no anchor minted yet.
        assert_eq!(store.receipt_count(), 1);
        store.append_receipt(receipt("r-2")).expect("appends");
        // At the interval: an anchor is minted alongside the second receipt.
        assert_eq!(store.receipt_count(), 3);
        assert!(store.verify_receipts().is_ok());
    }

    #[test]
    fn receipts_table_exposes_no_removal_method() {
        let store = BlackboardStore::new();
        store.append_receipt(receipt("r-1")).expect("appends");
        store.append_receipt(receipt("r-2")).expect("appends");
        assert_eq!(store.receipt_count(), 2);
        assert_eq!(store.receipt_count(), 2, "reading twice must never shrink the chain");
    }

    #[test]
    fn verify_receipts_fails_on_an_empty_chain() {
        let store = BlackboardStore::new();
        assert!(store.verify_receipts().is_err());
    }

    // ---- error plumbing ---------------------------------------------------------------

    #[test]
    fn blackboard_error_display_messages_are_non_empty() {
        let variants = vec![
            BlackboardError::DuplicateKey {
                table: TableName::Events,
                key: "evt-1".to_string(),
            },
            BlackboardError::ReceiptChain("boom".to_string()),
        ];
        for variant in variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn blackboard_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&BlackboardError::ReceiptChain("boom".to_string()));
    }

    #[test]
    fn blackboard_error_is_cloneable_and_structurally_comparable() {
        let a = BlackboardError::DuplicateKey {
            table: TableName::Events,
            key: "evt-1".to_string(),
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- cross-table isolation ---------------------------------------------------------

    #[test]
    fn tables_are_isolated_from_one_another() {
        let store = BlackboardStore::new();
        store.upsert_bay(BayRow {
            bay_id: "shared-id".to_string(),
            permission_envelope: PermissionClass::Read,
            alarm_budget: 1,
            manifest_validated: false,
        });
        // The same string used as a key in a different table must not
        // collide with the bays table.
        assert_eq!(store.get_pane("shared-id"), None);
        assert_eq!(store.bay_count(), 1);
        assert_eq!(store.pane_count(), 0);
    }
}
