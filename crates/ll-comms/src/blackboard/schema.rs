//! The 12-table blackboard schema (T4.1, `specs/COMMS_COORDINATION.md` §1):
//! one row type per table, plus [`TableName`]/[`ColumnSpec`]/[`TableSchema`]
//! — the "runtime schema" half of the migrations-as-truth law (GATE-LL-4
//! hermetic criterion #1: "blackboard runtime==migrations schema-parity test
//! red on seeded drift, green on tree").
//!
//! # Frozen shared contract (D4, `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md`)
//!
//! This file is minted by the P4 A1 architect pass and consumed, never
//! edited, by every other P4 fiber: [`crate::dispatch`] reads [`TaskRow`]/
//! [`DispatchQueueRow`]; [`crate::consent`] reads [`BayRow`]/
//! [`ConsentAuditRow`]; [`crate::bridges`] reads [`ServiceHealthRow`];
//! [`crate::receipt_coverage`] reads [`ReceiptRow`]/[`EventRow`]. T4.1's own
//! write lease is `migrations.rs` + `store.rs` (the mutable table store that
//! actually holds these rows) — never this file.
//!
//! # Why no `JsonSchema` derive here
//!
//! Unlike [`crate::attention::ledger::AttentionRow`] (which derives
//! `schemars::JsonSchema` for a wire-schema drift guard), these row types
//! embed [`ll_core::PermissionClass`], which does not implement `JsonSchema`
//! (`ll-core` does not depend on `schemars` at all — see its `Cargo.toml`).
//! Rather than stringly-type every permission-class field to force
//! `JsonSchema`-derivability (losing the typed enum's exhaustiveness), this
//! scaffold keeps these rows plain `Serialize`/`Deserialize` types; a future
//! phase may add a dedicated wire-schema export if the blackboard grows a
//! network-facing surface.
//!
//! # ID representation
//!
//! Every foreign-key-shaped field (`bay_id`, `loom_id`, `pane_id`, …) is a
//! plain `String`, mirroring [`crate::attention::ledger::AttentionRow`]'s own
//! documented convention, rather than `ll_core`'s typed IDs — this keeps
//! every row here trivially `Clone`/`PartialEq`/`Eq` without pulling in
//! `ll_core::{BayId, LoomId, SeatId}`'s own construction/validation error
//! paths at the blackboard-row layer (that validation still happens once,
//! upstream, wherever a row's typed ID is first produced).

use ll_core::PermissionClass;
use serde::{Deserialize, Serialize};

use crate::attention::Priority;

/// One column's name and its (documentation-only) scalar type name, as
/// declared by a row type's [`TableSchema::columns`] — the "runtime schema"
/// side of the migrations-as-truth parity law. `ty` is a human-readable
/// label (`"String"`, `"bool"`, `"u32"`, `"u64"`, `"Option<String>"`,
/// `"Vec<String>"`, `"PermissionClass"`, `"Priority"`) rather than a
/// machine-checked type descriptor — the parity test this feeds
/// (`T4.1`'s `tests/schema_parity.rs`) diffs these labels textually against
/// an independently hand-authored migrations list, which is exactly what
/// lets the two drift apart if a developer changes one side and forgets the
/// other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnSpec {
    /// The column's name, matching the row struct's field name exactly.
    pub name: &'static str,
    /// The column's documentation-only type label.
    pub ty: &'static str,
}

impl ColumnSpec {
    /// Builds a column spec.
    #[must_use]
    pub const fn new(name: &'static str, ty: &'static str) -> Self {
        Self { name, ty }
    }
}

/// The blackboard's 12 canonical tables (`specs/COMMS_COORDINATION.md` §1),
/// in the identity → work/attention → trust/audit order the spec's own
/// table lists them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TableName {
    /// Bay manifests, permission envelopes, alarm budgets.
    Bays,
    /// Pane registry: bay, slot, friendly name, pty state, lock state.
    Panes,
    /// Loom identities: contract id/hash, genome ref, lifecycle, seat.
    Looms,
    /// Seating history: loom × pane × actuator × interval.
    Seats,
    /// Task blackboard: spec, acceptance, owner loom, state, receipts.
    Tasks,
    /// Queued dispatches + readback-seal state + pacing metadata.
    DispatchQueue,
    /// Attention items: class, source, seen/acked, silence receipts.
    AttentionLedger,
    /// Kv-lease mirror: campaign leases, arming key reads (never writes).
    ClaimsLeases,
    /// Federated service probes: state, latency, breaker FSM, last receipt.
    ServiceHealth,
    /// `lattice.receipt.v1` hash-chain (append-only).
    Receipts,
    /// Permission-class decisions, envelope violations (Watcher feed).
    ConsentAudit,
    /// Append-only event log feeding subscriptions + Glass topics.
    Events,
}

impl TableName {
    /// All 12 tables, in the spec's declared order — the canonical
    /// enumeration order [`runtime_schema`] and a migrations list both fold
    /// over.
    pub const ALL: [Self; 12] = [
        Self::Bays,
        Self::Panes,
        Self::Looms,
        Self::Seats,
        Self::Tasks,
        Self::DispatchQueue,
        Self::AttentionLedger,
        Self::ClaimsLeases,
        Self::ServiceHealth,
        Self::Receipts,
        Self::ConsentAudit,
        Self::Events,
    ];

    /// Returns the table's canonical `snake_case` name, matching
    /// `specs/COMMS_COORDINATION.md` §1's table names exactly.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bays => "bays",
            Self::Panes => "panes",
            Self::Looms => "looms",
            Self::Seats => "seats",
            Self::Tasks => "tasks",
            Self::DispatchQueue => "dispatch_queue",
            Self::AttentionLedger => "attention_ledger",
            Self::ClaimsLeases => "claims_leases",
            Self::ServiceHealth => "service_health",
            Self::Receipts => "receipts",
            Self::ConsentAudit => "consent_audit",
            Self::Events => "events",
        }
    }

    /// Returns `true` for the one table the spec declares append-only
    /// (`events`) — a fact both [`crate::blackboard`]'s eventual store and
    /// any migrations-drift reasoning need to agree on.
    #[must_use]
    pub fn is_append_only(self) -> bool {
        matches!(self, Self::Events)
    }
}

impl std::fmt::Display for TableName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A row type that declares which [`TableName`] it belongs to and its own
/// column specification, in field-declaration order — the "runtime schema"
/// contract [`crate::blackboard::migrations`]'s independently-authored
/// migration list is diffed against.
pub trait TableSchema {
    /// The table this row type persists.
    fn table() -> TableName;
    /// This row type's columns, in declaration order.
    fn columns() -> &'static [ColumnSpec];
}

/// `bays` — bay manifests (validated), permission envelopes, alarm budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BayRow {
    /// The bay's stable identifier (e.g. `"bay-1"`).
    pub bay_id: String,
    /// The bay's validated permission envelope, summarized as the highest
    /// permission class its envelope currently allows.
    pub permission_envelope: PermissionClass,
    /// The bay's alarm budget (max simultaneous shown alarms before
    /// collapse — mirrors `ll_glass::renderkit::ALARM_BUDGET`'s per-bay
    /// analogue).
    pub alarm_budget: u32,
    /// `true` once this bay's manifest has passed `bay_authority.rs`
    /// validation (`ll-daemon`, HIGH-1 fix, as-built).
    pub manifest_validated: bool,
}

impl TableSchema for BayRow {
    fn table() -> TableName {
        TableName::Bays
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("bay_id", "String"),
            ColumnSpec::new("permission_envelope", "PermissionClass"),
            ColumnSpec::new("alarm_budget", "u32"),
            ColumnSpec::new("manifest_validated", "bool"),
        ];
        COLUMNS
    }
}

/// `panes` — pane registry: bay, slot, friendly name, pty state, foreground
/// process, lock state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneRow {
    /// The pane's stable identifier.
    pub pane_id: String,
    /// The bay this pane belongs to.
    pub bay_id: String,
    /// The pane's slot index within its bay.
    pub slot: u32,
    /// The pane's human-friendly display name.
    pub friendly_name: String,
    /// The pane's current foreground process command, if any is running.
    pub foreground_process: Option<String>,
    /// `true` if this pane is currently lock-held (e.g. mid fenced-edit).
    pub locked: bool,
}

impl TableSchema for PaneRow {
    fn table() -> TableName {
        TableName::Panes
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("pane_id", "String"),
            ColumnSpec::new("bay_id", "String"),
            ColumnSpec::new("slot", "u32"),
            ColumnSpec::new("friendly_name", "String"),
            ColumnSpec::new("foreground_process", "Option<String>"),
            ColumnSpec::new("locked", "bool"),
        ];
        COLUMNS
    }
}

/// `looms` — Loom identities: contract id/hash, genome ref, lifecycle
/// state, seat (pane), actuator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoomRow {
    /// The loom's stable identifier.
    pub loom_id: String,
    /// The loom's `LoomContract` content-hash.
    pub contract_hash: String,
    /// The genome this loom is bound to.
    pub genome_ref: String,
    /// The loom's current lifecycle-FSM state name (`ll-loom`, T2.2).
    pub lifecycle_state: String,
    /// The pane this loom is currently seated in, if seated.
    pub seat_pane_id: Option<String>,
    /// The actuator adapter driving this loom's pane.
    pub actuator: String,
}

impl TableSchema for LoomRow {
    fn table() -> TableName {
        TableName::Looms
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("loom_id", "String"),
            ColumnSpec::new("contract_hash", "String"),
            ColumnSpec::new("genome_ref", "String"),
            ColumnSpec::new("lifecycle_state", "String"),
            ColumnSpec::new("seat_pane_id", "Option<String>"),
            ColumnSpec::new("actuator", "String"),
        ];
        COLUMNS
    }
}

/// `seats` — seating history: loom × pane × actuator × interval (re-seat
/// audit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatRow {
    /// This seating interval's stable identifier.
    pub seat_id: String,
    /// The loom seated.
    pub loom_id: String,
    /// The pane it was seated in.
    pub pane_id: String,
    /// The actuator that performed the seating.
    pub actuator: String,
    /// RFC 3339 timestamp this seating began.
    pub seated_at: String,
    /// RFC 3339 timestamp this seating ended, if it has.
    pub unseated_at: Option<String>,
}

impl TableSchema for SeatRow {
    fn table() -> TableName {
        TableName::Seats
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("seat_id", "String"),
            ColumnSpec::new("loom_id", "String"),
            ColumnSpec::new("pane_id", "String"),
            ColumnSpec::new("actuator", "String"),
            ColumnSpec::new("seated_at", "String"),
            ColumnSpec::new("unseated_at", "Option<String>"),
        ];
        COLUMNS
    }
}

/// `tasks` — task blackboard: spec, acceptance, owner loom, state, receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRow {
    /// The task's stable identifier.
    pub task_id: String,
    /// The task's specification text.
    pub spec: String,
    /// The task's acceptance criteria text.
    pub acceptance: String,
    /// The loom currently owning this task, if assigned.
    pub owner_loom_id: Option<String>,
    /// The task's current state name.
    pub state: String,
    /// Receipt ids minted while executing this task.
    pub receipt_ids: Vec<String>,
}

impl TableSchema for TaskRow {
    fn table() -> TableName {
        TableName::Tasks
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("task_id", "String"),
            ColumnSpec::new("spec", "String"),
            ColumnSpec::new("acceptance", "String"),
            ColumnSpec::new("owner_loom_id", "Option<String>"),
            ColumnSpec::new("state", "String"),
            ColumnSpec::new("receipt_ids", "Vec<String>"),
        ];
        COLUMNS
    }
}

/// `dispatch_queue` — queued dispatches + readback-seal state + pacing
/// metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchQueueRow {
    /// The dispatch's stable identifier.
    pub dispatch_id: String,
    /// The task this dispatch serves, if any.
    pub task_id: Option<String>,
    /// The seat this dispatch targets, if assigned.
    pub seat_id: Option<String>,
    /// `true` once this dispatch's readback has sealed.
    pub sealed: bool,
    /// RFC 3339 timestamp this dispatch was queued.
    pub queued_at: String,
    /// This dispatch's pacing delay, in milliseconds (150ms-class law).
    pub pacing_ms: u64,
}

impl TableSchema for DispatchQueueRow {
    fn table() -> TableName {
        TableName::DispatchQueue
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("dispatch_id", "String"),
            ColumnSpec::new("task_id", "Option<String>"),
            ColumnSpec::new("seat_id", "Option<String>"),
            ColumnSpec::new("sealed", "bool"),
            ColumnSpec::new("queued_at", "String"),
            ColumnSpec::new("pacing_ms", "u64"),
        ];
        COLUMNS
    }
}

/// `attention_ledger` — attention items: class (blocked/needs-human/
/// done-unseen/error/stale), source, seen/acked, silence receipts. Persists
/// what [`crate::attention::ledger::AttentionRow`] already models in memory
/// (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionLedgerRow {
    /// The pane this row tracks.
    pub pane_id: String,
    /// The bay this pane belongs to.
    pub bay_id: String,
    /// This row's attention level (mirrors [`crate::attention::ledger::
    /// AttentionRow::priority`]).
    pub priority: Priority,
    /// What produced this row (`"hook"`, `"manifest"`, `"probe"`, …).
    pub source: String,
    /// `true` once a human has observed this row.
    pub seen: bool,
    /// `true` once this row has been explicitly acked.
    pub acked: bool,
    /// The `"attention.ack"` receipt id that silenced this row, if any.
    pub silence_receipt_id: Option<String>,
}

impl TableSchema for AttentionLedgerRow {
    fn table() -> TableName {
        TableName::AttentionLedger
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("pane_id", "String"),
            ColumnSpec::new("bay_id", "String"),
            ColumnSpec::new("priority", "Priority"),
            ColumnSpec::new("source", "String"),
            ColumnSpec::new("seen", "bool"),
            ColumnSpec::new("acked", "bool"),
            ColumnSpec::new("silence_receipt_id", "Option<String>"),
        ];
        COLUMNS
    }
}

/// `claims_leases` — kv-lease mirror: campaign leases, arming key **reads**
/// (never writes — ARMING LAW: this row mirrors an atuin-KV read, it is
/// never itself the write path for arming state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimsLeaseRow {
    /// The lease's stable identifier.
    pub lease_id: String,
    /// The campaign this lease belongs to.
    pub campaign: String,
    /// Who currently holds this lease.
    pub holder: String,
    /// The `factory.authorize.*` arming key this lease's campaign reads, if
    /// any.
    pub arming_key: Option<String>,
    /// The last-observed arming state (`"armed"`, `"unset"`, …) — a mirror
    /// of a read, never a write.
    pub arming_state: String,
}

impl TableSchema for ClaimsLeaseRow {
    fn table() -> TableName {
        TableName::ClaimsLeases
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("lease_id", "String"),
            ColumnSpec::new("campaign", "String"),
            ColumnSpec::new("holder", "String"),
            ColumnSpec::new("arming_key", "Option<String>"),
            ColumnSpec::new("arming_state", "String"),
        ];
        COLUMNS
    }
}

/// `service_health` — federated service probes: state, latency, breaker
/// FSM state, last receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealthRow {
    /// The bridge this row reports on (mirrors
    /// [`crate::bridges::registry::BridgeId::as_str`]).
    pub bridge_id: String,
    /// The bridge's honest-degraded state label (`"healthy"`, `"degraded"`,
    /// `"unknown"`).
    pub state: String,
    /// The last probe's latency, if one has ever succeeded.
    pub latency_ms: Option<u64>,
    /// The bridge's breaker FSM state (mirrors
    /// [`crate::bridges::breaker::BreakerState::as_str`]).
    pub breaker_state: String,
    /// The last receipt id minted for this bridge's probe, if any.
    pub last_receipt_id: Option<String>,
}

impl TableSchema for ServiceHealthRow {
    fn table() -> TableName {
        TableName::ServiceHealth
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("bridge_id", "String"),
            ColumnSpec::new("state", "String"),
            ColumnSpec::new("latency_ms", "Option<u64>"),
            ColumnSpec::new("breaker_state", "String"),
            ColumnSpec::new("last_receipt_id", "Option<String>"),
        ];
        COLUMNS
    }
}

/// `receipts` — `lattice.receipt.v1` hash-chain (append-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptRow {
    /// The receipt's stable identifier.
    pub receipt_id: String,
    /// The receipted action.
    pub action: String,
    /// The receipted action's permission class.
    pub permission_class: PermissionClass,
    /// The receipt's verdict, as its canonical wire string.
    pub verdict: String,
    /// This receipt's sealed hash, once computed.
    pub hash_self: Option<String>,
}

impl TableSchema for ReceiptRow {
    fn table() -> TableName {
        TableName::Receipts
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("receipt_id", "String"),
            ColumnSpec::new("action", "String"),
            ColumnSpec::new("permission_class", "PermissionClass"),
            ColumnSpec::new("verdict", "String"),
            ColumnSpec::new("hash_self", "Option<String>"),
        ];
        COLUMNS
    }
}

/// `consent_audit` — permission-class decisions, envelope violations
/// (Watcher feed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentAuditRow {
    /// This admission decision's stable identifier.
    pub decision_id: String,
    /// The bay the command was admitted (or refused) against.
    pub bay_id: String,
    /// The command's permission class.
    pub permission_class: PermissionClass,
    /// The admission outcome (`"auto"`, `"policy"`, `"bay_gated"`,
    /// `"arming_gated"`, `"refused"`, `"evolution_apply"`).
    pub decision: String,
    /// A human-readable reason, populated for non-`"auto"` decisions.
    pub reason: Option<String>,
}

impl TableSchema for ConsentAuditRow {
    fn table() -> TableName {
        TableName::ConsentAudit
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("decision_id", "String"),
            ColumnSpec::new("bay_id", "String"),
            ColumnSpec::new("permission_class", "PermissionClass"),
            ColumnSpec::new("decision", "String"),
            ColumnSpec::new("reason", "Option<String>"),
        ];
        COLUMNS
    }
}

/// `events` — append-only event log feeding subscriptions + Glass topics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRow {
    /// The event's stable, monotonically-assigned identifier.
    pub event_id: String,
    /// The `lattice://` topic this event was published to.
    pub topic: String,
    /// RFC 3339 timestamp this event occurred.
    pub ts: String,
    /// A short, human-readable summary of this event's payload.
    pub payload_summary: String,
}

impl TableSchema for EventRow {
    fn table() -> TableName {
        TableName::Events
    }
    fn columns() -> &'static [ColumnSpec] {
        const COLUMNS: &[ColumnSpec] = &[
            ColumnSpec::new("event_id", "String"),
            ColumnSpec::new("topic", "String"),
            ColumnSpec::new("ts", "String"),
            ColumnSpec::new("payload_summary", "String"),
        ];
        COLUMNS
    }
}

/// Builds the "runtime schema" side of the migrations-as-truth parity law:
/// every table in [`TableName::ALL`] order, paired with its row type's own
/// [`TableSchema::columns`]. [`crate::blackboard::migrations`]'s
/// independently-authored migration list is diffed against exactly this.
#[must_use]
pub fn runtime_schema() -> Vec<(TableName, &'static [ColumnSpec])> {
    vec![
        (TableName::Bays, BayRow::columns()),
        (TableName::Panes, PaneRow::columns()),
        (TableName::Looms, LoomRow::columns()),
        (TableName::Seats, SeatRow::columns()),
        (TableName::Tasks, TaskRow::columns()),
        (TableName::DispatchQueue, DispatchQueueRow::columns()),
        (TableName::AttentionLedger, AttentionLedgerRow::columns()),
        (TableName::ClaimsLeases, ClaimsLeaseRow::columns()),
        (TableName::ServiceHealth, ServiceHealthRow::columns()),
        (TableName::Receipts, ReceiptRow::columns()),
        (TableName::ConsentAudit, ConsentAuditRow::columns()),
        (TableName::Events, EventRow::columns()),
    ]
}

#[cfg(test)]
mod tests {
    use super::{
        AttentionLedgerRow, BayRow, ClaimsLeaseRow, ColumnSpec, ConsentAuditRow, DispatchQueueRow, EventRow, LoomRow,
        PaneRow, ReceiptRow, SeatRow, ServiceHealthRow, TableName, TableSchema, TaskRow,
    };

    // ---- TableName --------------------------------------------------------

    #[test]
    fn all_contains_exactly_twelve_tables() {
        assert_eq!(TableName::ALL.len(), 12);
    }

    #[test]
    fn all_table_names_are_pairwise_distinct() {
        let mut names: Vec<&str> = TableName::ALL.iter().map(|t| t.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 12);
    }

    #[test]
    fn table_names_match_the_spec_snake_case_strings() {
        assert_eq!(TableName::Bays.as_str(), "bays");
        assert_eq!(TableName::Panes.as_str(), "panes");
        assert_eq!(TableName::Looms.as_str(), "looms");
        assert_eq!(TableName::Seats.as_str(), "seats");
        assert_eq!(TableName::Tasks.as_str(), "tasks");
        assert_eq!(TableName::DispatchQueue.as_str(), "dispatch_queue");
        assert_eq!(TableName::AttentionLedger.as_str(), "attention_ledger");
        assert_eq!(TableName::ClaimsLeases.as_str(), "claims_leases");
        assert_eq!(TableName::ServiceHealth.as_str(), "service_health");
        assert_eq!(TableName::Receipts.as_str(), "receipts");
        assert_eq!(TableName::ConsentAudit.as_str(), "consent_audit");
        assert_eq!(TableName::Events.as_str(), "events");
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(TableName::Tasks.to_string(), "tasks");
    }

    #[test]
    fn only_events_is_append_only() {
        for table in TableName::ALL {
            assert_eq!(table.is_append_only(), matches!(table, TableName::Events));
        }
    }

    #[test]
    fn table_name_is_totally_ordered_by_declaration() {
        let mut shuffled = vec![TableName::Events, TableName::Bays, TableName::Tasks];
        shuffled.sort();
        assert_eq!(shuffled, vec![TableName::Bays, TableName::Tasks, TableName::Events]);
    }

    // ---- ColumnSpec ---------------------------------------------------------

    #[test]
    fn column_spec_new_stores_name_and_type() {
        let spec = ColumnSpec::new("bay_id", "String");
        assert_eq!(spec.name, "bay_id");
        assert_eq!(spec.ty, "String");
    }

    // ---- runtime_schema: coverage + shape -----------------------------------

    #[test]
    fn runtime_schema_has_one_entry_per_table() {
        let schema = super::runtime_schema();
        assert_eq!(schema.len(), 12);
        let tables: Vec<TableName> = schema.iter().map(|(table, _)| *table).collect();
        assert_eq!(tables, TableName::ALL.to_vec());
    }

    #[test]
    fn runtime_schema_entries_are_never_empty() {
        for (table, columns) in super::runtime_schema() {
            assert!(!columns.is_empty(), "table {table} has zero columns");
        }
    }

    #[test]
    fn runtime_schema_every_column_has_a_non_empty_name_and_type() {
        for (table, columns) in super::runtime_schema() {
            for column in columns {
                assert!(!column.name.is_empty(), "table {table} has a blank column name");
                assert!(!column.ty.is_empty(), "table {table} column {} has a blank type", column.name);
            }
        }
    }

    #[test]
    fn runtime_schema_no_table_declares_duplicate_column_names() {
        for (table, columns) in super::runtime_schema() {
            let mut names: Vec<&str> = columns.iter().map(|c| c.name).collect();
            let before = names.len();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), before, "table {table} declares a duplicate column name");
        }
    }

    // ---- per-row TableSchema wiring -----------------------------------------

    #[test]
    fn bay_row_declares_its_own_table_and_four_columns() {
        assert_eq!(BayRow::table(), TableName::Bays);
        assert_eq!(BayRow::columns().len(), 4);
    }

    #[test]
    fn pane_row_declares_its_own_table_and_six_columns() {
        assert_eq!(PaneRow::table(), TableName::Panes);
        assert_eq!(PaneRow::columns().len(), 6);
    }

    #[test]
    fn loom_row_declares_its_own_table() {
        assert_eq!(LoomRow::table(), TableName::Looms);
        assert_eq!(LoomRow::columns().len(), 6);
    }

    #[test]
    fn seat_row_declares_its_own_table() {
        assert_eq!(SeatRow::table(), TableName::Seats);
        assert_eq!(SeatRow::columns().len(), 6);
    }

    #[test]
    fn task_row_declares_its_own_table() {
        assert_eq!(TaskRow::table(), TableName::Tasks);
        assert_eq!(TaskRow::columns().len(), 6);
    }

    #[test]
    fn dispatch_queue_row_declares_its_own_table() {
        assert_eq!(DispatchQueueRow::table(), TableName::DispatchQueue);
        assert_eq!(DispatchQueueRow::columns().len(), 6);
    }

    #[test]
    fn attention_ledger_row_declares_its_own_table() {
        assert_eq!(AttentionLedgerRow::table(), TableName::AttentionLedger);
        assert_eq!(AttentionLedgerRow::columns().len(), 7);
    }

    #[test]
    fn claims_lease_row_declares_its_own_table() {
        assert_eq!(ClaimsLeaseRow::table(), TableName::ClaimsLeases);
        assert_eq!(ClaimsLeaseRow::columns().len(), 5);
    }

    #[test]
    fn service_health_row_declares_its_own_table() {
        assert_eq!(ServiceHealthRow::table(), TableName::ServiceHealth);
        assert_eq!(ServiceHealthRow::columns().len(), 5);
    }

    #[test]
    fn receipt_row_declares_its_own_table() {
        assert_eq!(ReceiptRow::table(), TableName::Receipts);
        assert_eq!(ReceiptRow::columns().len(), 5);
    }

    #[test]
    fn consent_audit_row_declares_its_own_table() {
        assert_eq!(ConsentAuditRow::table(), TableName::ConsentAudit);
        assert_eq!(ConsentAuditRow::columns().len(), 5);
    }

    #[test]
    fn event_row_declares_its_own_table() {
        assert_eq!(EventRow::table(), TableName::Events);
        assert_eq!(EventRow::columns().len(), 4);
    }

    // ---- row types are real, usable values (Debug/Clone/PartialEq/serde) ----

    #[test]
    fn bay_row_is_constructible_cloneable_and_structurally_comparable() {
        let row = BayRow {
            bay_id: "bay-1".to_string(),
            permission_envelope: ll_core::PermissionClass::Read,
            alarm_budget: 3,
            manifest_validated: true,
        };
        let cloned = row.clone();
        assert_eq!(row, cloned);
        assert!(format!("{row:?}").contains("bay-1"));
    }

    #[test]
    fn event_row_serializes_and_deserializes_round_trip() {
        let row = EventRow {
            event_id: "evt-1".to_string(),
            topic: "lattice://spine".to_string(),
            ts: "2026-07-07T00:00:00Z".to_string(),
            payload_summary: "seat re-registered".to_string(),
        };
        let json = serde_json::to_string(&row).expect("serialize");
        let back: EventRow = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(row, back);
    }

    #[test]
    fn attention_ledger_row_embeds_the_shared_priority_type() {
        let row = AttentionLedgerRow {
            pane_id: "p1".to_string(),
            bay_id: "b1".to_string(),
            priority: crate::attention::Priority::Alarm,
            source: "hook".to_string(),
            seen: false,
            acked: false,
            silence_receipt_id: None,
        };
        assert_eq!(row.priority, crate::attention::Priority::Alarm);
    }

    #[test]
    fn task_row_receipt_ids_default_shape_holds_a_vec() {
        let row = TaskRow {
            task_id: "t1".to_string(),
            spec: "spec".to_string(),
            acceptance: "acceptance".to_string(),
            owner_loom_id: Some("loom-1".to_string()),
            state: "in_progress".to_string(),
            receipt_ids: vec!["r1".to_string(), "r2".to_string()],
        };
        assert_eq!(row.receipt_ids.len(), 2);
    }
}
