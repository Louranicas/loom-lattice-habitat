//! T4.1's migrations list — the single schema truth (ORAC divergence
//! finding: runtime-vs-migrations parity, never 18-tables-in-code vs
//! 5-in-migrations again).
//!
//! [`migrations`] independently authors, by hand, one [`Migration`] per
//! table declared in `specs/COMMS_COORDINATION.md` §1 — each one's
//! `table`/`columns` pair is transcribed straight from the spec (and cross-
//! checked against [`super::schema`]'s row-type doc comments), never
//! produced by calling [`super::schema::runtime_schema`] or any
//! `TableSchema::columns()` implementation. That independence is the entire
//! point: [`super::schema`] is FROZEN (this architect pass), so the only way
//! these two representations could ever drift is if a future edit to a row
//! type in `schema.rs` is not mirrored here — which is exactly the class of
//! defect `tests/schema_parity.rs`'s `schema_parity_*` tests are built to
//! catch (red on a seeded synthetic drift, green on the tree as it stands).
//!
//! [`migrations_schema`] projects [`migrations`]'s ordered list into the
//! `Vec<(TableName, Vec<ColumnSpec>)>` shape [`super::schema::runtime_schema`]
//! is diffed against.

use super::schema::{ColumnSpec, TableName};

/// One migration: the table it targets and the columns it declares, in the
/// order this migration lists them.
///
/// This is a plain, in-memory description — no SQL, no file IO, no actual
/// schema-mutation side effect. The blackboard's diet posture (workspace
/// deps law: no `SQLite`) means "migration" here names the schema-truth
/// artifact the parity law is checked against, not a runnable DDL step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    /// The table this migration declares.
    pub table: TableName,
    /// This migration's columns, in declaration order.
    pub columns: Vec<ColumnSpec>,
}

impl Migration {
    /// Builds a migration for `table` declaring `columns`, in order.
    #[must_use]
    pub fn new(table: TableName, columns: Vec<ColumnSpec>) -> Self {
        Self { table, columns }
    }
}

/// The independently-authored migration list, in `specs/COMMS_COORDINATION.md`
/// §1's declared table order (matching [`TableName::ALL`] — asserted by
/// `migrations_declare_tables_in_table_name_all_order` below).
///
/// # Independence discipline
///
/// Every column entry below is a hand-typed `(name, type-label)` pair. If a
/// future change to `schema.rs` adds, removes, renames, or retypes a column
/// and this list is not updated to match, `tests/schema_parity.rs`'s
/// `schema_parity_green_on_tree` test fails — that failure is the whole
/// mechanism this module exists to provide.
#[allow(clippy::too_many_lines)] // one hand-typed literal per table; splitting hurts, not helps, review.
#[must_use]
pub fn migrations() -> Vec<Migration> {
    vec![
        Migration::new(
            TableName::Bays,
            vec![
                ColumnSpec::new("bay_id", "String"),
                ColumnSpec::new("permission_envelope", "PermissionClass"),
                ColumnSpec::new("alarm_budget", "u32"),
                ColumnSpec::new("manifest_validated", "bool"),
            ],
        ),
        Migration::new(
            TableName::Panes,
            vec![
                ColumnSpec::new("pane_id", "String"),
                ColumnSpec::new("bay_id", "String"),
                ColumnSpec::new("slot", "u32"),
                ColumnSpec::new("friendly_name", "String"),
                ColumnSpec::new("foreground_process", "Option<String>"),
                ColumnSpec::new("locked", "bool"),
            ],
        ),
        Migration::new(
            TableName::Looms,
            vec![
                ColumnSpec::new("loom_id", "String"),
                ColumnSpec::new("contract_hash", "String"),
                ColumnSpec::new("genome_ref", "String"),
                ColumnSpec::new("lifecycle_state", "String"),
                ColumnSpec::new("seat_pane_id", "Option<String>"),
                ColumnSpec::new("actuator", "String"),
            ],
        ),
        Migration::new(
            TableName::Seats,
            vec![
                ColumnSpec::new("seat_id", "String"),
                ColumnSpec::new("loom_id", "String"),
                ColumnSpec::new("pane_id", "String"),
                ColumnSpec::new("actuator", "String"),
                ColumnSpec::new("seated_at", "String"),
                ColumnSpec::new("unseated_at", "Option<String>"),
            ],
        ),
        Migration::new(
            TableName::Tasks,
            vec![
                ColumnSpec::new("task_id", "String"),
                ColumnSpec::new("spec", "String"),
                ColumnSpec::new("acceptance", "String"),
                ColumnSpec::new("owner_loom_id", "Option<String>"),
                ColumnSpec::new("state", "String"),
                ColumnSpec::new("receipt_ids", "Vec<String>"),
            ],
        ),
        Migration::new(
            TableName::DispatchQueue,
            vec![
                ColumnSpec::new("dispatch_id", "String"),
                ColumnSpec::new("task_id", "Option<String>"),
                ColumnSpec::new("seat_id", "Option<String>"),
                ColumnSpec::new("sealed", "bool"),
                ColumnSpec::new("queued_at", "String"),
                ColumnSpec::new("pacing_ms", "u64"),
            ],
        ),
        Migration::new(
            TableName::AttentionLedger,
            vec![
                ColumnSpec::new("pane_id", "String"),
                ColumnSpec::new("bay_id", "String"),
                ColumnSpec::new("priority", "Priority"),
                ColumnSpec::new("source", "String"),
                ColumnSpec::new("seen", "bool"),
                ColumnSpec::new("acked", "bool"),
                ColumnSpec::new("silence_receipt_id", "Option<String>"),
            ],
        ),
        Migration::new(
            TableName::ClaimsLeases,
            vec![
                ColumnSpec::new("lease_id", "String"),
                ColumnSpec::new("campaign", "String"),
                ColumnSpec::new("holder", "String"),
                ColumnSpec::new("arming_key", "Option<String>"),
                ColumnSpec::new("arming_state", "String"),
            ],
        ),
        Migration::new(
            TableName::ServiceHealth,
            vec![
                ColumnSpec::new("bridge_id", "String"),
                ColumnSpec::new("state", "String"),
                ColumnSpec::new("latency_ms", "Option<u64>"),
                ColumnSpec::new("breaker_state", "String"),
                ColumnSpec::new("last_receipt_id", "Option<String>"),
            ],
        ),
        Migration::new(
            TableName::Receipts,
            vec![
                ColumnSpec::new("receipt_id", "String"),
                ColumnSpec::new("action", "String"),
                ColumnSpec::new("permission_class", "PermissionClass"),
                ColumnSpec::new("verdict", "String"),
                ColumnSpec::new("hash_self", "Option<String>"),
            ],
        ),
        Migration::new(
            TableName::ConsentAudit,
            vec![
                ColumnSpec::new("decision_id", "String"),
                ColumnSpec::new("bay_id", "String"),
                ColumnSpec::new("permission_class", "PermissionClass"),
                ColumnSpec::new("decision", "String"),
                ColumnSpec::new("reason", "Option<String>"),
            ],
        ),
        Migration::new(
            TableName::Events,
            vec![
                ColumnSpec::new("event_id", "String"),
                ColumnSpec::new("topic", "String"),
                ColumnSpec::new("ts", "String"),
                ColumnSpec::new("payload_summary", "String"),
            ],
        ),
    ]
}

/// Projects [`migrations`] into the `(table, columns)` shape
/// [`super::schema::runtime_schema`] is diffed against — the "migrations"
/// side of the migrations-as-truth parity law.
#[must_use]
pub fn migrations_schema() -> Vec<(TableName, Vec<ColumnSpec>)> {
    migrations().into_iter().map(|m| (m.table, m.columns)).collect()
}

#[cfg(test)]
mod tests {
    use super::{migrations, migrations_schema, Migration};
    use crate::blackboard::schema::TableName;

    // ---- migrations(): shape + self-consistency ----------------------------

    #[test]
    fn migrations_declares_exactly_twelve_entries() {
        assert_eq!(migrations().len(), 12);
    }

    #[test]
    fn migrations_declare_tables_in_table_name_all_order() {
        let tables: Vec<TableName> = migrations().into_iter().map(|m| m.table).collect();
        assert_eq!(tables, TableName::ALL.to_vec());
    }

    #[test]
    fn migrations_declare_pairwise_distinct_tables() {
        let mut tables: Vec<TableName> = migrations().into_iter().map(|m| m.table).collect();
        let before = tables.len();
        tables.sort();
        tables.dedup();
        assert_eq!(tables.len(), before, "a table appears more than once in migrations()");
    }

    #[test]
    fn every_migration_declares_at_least_one_column() {
        for migration in migrations() {
            assert!(!migration.columns.is_empty(), "table {} has zero migration columns", migration.table);
        }
    }

    #[test]
    fn every_migration_column_has_a_non_empty_name_and_type() {
        for migration in migrations() {
            for column in &migration.columns {
                assert!(!column.name.is_empty(), "table {} has a blank column name", migration.table);
                assert!(
                    !column.ty.is_empty(),
                    "table {} column {} has a blank type",
                    migration.table,
                    column.name
                );
            }
        }
    }

    #[test]
    fn no_migration_declares_duplicate_column_names() {
        for migration in migrations() {
            let mut names: Vec<&str> = migration.columns.iter().map(|c| c.name).collect();
            let before = names.len();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), before, "table {} declares a duplicate column name", migration.table);
        }
    }

    #[test]
    fn bays_migration_declares_the_four_documented_columns() {
        let bays = migrations().into_iter().find(|m| m.table == TableName::Bays).expect("bays migration exists");
        let names: Vec<&str> = bays.columns.iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["bay_id", "permission_envelope", "alarm_budget", "manifest_validated"]);
    }

    #[test]
    fn events_migration_declares_the_four_documented_columns() {
        let events = migrations().into_iter().find(|m| m.table == TableName::Events).expect("events migration exists");
        let names: Vec<&str> = events.columns.iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["event_id", "topic", "ts", "payload_summary"]);
    }

    #[test]
    fn receipts_migration_declares_the_five_documented_columns() {
        let receipts =
            migrations().into_iter().find(|m| m.table == TableName::Receipts).expect("receipts migration exists");
        let names: Vec<&str> = receipts.columns.iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["receipt_id", "action", "permission_class", "verdict", "hash_self"]);
    }

    #[test]
    fn claims_leases_migration_never_declares_a_write_path_column() {
        // Documentation-level ARMING LAW guard: this table mirrors an
        // atuin-KV READ; it must never grow a column implying a write path
        // (e.g. anything named `*_write*` or `arm_key`/`set_arming`).
        let leases =
            migrations().into_iter().find(|m| m.table == TableName::ClaimsLeases).expect("claims_leases exists");
        for column in &leases.columns {
            assert!(!column.name.contains("write"), "column {} looks like a write path", column.name);
        }
    }

    // ---- Migration::new ------------------------------------------------------

    #[test]
    fn migration_new_stores_table_and_columns() {
        let m = Migration::new(TableName::Bays, vec![super::ColumnSpec::new("bay_id", "String")]);
        assert_eq!(m.table, TableName::Bays);
        assert_eq!(m.columns.len(), 1);
    }

    #[test]
    fn migration_is_cloneable_and_structurally_comparable() {
        let a = Migration::new(TableName::Tasks, vec![super::ColumnSpec::new("task_id", "String")]);
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- migrations_schema() --------------------------------------------------

    #[test]
    fn migrations_schema_has_one_entry_per_migration() {
        assert_eq!(migrations_schema().len(), migrations().len());
    }

    #[test]
    fn migrations_schema_preserves_table_order() {
        let from_list: Vec<TableName> = migrations().into_iter().map(|m| m.table).collect();
        let from_schema: Vec<TableName> = migrations_schema().into_iter().map(|(t, _)| t).collect();
        assert_eq!(from_list, from_schema);
    }

    #[test]
    fn migrations_schema_preserves_each_tables_columns() {
        for (table, columns) in migrations_schema() {
            let original = migrations().into_iter().find(|m| m.table == table).expect("table exists");
            assert_eq!(columns, original.columns);
        }
    }
}
