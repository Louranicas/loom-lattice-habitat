//! `T4.1`'s acceptance test — GATE-LL-4 hermetic criterion #1
//! (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §10): "blackboard
//! runtime==migrations schema-parity test red on seeded drift, green on
//! tree." Bound spine `validation_cmd`: `cargo test -p ll-comms
//! schema_parity` — every test function below is named with a
//! `schema_parity_` prefix so that filter reliably selects this file's
//! tests regardless of how `cargo test`'s substring matching resolves
//! across the crate's other integration-test binaries.
//!
//! [`schema_diff`] is this test's own comparison engine: it walks
//! [`ll_comms::blackboard::schema::runtime_schema`] (the "what the row
//! types say their columns are" side) against
//! [`ll_comms::blackboard::migrations::migrations_schema`] (the
//! independently hand-authored migration list) and reports every
//! disagreement in table set, table order, column set, column order, or
//! column type label. An empty [`Vec`] means the two sides agree exactly.
//!
//! The `schema_parity_seeded_drift_*` tests never mutate the real
//! [`ll_comms::blackboard::schema`]/[`ll_comms::blackboard::migrations`]
//! modules (both are compiled code, not data files) — instead each one
//! clones [`migrations_schema`]'s *output* and tampers with the clone,
//! proving [`schema_diff`] actually detects the class of drift it exists to
//! catch (the ORAC "18-tables-in-code vs 5-in-migrations" defect class)
//! rather than trivially returning empty for everything.

use ll_comms::blackboard::migrations::migrations_schema;
use ll_comms::blackboard::schema::{runtime_schema, ColumnSpec, TableName};

/// Computes the migrations-as-truth diff between `runtime` (the row types'
/// own declared columns) and `migrations` (the independently-authored
/// migration list), returning one human-readable message per disagreement.
/// Empty means the two sides agree exactly, table-for-table and
/// column-for-column, in order.
fn schema_diff(
    runtime: &[(TableName, &'static [ColumnSpec])],
    migrations: &[(TableName, Vec<ColumnSpec>)],
) -> Vec<String> {
    let mut diffs = Vec::new();

    let runtime_tables: Vec<TableName> = runtime.iter().map(|entry| entry.0).collect();
    let migration_tables: Vec<TableName> = migrations.iter().map(|entry| entry.0).collect();
    if runtime_tables != migration_tables {
        diffs.push(format!(
            "table order/set differs: runtime={runtime_tables:?} migrations={migration_tables:?}"
        ));
    }

    for entry in runtime {
        let table = entry.0;
        let columns: &[ColumnSpec] = entry.1;
        match migrations.iter().find(|candidate| candidate.0 == table) {
            Some(found) => {
                let migration_columns: &[ColumnSpec] = &found.1;
                if columns != migration_columns {
                    diffs.push(format!(
                        "table {table} column mismatch: runtime={columns:?} migrations={migration_columns:?}"
                    ));
                }
            }
            None => diffs.push(format!("table {table} is declared in runtime_schema but missing from migrations")),
        }
    }

    for entry in migrations {
        let table = entry.0;
        if !runtime.iter().any(|candidate| candidate.0 == table) {
            diffs.push(format!("table {table} is declared in migrations but missing from runtime_schema"));
        }
    }

    diffs
}

// ---- green on tree ------------------------------------------------------------

#[test]
fn schema_parity_green_on_tree() {
    let diffs = schema_diff(&runtime_schema(), &migrations_schema());
    assert!(diffs.is_empty(), "runtime/migrations schema drift on the tree: {diffs:?}");
}

#[test]
fn schema_parity_migrations_schema_has_twelve_entries_matching_runtime() {
    assert_eq!(migrations_schema().len(), 12);
    assert_eq!(migrations_schema().len(), runtime_schema().len());
}

#[test]
fn schema_parity_tables_declared_in_the_same_order() {
    let runtime_tables: Vec<TableName> = runtime_schema().into_iter().map(|(t, _)| t).collect();
    let migration_tables: Vec<TableName> = migrations_schema().into_iter().map(|(t, _)| t).collect();
    assert_eq!(runtime_tables, migration_tables);
}

#[test]
fn schema_parity_diff_helper_agrees_on_two_identical_synthetic_schemas() {
    const COLUMNS: &[ColumnSpec] = &[ColumnSpec::new("bay_id", "String")];
    let synthetic = vec![(TableName::Bays, COLUMNS.to_vec())];
    let runtime_view: Vec<(TableName, &'static [ColumnSpec])> = vec![(TableName::Bays, COLUMNS)];
    assert!(schema_diff(&runtime_view, &synthetic).is_empty());
}

// ---- seeded drift: red ----------------------------------------------------------

#[test]
fn schema_parity_seeded_drift_dropped_column_is_detected() {
    let mut seeded = migrations_schema();
    let (_, columns) = seeded.iter_mut().find(|(t, _)| *t == TableName::Bays).expect("bays present");
    columns.pop();
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert!(!diffs.is_empty(), "dropping a column must register as drift");
    assert!(diffs.iter().any(|d| d.contains("bays")), "drift message must name the affected table: {diffs:?}");
}

#[test]
fn schema_parity_seeded_drift_extra_column_is_detected() {
    let mut seeded = migrations_schema();
    let (_, columns) = seeded.iter_mut().find(|(t, _)| *t == TableName::Events).expect("events present");
    columns.push(ColumnSpec::new("phantom_column", "String"));
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert!(!diffs.is_empty(), "an unrecognized extra column must register as drift");
    assert!(diffs.iter().any(|d| d.contains("events")));
}

#[test]
fn schema_parity_seeded_drift_changed_column_type_is_detected() {
    let mut seeded = migrations_schema();
    let (_, columns) = seeded.iter_mut().find(|(t, _)| *t == TableName::Receipts).expect("receipts present");
    columns[0] = ColumnSpec::new(columns[0].name, "u64");
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert!(!diffs.is_empty(), "a retyped column must register as drift");
    assert!(diffs.iter().any(|d| d.contains("receipts")));
}

#[test]
fn schema_parity_seeded_drift_renamed_column_is_detected() {
    let mut seeded = migrations_schema();
    let (_, columns) = seeded.iter_mut().find(|(t, _)| *t == TableName::Tasks).expect("tasks present");
    columns[0] = ColumnSpec::new("renamed_task_id", columns[0].ty);
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert!(!diffs.is_empty(), "a renamed column must register as drift");
    assert!(diffs.iter().any(|d| d.contains("tasks")));
}

#[test]
fn schema_parity_seeded_drift_reordered_columns_is_detected() {
    // Column order is part of the truth being checked (it mirrors the row
    // type's field-declaration order); swapping two columns must still
    // register as a mismatch even though the *set* of columns is unchanged.
    let mut seeded = migrations_schema();
    let (_, columns) = seeded.iter_mut().find(|(t, _)| *t == TableName::Panes).expect("panes present");
    columns.swap(0, 1);
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert!(!diffs.is_empty(), "reordering columns must register as drift");
    assert!(diffs.iter().any(|d| d.contains("panes")));
}

#[test]
fn schema_parity_seeded_drift_missing_table_in_migrations_is_detected() {
    let mut seeded = migrations_schema();
    seeded.retain(|(table, _)| *table != TableName::ConsentAudit);
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert!(!diffs.is_empty(), "the ORAC 18-vs-5 defect class: a table dropped from migrations must register");
    assert!(diffs.iter().any(|d| d.contains("consent_audit")));
}

#[test]
fn schema_parity_seeded_drift_extra_table_in_migrations_is_detected() {
    let mut seeded = migrations_schema();
    seeded.push((TableName::Bays, vec![ColumnSpec::new("phantom_id", "String")]));
    // Bays now appears twice (a synthetic corruption); the drift must show
    // up as a table-order/set mismatch even though every individual table
    // name is technically "known".
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert!(!diffs.is_empty(), "a duplicated/extra table entry must register as drift");
}

#[test]
fn schema_parity_seeded_drift_only_affects_the_tampered_table() {
    let mut seeded = migrations_schema();
    let (_, columns) = seeded.iter_mut().find(|(t, _)| *t == TableName::Seats).expect("seats present");
    columns.pop();
    let diffs = schema_diff(&runtime_schema(), &seeded);
    assert_eq!(diffs.len(), 1, "tampering one table must not spuriously flag any other table: {diffs:?}");
    assert!(diffs[0].contains("seats"));
}

#[test]
fn schema_parity_seeded_drift_empty_migrations_flags_every_table() {
    let diffs = schema_diff(&runtime_schema(), &[]);
    // Every one of the 12 runtime tables is now "missing from migrations",
    // plus the top-level table-order/set mismatch line.
    assert_eq!(diffs.len(), 13, "empty migrations must flag the set mismatch plus all 12 missing tables: {diffs:?}");
}

#[test]
fn schema_parity_seeded_drift_helper_is_symmetric_about_which_side_is_empty() {
    let synthetic_migrations = vec![(TableName::Bays, vec![ColumnSpec::new("bay_id", "String")])];
    let diffs = schema_diff(&[], &synthetic_migrations);
    assert!(!diffs.is_empty());
    assert!(diffs.iter().any(|d| d.contains("missing from runtime_schema")));
}

// ---- sanity over the real migrations() shape --------------------------------------

#[test]
fn schema_parity_every_migrations_column_type_label_is_non_empty() {
    for (table, columns) in migrations_schema() {
        for column in columns {
            assert!(!column.ty.is_empty(), "table {table} column {} has a blank type label", column.name);
        }
    }
}

#[test]
fn schema_parity_every_table_has_at_least_one_migration_column() {
    for (table, columns) in migrations_schema() {
        assert!(!columns.is_empty(), "table {table} has zero migration columns");
    }
}

#[test]
fn schema_parity_events_table_is_flagged_append_only_by_schema() {
    assert!(TableName::Events.is_append_only());
    for table in TableName::ALL {
        if table != TableName::Events {
            assert!(!table.is_append_only(), "{table} must not be flagged append-only");
        }
    }
}
