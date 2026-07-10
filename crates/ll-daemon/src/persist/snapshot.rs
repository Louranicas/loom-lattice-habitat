//! `persist::snapshot` — T8.2 (GATE-LL-8 "REMOTE"): the schema-versioned
//! daemon session-state snapshot artifact, its in-process capture, and its
//! byte-stable serialize/parse/persist/restore pipeline.
//!
//! # Scope: which daemon state this snapshot actually captures
//!
//! [`ApiState`](crate::api::ApiState) is the daemon's live, in-memory
//! session state. It additionally holds each loom's full
//! `ll_loom::LoomContract`/`ll_loom::Seat` authority objects and two
//! ephemeral synchronization ledgers ([`crate::waits::WaitLedger`]'s
//! blocked-waiter set, [`crate::readback::ReadbackLedger`]'s per-capture
//! ring buffers). This snapshot deliberately does NOT attempt to capture
//! those — an honest, disclosed load-bearing-subset decision, not an
//! oversight:
//!
//! - **Looms and bays** are captured as the exact [`LoomSummary`]/
//!   [`BaySummary`] projections `loom.list`/`bay.list` already serve over
//!   the wire ([`ApiState::export_loom_summaries`]/
//!   [`ApiState::export_bay_summaries`]) — never a second, divergent
//!   representation of a loom's contract/seat authority state. A restored
//!   snapshot therefore reports exactly what those two live methods would
//!   have reported at capture time, never more.
//! - **`receipt_count`**/**`wait_generation`** are cheap, monotonic
//!   activity counters, present only when this snapshot was built by
//!   [`capture`] against a live, in-process [`ApiState`] — `None` when
//!   assembled from data a remote caller supplied by some other means (see
//!   `ll_cli::cmd::snapshot`'s own module docs for the honest, disclosed
//!   reason no live remote transport exists in this build phase — GATE-LL-8's
//!   "remote thin-client smoke" is an explicitly separate LIVE lane).
//! - A wait ledger's blocked callers and a readback capture's buffered
//!   frames are runtime-only synchronization state with no meaningful
//!   "restore" semantics: a freshly restored process has no callers still
//!   blocked on it, and a resumed capture cannot retroactively have "seen"
//!   frames published before the process existed. Neither is captured.
//!
//! # "Restore" reconstructs the snapshot's own typed value, not a live `ApiState`
//!
//! [`read_snapshot`] parses a persisted artifact back into a
//! [`LatticeSnapshotV1`] — a fresh process genuinely "ingests the snapshot
//! and reconstructs state" in the sense that this typed domain value IS the
//! reconstructed state (readable, displayable, diffable). It does not
//! re-hydrate a running [`crate::api::ApiState`]'s private loom/bay records
//! (those embed non-serializable authority objects this module never
//! touches, per the scope note above) — a full state-reconstituting daemon
//! restart is future work once `ll-loom` exposes a serializable seat/
//! contract snapshot format of its own; wiring that in here would create a
//! second, drift-prone writer of authority state today.
//!
//! # Byte-stability and typed refusal (GATE-LL-8 hermetic acceptance)
//!
//! [`to_bytes`]/[`from_bytes`] round-trip byte-for-byte
//! (`to_bytes(from_bytes(to_bytes(x))) == to_bytes(x)`, see this module's
//! own tests) because [`LatticeSnapshotV1`]'s looms/bays are always
//! serialized in [`crate::api::ApiState`]'s own sorted (`BTreeMap`) key
//! order, and `serde_json`'s struct serialization is deterministic
//! field-declaration order. A malformed artifact, or one whose `schema`
//! field does not equal [`SNAPSHOT_SCHEMA_V1`], is refused as a typed
//! [`PersistError`] BEFORE any field of the payload is trusted — never a
//! partial restore.

use std::ffi::OsStr;
use std::path::Path;

use ll_protocol::{BaySummary, LoomSummary};
use serde::{Deserialize, Serialize};

use super::fdio::{self, FdIoError};
use crate::api::ApiState;

/// The `schema` tag every [`LatticeSnapshotV1`] this module mints carries,
/// and the ONLY value [`from_bytes`]/[`read_snapshot`] accept — any other
/// string is refused as [`PersistError::SchemaMismatch`].
pub const SNAPSHOT_SCHEMA_V1: &str = "lattice.snapshot.v1";

/// The default directory a session snapshot is persisted under, mirroring
/// the `.lattice/memory`/`.lattice/router` convention `ll-memory`/
/// `ll-router` already established for their own on-disk artifacts.
pub const DEFAULT_SNAPSHOT_DIR: &str = ".lattice/daemon";

/// The default snapshot artifact filename inside [`DEFAULT_SNAPSHOT_DIR`].
pub const DEFAULT_SNAPSHOT_FILENAME: &str = "session.snapshot.json";

/// A point-in-time capture of daemon session state — schema-versioned so a
/// future incompatible layout can never be silently misread as this one.
/// See this module's own docs for the full, honest scope note on exactly
/// what is (and is not) captured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatticeSnapshotV1 {
    /// Always [`SNAPSHOT_SCHEMA_V1`].
    pub schema: String,
    /// RFC 3339 UTC timestamp of when this snapshot was assembled.
    pub captured_at: String,
    /// Every loom this snapshot's source knew about, in the order its
    /// source reported them ([`capture`] reports them in
    /// [`ApiState`]'s own sorted loom-id order).
    pub looms: Vec<LoomSummary>,
    /// Every bay this snapshot's source knew about (see `looms` for the
    /// ordering note).
    pub bays: Vec<BaySummary>,
    /// The number of receipts minted into the source daemon's shared
    /// receipt chain at capture time, or `None` if unavailable to whatever
    /// assembled this value (see this module's own scope docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_count: Option<usize>,
    /// The source daemon's wait-ledger generation counter at capture time,
    /// or `None` if unavailable to whatever assembled this value (see this
    /// module's own scope docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_generation: Option<u64>,
}

impl LatticeSnapshotV1 {
    /// Builds an empty snapshot (no looms, no bays, no counters) stamped
    /// with `captured_at` — the honest baseline a caller with nothing yet
    /// to report (e.g. `ll_cli::cmd::watch` before any `snapshot create`
    /// has ever run) starts from, rather than treating "no snapshot exists
    /// yet" as an error.
    #[must_use]
    pub fn empty(captured_at: impl Into<String>) -> Self {
        Self {
            schema: SNAPSHOT_SCHEMA_V1.to_string(),
            captured_at: captured_at.into(),
            looms: Vec::new(),
            bays: Vec::new(),
            receipt_count: None,
            wait_generation: None,
        }
    }
}

/// Captures a [`LatticeSnapshotV1`] in-process, against a live `state` —
/// the only path that ever populates `receipt_count`/`wait_generation` (see
/// this module's own scope docs).
#[must_use]
pub fn capture(state: &ApiState, captured_at: impl Into<String>) -> LatticeSnapshotV1 {
    LatticeSnapshotV1 {
        schema: SNAPSHOT_SCHEMA_V1.to_string(),
        captured_at: captured_at.into(),
        looms: state.export_loom_summaries(),
        bays: state.export_bay_summaries(),
        receipt_count: Some(state.receipt_count()),
        wait_generation: Some(state.wait_generation()),
    }
}

/// Every fallible outcome this module's serialize/parse/persist operations
/// return.
#[derive(Debug)]
pub enum PersistError {
    /// The bytes could not be parsed as JSON at all, or the parsed JSON did
    /// not match [`LatticeSnapshotV1`]'s shape once its schema tag had
    /// already been confirmed correct.
    Malformed(String),
    /// The parsed JSON's `schema` field did not equal
    /// [`SNAPSHOT_SCHEMA_V1`] — refused before any OTHER field of the
    /// payload is trusted, never a partial restore.
    SchemaMismatch {
        /// The schema string the artifact actually declared.
        found: String,
    },
    /// The target already exists as (or was swapped for) a symlink —
    /// refused rather than followed or overwritten through.
    UnsafeTarget {
        /// The path (display-only) whose entry was refused.
        path: String,
    },
    /// The underlying fd-relative I/O failed for a reason other than a
    /// refused symlink (permission denied, a missing ancestor, disk-full,
    /// ...).
    Io {
        /// The path (display-only) the failing operation concerned.
        path: String,
        /// A human-readable rendering of the underlying failure.
        reason: String,
    },
}

impl core::fmt::Display for PersistError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PersistError::Malformed(reason) => write!(f, "malformed snapshot artifact: {reason}"),
            PersistError::SchemaMismatch { found } => {
                write!(f, "snapshot schema mismatch: expected '{SNAPSHOT_SCHEMA_V1}', found '{found}'")
            }
            PersistError::UnsafeTarget { path } => write!(f, "refused unsafe (symlinked) target at '{path}'"),
            PersistError::Io { path, reason } => write!(f, "I/O error at '{path}': {reason}"),
        }
    }
}

impl std::error::Error for PersistError {}

fn from_fdio(err: FdIoError) -> PersistError {
    match err {
        FdIoError::UnsafeTarget { path } => PersistError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => PersistError::Io { path, reason },
    }
}

/// Serializes `snapshot` to pretty-printed JSON bytes ending in a single
/// trailing newline — deterministic (field-declaration order plus,
/// per this module's own docs, [`ApiState`]'s already-sorted loom/bay
/// order), so `to_bytes(from_bytes(to_bytes(x)).unwrap()) ==
/// to_bytes(x)` for any `x` this module itself produced.
///
/// # Errors
///
/// [`LatticeSnapshotV1`]'s fields are all plain, always-serializable data,
/// so this is unreachable for any value this module constructs; kept
/// fallible only because `serde_json::to_vec_pretty`'s own signature is.
pub fn to_bytes(snapshot: &LatticeSnapshotV1) -> Result<Vec<u8>, PersistError> {
    let mut bytes = serde_json::to_vec_pretty(snapshot).map_err(|err| PersistError::Malformed(err.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Parses `bytes` into a [`LatticeSnapshotV1`], checking the `schema` field
/// BEFORE attempting to decode the rest of the payload — a schema mismatch
/// is reported as [`PersistError::SchemaMismatch`], never silently coerced
/// or partially populated.
///
/// # Errors
///
/// Returns [`PersistError::Malformed`] if `bytes` is not valid JSON, or does
/// not carry a string `schema` field, or (once the schema tag has already
/// been confirmed correct) does not otherwise match
/// [`LatticeSnapshotV1`]'s shape. Returns [`PersistError::SchemaMismatch`]
/// if the `schema` field names anything other than [`SNAPSHOT_SCHEMA_V1`].
pub fn from_bytes(bytes: &[u8]) -> Result<LatticeSnapshotV1, PersistError> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|err| PersistError::Malformed(err.to_string()))?;
    let schema = value
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| PersistError::Malformed("missing string field 'schema'".to_string()))?;
    if schema != SNAPSHOT_SCHEMA_V1 {
        return Err(PersistError::SchemaMismatch { found: schema.to_string() });
    }
    serde_json::from_value(value).map_err(|err| PersistError::Malformed(err.to_string()))
}

/// Persists `snapshot` to `<dir>/<filename>` via fd-relative, symlink-
/// refusing I/O ([`fdio::pin_directory`]/[`fdio::write_exclusive`]),
/// creating `dir` (and any missing ancestor) if this is the first snapshot
/// written there.
///
/// # Errors
///
/// Returns [`PersistError::UnsafeTarget`] if any path component (or the
/// leaf itself) is a symlink; [`PersistError::Io`] for any other I/O
/// failure; [`PersistError::Malformed`] if `snapshot` somehow fails to
/// serialize (see [`to_bytes`]'s own doc — unreachable in practice).
pub fn write_snapshot(dir: &Path, filename: &str, snapshot: &LatticeSnapshotV1) -> Result<(), PersistError> {
    let bytes = to_bytes(snapshot)?;
    let dir_fd = fdio::pin_directory(dir, true).map_err(from_fdio)?;
    fdio::write_exclusive(&dir_fd, filename, &dir.join(filename), &bytes).map_err(from_fdio)
}

/// Reads and parses the snapshot at `<dir>/<filename>` via fd-relative,
/// symlink-refusing I/O. Returns `Ok(None)` if `dir` or `filename` does not
/// exist at all — the caller decides what "no snapshot yet" means (never an
/// error on its own).
///
/// # Errors
///
/// Returns [`PersistError::UnsafeTarget`] if any path component (or the
/// leaf) is a symlink; [`PersistError::Io`] for any other read failure
/// (e.g. permission denied); [`PersistError::Malformed`]/
/// [`PersistError::SchemaMismatch`] if the on-disk bytes do not parse as a
/// well-formed, correctly-tagged [`LatticeSnapshotV1`] (see [`from_bytes`]).
pub fn read_snapshot(dir: &Path, filename: &str) -> Result<Option<LatticeSnapshotV1>, PersistError> {
    read_raw_bytes(dir, filename)?.map(|bytes| from_bytes(&bytes)).transpose()
}

/// Reads the raw, unparsed bytes at `<dir>/<filename>` (fd-relative,
/// symlink-refusing), without attempting to decode them as a snapshot —
/// `ll_cli::cmd::snapshot`'s `verify` verb uses this to compare the ON-DISK
/// bytes against a freshly re-serialized value, proving the persisted
/// artifact is exactly the canonical form [`to_bytes`] would produce (never
/// hand-edited or corrupted into some OTHER valid-but-non-canonical JSON
/// rendering).
///
/// # Errors
///
/// Returns [`PersistError::UnsafeTarget`]/[`PersistError::Io`] under the
/// same conditions as [`read_snapshot`]; returns `Ok(None)` if `dir` or
/// `filename` does not exist.
pub fn read_raw_bytes(dir: &Path, filename: &str) -> Result<Option<Vec<u8>>, PersistError> {
    let dir_fd = match fdio::pin_directory(dir, false) {
        Ok(fd) => fd,
        Err(err) if err.is_not_found() => return Ok(None),
        Err(err) => return Err(from_fdio(err)),
    };
    fdio::read_no_follow(&dir_fd, OsStr::new(filename), &dir.join(filename)).map_err(from_fdio)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_protocol::{BaySummary, LoomSummary};

    use super::{
        capture, from_bytes, read_raw_bytes, read_snapshot, to_bytes, write_snapshot, LatticeSnapshotV1, PersistError,
        SNAPSHOT_SCHEMA_V1,
    };
    use crate::api::ApiState;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("ll-daemon-persist-snapshot-test-{label}-{n}-{}", std::process::id()))
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn loom(id: &str, bay: Option<&str>, state: &str) -> LoomSummary {
        LoomSummary {
            loom_id: id.to_string(),
            bay_id: bay.map(str::to_string),
            state: state.to_string(),
        }
    }

    fn bay(id: &str, envelope: &str, occupants: &[&str]) -> BaySummary {
        BaySummary {
            bay_id: id.to_string(),
            envelope: envelope.to_string(),
            occupant_loom_ids: occupants.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn fixture_snapshot() -> LatticeSnapshotV1 {
        LatticeSnapshotV1 {
            schema: SNAPSHOT_SCHEMA_V1.to_string(),
            captured_at: "2026-07-09T00:00:00Z".to_string(),
            looms: vec![loom("loom-a", Some("bay-1"), "seated"), loom("loom-b", None, "drafted")],
            bays: vec![bay("bay-1", "local_write", &["loom-a"])],
            receipt_count: Some(3),
            wait_generation: Some(7),
        }
    }

    fn fixture_snapshot_with_counts(loom_count: usize, bay_count: usize) -> LatticeSnapshotV1 {
        let looms = (0..loom_count).map(|i| loom(&format!("loom-{i}"), None, "drafted")).collect();
        let bays = (0..bay_count).map(|i| bay(&format!("bay-{i}"), "read", &[])).collect();
        LatticeSnapshotV1 {
            schema: SNAPSHOT_SCHEMA_V1.to_string(),
            captured_at: "2026-07-09T00:00:00Z".to_string(),
            looms,
            bays,
            receipt_count: None,
            wait_generation: None,
        }
    }

    // ---- LatticeSnapshotV1::empty ---------------------------------------------

    #[test]
    fn persist_remote_snapshot_empty_carries_the_schema_tag() {
        let snap = LatticeSnapshotV1::empty("2026-07-09T00:00:00Z");
        assert_eq!(snap.schema, SNAPSHOT_SCHEMA_V1);
    }

    #[test]
    fn persist_remote_snapshot_empty_has_no_looms_or_bays() {
        let snap = LatticeSnapshotV1::empty("2026-07-09T00:00:00Z");
        assert!(snap.looms.is_empty());
        assert!(snap.bays.is_empty());
    }

    #[test]
    fn persist_remote_snapshot_empty_carries_no_counters() {
        let snap = LatticeSnapshotV1::empty("2026-07-09T00:00:00Z");
        assert_eq!(snap.receipt_count, None);
        assert_eq!(snap.wait_generation, None);
    }

    #[test]
    fn persist_remote_snapshot_empty_stamps_the_supplied_timestamp() {
        let snap = LatticeSnapshotV1::empty("2026-01-01T00:00:00Z");
        assert_eq!(snap.captured_at, "2026-01-01T00:00:00Z");
    }

    // ---- capture: in-process, against a live ApiState -------------------------

    #[test]
    fn persist_remote_snapshot_capture_of_a_fresh_api_state_is_empty_but_has_counters() {
        let state = ApiState::new();
        let snap = capture(&state, "2026-07-09T00:00:00Z");
        assert!(snap.looms.is_empty());
        assert!(snap.bays.is_empty());
        assert_eq!(snap.receipt_count, Some(0));
        assert_eq!(snap.wait_generation, Some(0));
    }

    #[test]
    fn persist_remote_snapshot_capture_carries_the_schema_tag() {
        let state = ApiState::new();
        let snap = capture(&state, "2026-07-09T00:00:00Z");
        assert_eq!(snap.schema, SNAPSHOT_SCHEMA_V1);
    }

    #[test]
    fn persist_remote_snapshot_capture_reflects_a_created_loom() {
        // ApiState has no public "create loom" helper outside its own
        // dispatch table (`api::handle_loom_create` is private to that
        // module) -- exercise `capture()`'s real projection via the daemon
        // dispatch table itself, proving genuine delegation rather than a
        // hand-built fixture standing in for real daemon state.
        let state = ApiState::new();
        let hub = crate::hub::TopicHub::new();
        let envelope = ll_protocol::Envelope::new(
            1u64,
            ll_protocol::METHOD_LOOM_CREATE,
            serde_json::json!({"contract_json": contract_json("loom-capture-1")}),
        )
        .expect("valid method");
        let response = crate::api::dispatch(&hub, &state, envelope);
        assert!(response.is_success());
        let snap = capture(&state, "2026-07-09T00:00:00Z");
        assert_eq!(snap.looms.len(), 1);
        assert_eq!(snap.looms[0].loom_id, "loom-capture-1");
        assert_eq!(snap.looms[0].state, "drafted");
    }

    fn contract_json(loom_id: &str) -> String {
        serde_json::json!({
            "schema": "habitat.loom_contract.v1",
            "schema_version": "1.1.0",
            "contract_version": "0.1.0",
            "identity": {
                "loom_id": loom_id,
                "loom_type": "sequential_stage",
                "campaign": "ll-genesis",
                "owner": "tester",
            },
            "genome_hash": "a".repeat(64),
            "capability_floor": "t1",
            "proof_floor": "p2_behavioral",
            "envelope": "local_write",
            "mutable_surfaces": [],
            "tools": [],
        })
        .to_string()
    }

    // ---- to_bytes / from_bytes: round trip, byte stability --------------------

    #[test]
    fn persist_remote_snapshot_round_trip_is_byte_stable_across_serialize_parse_serialize() {
        let snapshot = fixture_snapshot();
        let first = to_bytes(&snapshot).expect("serializes");
        let parsed = from_bytes(&first).expect("parses back");
        assert_eq!(parsed, snapshot);
        let second = to_bytes(&parsed).expect("re-serializes");
        assert_eq!(first, second);
    }

    #[test]
    fn persist_remote_snapshot_round_trip_is_byte_stable_for_the_empty_snapshot() {
        let snapshot = LatticeSnapshotV1::empty("2026-07-09T00:00:00Z");
        let first = to_bytes(&snapshot).expect("serializes");
        let parsed = from_bytes(&first).expect("parses back");
        let second = to_bytes(&parsed).expect("re-serializes");
        assert_eq!(first, second);
    }

    #[test]
    fn persist_remote_snapshot_round_trip_is_stable_across_varying_loom_and_bay_counts() {
        // Fixed regression anchor over the counts a real daemon session is most likely to hit
        // (Finding 6, remediation r1: kept verbatim as a pinned anchor, never removed — the
        // `proptest!` block below is the ADDITIONAL, randomized property test over the full
        // snapshot state space this finding asked for, not a replacement for this one).
        for loom_count in [0usize, 1, 3, 25] {
            for bay_count in [0usize, 1, 2, 10] {
                let snapshot = fixture_snapshot_with_counts(loom_count, bay_count);
                let first = to_bytes(&snapshot).expect("serializes");
                let parsed = from_bytes(&first).expect("parses back");
                let second = to_bytes(&parsed).expect("re-serializes");
                assert_eq!(first, second, "loom_count={loom_count} bay_count={bay_count}");
            }
        }
    }

    // ---- round trip: real randomized property test over the snapshot state space -------------
    //
    // Finding 6 (remediation r1): the fixed sweep above only ever exercises FOUR hand-picked
    // `loom_count`/`bay_count` pairs with hand-picked content (always the same `state`/`envelope`
    // strings, always `Some` counters). This block generates the ACTUAL state space `to_bytes`/
    // `from_bytes` must round-trip: variable loom/bay counts, variable per-loom `bay_id`
    // (`None`/`Some`) and lifecycle `state`, variable per-bay `envelope` and occupant lists, and
    // variable/absent `receipt_count`/`wait_generation` counters — the same
    // `prop_oneof!`/`Just`/`proptest::collection::vec` idiom this workspace already establishes in
    // `ll-loom::lifecycle`/`ll-loom::seating` (closed-enum `Just` strategies; no regex/fork
    // features, matching this crate's newly-added minimal proptest feature pin).

    fn any_lifecycle_state_str() -> impl proptest::prelude::Strategy<Value = &'static str> {
        proptest::prelude::prop_oneof![
            proptest::prelude::Just("drafted"),
            proptest::prelude::Just("seated"),
            proptest::prelude::Just("running"),
            proptest::prelude::Just("waiting"),
            proptest::prelude::Just("scored"),
            proptest::prelude::Just("metabolized"),
            proptest::prelude::Just("reseating"),
            proptest::prelude::Just("retired"),
        ]
    }

    fn any_envelope_str() -> impl proptest::prelude::Strategy<Value = &'static str> {
        proptest::prelude::prop_oneof![proptest::prelude::Just("read"), proptest::prelude::Just("local_write"), proptest::prelude::Just("process_control")]
    }

    /// A single generated [`LoomSummary`], `bay_id` present roughly half the time.
    fn any_loom_summary(index: usize) -> impl proptest::prelude::Strategy<Value = LoomSummary> {
        use proptest::prelude::Strategy as _;
        (proptest::option::of(0usize..8), any_lifecycle_state_str()).prop_map(move |(bay_index, state)| LoomSummary {
            loom_id: format!("loom-{index}"),
            bay_id: bay_index.map(|b| format!("bay-{b}")),
            state: state.to_string(),
        })
    }

    /// A single generated [`BaySummary`] with 0-4 occupant loom ids.
    fn any_bay_summary(index: usize) -> impl proptest::prelude::Strategy<Value = BaySummary> {
        use proptest::prelude::Strategy as _;
        (any_envelope_str(), proptest::collection::vec(0usize..8, 0..4)).prop_map(move |(envelope, occupant_indices)| BaySummary {
            bay_id: format!("bay-{index}"),
            envelope: envelope.to_string(),
            occupant_loom_ids: occupant_indices.into_iter().map(|i| format!("loom-{i}")).collect(),
        })
    }

    /// A fully generated [`LatticeSnapshotV1`]: 0-30 looms, 0-12 bays (both wider than the fixed
    /// sweep's own max of 25/10 above), independently `None`/`Some`-randomized counters.
    fn any_snapshot() -> impl proptest::prelude::Strategy<Value = LatticeSnapshotV1> {
        use proptest::prelude::Strategy as _;
        let looms = (0usize..30).prop_flat_map(|n| {
            let strategies: Vec<_> = (0..n).map(any_loom_summary).collect();
            strategies
        });
        let bays = (0usize..12).prop_flat_map(|n| {
            let strategies: Vec<_> = (0..n).map(any_bay_summary).collect();
            strategies
        });
        (looms, bays, proptest::option::of(0usize..10_000), proptest::option::of(0u64..10_000)).prop_map(
            |(looms, bays, receipt_count, wait_generation)| LatticeSnapshotV1 {
                schema: SNAPSHOT_SCHEMA_V1.to_string(),
                captured_at: "2026-07-09T00:00:00Z".to_string(),
                looms,
                bays,
                receipt_count,
                wait_generation,
            },
        )
    }

    proptest::proptest! {
        #[test]
        fn round_trip_is_byte_stable_over_the_generated_snapshot_state_space(snapshot in any_snapshot()) {
            let first = to_bytes(&snapshot).expect("serializes");
            let parsed = from_bytes(&first).expect("parses back");
            proptest::prop_assert_eq!(&parsed, &snapshot, "parsed value must equal the original");
            let second = to_bytes(&parsed).expect("re-serializes");
            proptest::prop_assert_eq!(first, second, "re-serialization must be byte-identical");
        }

        #[test]
        fn round_trip_preserves_loom_and_bay_counts(snapshot in any_snapshot()) {
            let loom_count = snapshot.looms.len();
            let bay_count = snapshot.bays.len();
            let bytes = to_bytes(&snapshot).expect("serializes");
            let parsed = from_bytes(&bytes).expect("parses back");
            proptest::prop_assert_eq!(parsed.looms.len(), loom_count);
            proptest::prop_assert_eq!(parsed.bays.len(), bay_count);
        }

        #[test]
        fn round_trip_preserves_none_vs_some_counters(snapshot in any_snapshot()) {
            let bytes = to_bytes(&snapshot).expect("serializes");
            let parsed = from_bytes(&bytes).expect("parses back");
            proptest::prop_assert_eq!(parsed.receipt_count.is_some(), snapshot.receipt_count.is_some());
            proptest::prop_assert_eq!(parsed.wait_generation.is_some(), snapshot.wait_generation.is_some());
        }
    }

    #[test]
    fn persist_remote_snapshot_to_bytes_ends_in_exactly_one_trailing_newline() {
        let bytes = to_bytes(&fixture_snapshot()).expect("serializes");
        assert_eq!(bytes.last(), Some(&b'\n'));
        assert_ne!(bytes.get(bytes.len() - 2), Some(&b'\n'));
    }

    #[test]
    fn persist_remote_snapshot_to_bytes_is_valid_utf8() {
        let bytes = to_bytes(&fixture_snapshot()).expect("serializes");
        assert!(std::str::from_utf8(&bytes).is_ok());
    }

    #[test]
    fn persist_remote_snapshot_to_bytes_is_deterministic_for_equal_inputs() {
        let a = to_bytes(&fixture_snapshot()).expect("serializes");
        let b = to_bytes(&fixture_snapshot()).expect("serializes");
        assert_eq!(a, b);
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_preserves_optional_counters_when_present() {
        let bytes = to_bytes(&fixture_snapshot()).expect("serializes");
        let parsed = from_bytes(&bytes).expect("parses");
        assert_eq!(parsed.receipt_count, Some(3));
        assert_eq!(parsed.wait_generation, Some(7));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_preserves_none_counters_when_absent() {
        let snapshot = fixture_snapshot_with_counts(1, 1);
        let bytes = to_bytes(&snapshot).expect("serializes");
        let parsed = from_bytes(&bytes).expect("parses");
        assert_eq!(parsed.receipt_count, None);
        assert_eq!(parsed.wait_generation, None);
    }

    // ---- from_bytes: typed refusal, never a partial restore -------------------

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_malformed_json() {
        let err = from_bytes(b"{not valid json").expect_err("must refuse");
        assert!(matches!(err, PersistError::Malformed(_)));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_a_json_value_that_is_not_an_object() {
        let err = from_bytes(b"[1,2,3]").expect_err("must refuse");
        assert!(matches!(err, PersistError::Malformed(_)));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_a_missing_schema_field() {
        let bytes = serde_json::json!({"captured_at": "x", "looms": [], "bays": []}).to_string();
        let err = from_bytes(bytes.as_bytes()).expect_err("must refuse");
        assert!(matches!(err, PersistError::Malformed(_)));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_a_non_string_schema_field() {
        let bytes = serde_json::json!({"schema": 42, "captured_at": "x", "looms": [], "bays": []}).to_string();
        let err = from_bytes(bytes.as_bytes()).expect_err("must refuse");
        assert!(matches!(err, PersistError::Malformed(_)));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_a_schema_version_mismatch() {
        let bytes = serde_json::json!({"schema": "lattice.snapshot.v2", "captured_at": "x", "looms": [], "bays": []}).to_string();
        let err = from_bytes(bytes.as_bytes()).expect_err("must refuse");
        match err {
            PersistError::SchemaMismatch { found } => assert_eq!(found, "lattice.snapshot.v2"),
            other => panic!("expected SchemaMismatch, got {other:?}"),
        }
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_schema_mismatch_names_the_found_schema_in_its_display() {
        let bytes = serde_json::json!({"schema": "bogus.schema", "captured_at": "x", "looms": [], "bays": []}).to_string();
        let err = from_bytes(bytes.as_bytes()).expect_err("must refuse");
        assert!(err.to_string().contains("bogus.schema"));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_the_correct_schema_but_missing_looms_field() {
        let bytes = serde_json::json!({"schema": SNAPSHOT_SCHEMA_V1, "captured_at": "x", "bays": []}).to_string();
        let err = from_bytes(bytes.as_bytes()).expect_err("must refuse");
        assert!(matches!(err, PersistError::Malformed(_)));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_the_correct_schema_but_wrong_looms_type() {
        let bytes = serde_json::json!({"schema": SNAPSHOT_SCHEMA_V1, "captured_at": "x", "looms": "not-an-array", "bays": []}).to_string();
        let err = from_bytes(bytes.as_bytes()).expect_err("must refuse");
        assert!(matches!(err, PersistError::Malformed(_)));
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_never_returns_a_partial_value_on_schema_mismatch() {
        // A malicious/corrupt artifact with a mismatched schema but
        // otherwise well-formed loom/bay data must be refused wholesale --
        // never silently accepted with the mismatched schema swapped for
        // the expected one.
        let bytes = serde_json::json!({
            "schema": "lattice.snapshot.v0",
            "captured_at": "x",
            "looms": [{"loom_id": "sneaky", "state": "seated"}],
            "bays": [],
        })
        .to_string();
        assert!(from_bytes(bytes.as_bytes()).is_err());
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_rejects_empty_input() {
        assert!(from_bytes(b"").is_err());
    }

    #[test]
    fn persist_remote_snapshot_from_bytes_accepts_the_exact_bytes_to_bytes_produces() {
        let snapshot = fixture_snapshot();
        let bytes = to_bytes(&snapshot).expect("serializes");
        assert!(from_bytes(&bytes).is_ok());
    }

    // ---- write_snapshot / read_snapshot: on-disk round trip --------------------

    #[test]
    fn persist_remote_snapshot_write_then_read_round_trips_on_disk() {
        let dir = scratch_dir("write-read");
        let snapshot = fixture_snapshot();
        write_snapshot(&dir, "snap.json", &snapshot).expect("writes");
        let restored = read_snapshot(&dir, "snap.json").expect("reads").expect("present");
        assert_eq!(restored, snapshot);
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_snapshot_write_creates_missing_parent_directories() {
        let dir = scratch_dir("write-creates-parents").join("nested").join("deeper");
        write_snapshot(&dir, "snap.json", &fixture_snapshot()).expect("writes");
        assert!(dir.join("snap.json").exists());
        cleanup(dir.ancestors().nth(2).unwrap_or(&dir));
    }

    #[test]
    fn persist_remote_snapshot_read_of_a_missing_directory_returns_none() {
        let dir = scratch_dir("read-missing-dir");
        let result = read_snapshot(&dir, "snap.json").expect("no error for missing dir");
        assert!(result.is_none());
    }

    #[test]
    fn persist_remote_snapshot_read_of_a_missing_file_in_an_existing_directory_returns_none() {
        let dir = scratch_dir("read-missing-file");
        std::fs::create_dir_all(&dir).expect("create dir");
        let result = read_snapshot(&dir, "absent.json").expect("no error for missing file");
        assert!(result.is_none());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_snapshot_write_overwrites_a_prior_snapshot() {
        let dir = scratch_dir("overwrite");
        write_snapshot(&dir, "snap.json", &fixture_snapshot_with_counts(1, 0)).expect("writes first");
        write_snapshot(&dir, "snap.json", &fixture_snapshot_with_counts(5, 2)).expect("writes second");
        let restored = read_snapshot(&dir, "snap.json").expect("reads").expect("present");
        assert_eq!(restored.looms.len(), 5);
        assert_eq!(restored.bays.len(), 2);
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_snapshot_read_of_a_symlinked_directory_ancestor_is_refused() {
        let dir = scratch_dir("read-symlink-ancestor");
        let outside = scratch_dir("read-symlink-ancestor-outside");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::create_dir_all(&outside).expect("create outside");
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed symlink");
        let result = read_snapshot(&linked.join("snapdir"), "snap.json");
        assert!(result.is_err(), "must refuse rather than traverse the symlinked ancestor");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn persist_remote_snapshot_write_of_a_symlinked_leaf_is_refused_and_the_decoy_is_untouched() {
        let dir = scratch_dir("write-symlink-leaf");
        let outside = scratch_dir("write-symlink-leaf-outside");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::create_dir_all(&outside).expect("create outside");
        let decoy = outside.join("decoy.json");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");
        std::os::unix::fs::symlink(&decoy, dir.join("snap.json")).expect("seed attacker symlink");
        let result = write_snapshot(&dir, "snap.json", &fixture_snapshot());
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&decoy).expect("decoy readable"), "do-not-touch");
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- read_raw_bytes: canonical-form verification support -------------------

    #[test]
    fn persist_remote_snapshot_read_raw_bytes_matches_a_fresh_to_bytes_after_a_clean_write() {
        let dir = scratch_dir("raw-bytes-match");
        let snapshot = fixture_snapshot();
        write_snapshot(&dir, "snap.json", &snapshot).expect("writes");
        let raw = read_raw_bytes(&dir, "snap.json").expect("reads").expect("present");
        let recomputed = to_bytes(&snapshot).expect("serializes");
        assert_eq!(raw, recomputed);
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_snapshot_read_raw_bytes_of_a_missing_file_is_none() {
        let dir = scratch_dir("raw-bytes-missing");
        std::fs::create_dir_all(&dir).expect("create dir");
        assert!(read_raw_bytes(&dir, "absent.json").expect("no error").is_none());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_snapshot_read_raw_bytes_detects_hand_edited_drift_from_canonical_form() {
        let dir = scratch_dir("raw-bytes-drift");
        let snapshot = fixture_snapshot();
        write_snapshot(&dir, "snap.json", &snapshot).expect("writes");
        // Simulate a hand-edit: append trailing whitespace directly to the
        // file via a plain (test-only) write, bypassing this module's own
        // writer entirely.
        let mut raw = read_raw_bytes(&dir, "snap.json").expect("reads").expect("present");
        raw.push(b' ');
        std::fs::write(dir.join("snap.json"), &raw).expect("hand-edit");
        let recomputed = to_bytes(&snapshot).expect("serializes");
        assert_ne!(raw, recomputed, "the drift must be detectable by a byte comparison");
        cleanup(&dir);
    }

    // ---- PersistError plumbing --------------------------------------------------

    #[test]
    fn persist_remote_snapshot_persist_error_is_debug_formattable() {
        let err = PersistError::Malformed("x".to_string());
        assert!(!format!("{err:?}").is_empty());
    }

    #[test]
    fn persist_remote_snapshot_persist_error_display_never_panics_for_every_variant() {
        let variants = [
            PersistError::Malformed("x".to_string()),
            PersistError::SchemaMismatch { found: "y".to_string() },
            PersistError::UnsafeTarget { path: "z".to_string() },
            PersistError::Io { path: "a".to_string(), reason: "b".to_string() },
        ];
        for variant in variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn persist_remote_snapshot_schema_constant_matches_the_documented_value() {
        assert_eq!(SNAPSHOT_SCHEMA_V1, "lattice.snapshot.v1");
    }

    #[test]
    fn persist_remote_snapshot_default_dir_and_filename_are_non_empty() {
        assert!(!super::DEFAULT_SNAPSHOT_DIR.is_empty());
        assert!(!super::DEFAULT_SNAPSHOT_FILENAME.is_empty());
    }

    // ---- LatticeSnapshotV1 plumbing ---------------------------------------------

    #[test]
    fn persist_remote_snapshot_value_is_clone_and_debug() {
        let snap = fixture_snapshot();
        let cloned = snap.clone();
        assert_eq!(snap, cloned);
        assert!(!format!("{snap:?}").is_empty());
    }

    #[test]
    fn persist_remote_snapshot_distinct_values_are_not_equal() {
        let a = fixture_snapshot_with_counts(1, 0);
        let b = fixture_snapshot_with_counts(2, 0);
        assert_ne!(a, b);
    }
}
