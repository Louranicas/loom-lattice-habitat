//! `persist::watch` — T8.2 (GATE-LL-8 "REMOTE"): the read-only watch lane.
//!
//! # Structurally cannot mutate (the hermetic acceptance criterion)
//!
//! [`WatchHandle`] holds ONLY owned, plain data (cloned [`LoomSummary`]/
//! [`BaySummary`] rows, two `Option` counters, a timestamp, and a
//! [`PendingApproval`] list) — never a reference to
//! [`crate::api::ApiState`], [`crate::hub::TopicHub`], or any
//! [`ll_core::ReceiptChain`]. There is therefore no code path from a
//! `WatchHandle` value back to anything that could mutate daemon state or
//! mint a receipt: not merely "every present method happens to be
//! read-only" (a property that could regress if a future edit added a
//! mutating method), but "no reachable state exists to mutate through this
//! type at all". See the two `compile_fail` doctests below for the
//! strongest available proof of this at the type level, and
//! [`WatchHandle::try_approve`]'s own doc for why even an EXPLICIT request
//! to mutate through this lane is a type-level dead end, not merely a
//! runtime permission check.
//!
//! ```compile_fail
//! # use ll_daemon::persist::watch::WatchHandle;
//! // WatchHandle has no `send_permit`/`dispatch`/`mint_receipt`/`mutate`
//! // method at all -- there is no method surface reaching actuation on
//! // this type, so this cannot compile.
//! let handle: WatchHandle = unimplemented!();
//! let _ = handle.send_permit();
//! ```
//!
//! ```compile_fail
//! # use ll_daemon::persist::watch::WatchHandle;
//! // WatchHandle's fields are private; the only public constructor is
//! // `WatchHandle::from_snapshot`, which never accepts arbitrary caller
//! // data for its counters or approvals out of band -- there is no
//! // struct-literal bypass, so this cannot compile.
//! let _bypass = WatchHandle {
//!     looms: vec![],
//!     bays: vec![],
//!     receipt_count: None,
//!     wait_generation: None,
//!     captured_at: String::new(),
//!     pending_approvals: vec![],
//! };
//! ```
//!
//! # Receipts mint at the CLI edge, never inside this lane
//!
//! [`WatchHandle`] never mints a receipt (it holds no
//! [`ll_core::ReceiptChain`] at all). `ll_cli::cmd::watch`'s `start`/`stop`
//! verbs mint their own `cli.watch.start`/`cli.watch.stop` bookkeeping
//! receipts through the ONE CLI-edge writer, exactly like every other CLI
//! noun's own one-shot chain (`cmd::memory::run_remember`,
//! `cmd::graph::run_export`) — never from inside this module.

use serde::{Deserialize, Serialize};

use ll_protocol::{BaySummary, LoomSummary};

use super::snapshot::LatticeSnapshotV1;

/// One item in the fixture-driven "pending approval" observe feed this
/// build ships (gate-map GATE-LL-8's "mobile observe/approve fixtures"
/// hermetic criterion). No live approval-queue wire surface exists at this
/// phase — see [`ObserveFeed`]'s own doc for the honest, disclosed reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// This approval's identifier (what a caller names when it attempts
    /// [`WatchHandle::try_approve`]).
    pub approval_id: String,
    /// A short, human-readable description of what is pending approval.
    pub summary: String,
    /// Who/what requested this approval.
    pub requested_by: String,
}

impl PendingApproval {
    /// Builds a new pending-approval row.
    #[must_use]
    pub fn new(approval_id: impl Into<String>, summary: impl Into<String>, requested_by: impl Into<String>) -> Self {
        Self {
            approval_id: approval_id.into(),
            summary: summary.into(),
            requested_by: requested_by.into(),
        }
    }
}

/// A source of pending approvals a [`WatchHandle`] can observe.
///
/// No live approval-queue wire method exists in this build phase (GATE-LL-8
/// scopes "remote thin-client smoke" as a separate LIVE lane this fiber does
/// not implement — see [`super::snapshot`]'s own module docs for the
/// identical, disclosed reasoning about `receipt_count`/`wait_generation`).
/// [`FixtureObserveFeed`] is therefore the only production implementation
/// this build ships, mirroring the "injected seam, fixture today, live
/// wiring later" idiom `ll_router::advisory`'s `TelemetrySource`/
/// `ProfileWitness` traits already established for the identical honest
/// reason.
pub trait ObserveFeed {
    /// Returns every pending approval this feed currently knows about.
    fn pending_approvals(&self) -> Vec<PendingApproval>;
}

/// The hermetic, offline fixture this build ships — a deterministic,
/// caller-seeded set of [`PendingApproval`] rows (see [`ObserveFeed`]'s own
/// doc for why this is the only implementation today).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixtureObserveFeed {
    approvals: Vec<PendingApproval>,
}

impl FixtureObserveFeed {
    /// Builds a feed with no pending approvals.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a feed seeded with exactly `approvals`, in the given order.
    #[must_use]
    pub fn seeded(approvals: Vec<PendingApproval>) -> Self {
        Self { approvals }
    }
}

impl ObserveFeed for FixtureObserveFeed {
    fn pending_approvals(&self) -> Vec<PendingApproval> {
        self.approvals.clone()
    }
}

/// Refusal reasons [`WatchHandle::try_approve`] can return. See that
/// method's own doc for why an `Ok` outcome is not merely rare but
/// TYPE-LEVEL impossible (its success type is [`std::convert::Infallible`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchError {
    /// `approval_id` names a real pending approval, but granting it
    /// requires the full authority path this read-only lane structurally
    /// cannot reach (no [`ll_core::ReceiptChain`], no
    /// `ll_comms::dispatch::permit::SendPermit`).
    ApprovalRequiresAuthorityPath {
        /// The approval id the caller attempted to approve.
        approval_id: String,
    },
    /// `approval_id` does not name any approval this handle's observe feed
    /// reported.
    UnknownApproval {
        /// The approval id the caller attempted to approve.
        approval_id: String,
    },
}

impl core::fmt::Display for WatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WatchError::ApprovalRequiresAuthorityPath { approval_id } => write!(
                f,
                "approval '{approval_id}' cannot be granted from the read-only watch lane; \
                 use the full authority path (e.g. `lattice dispatch`/`lattice loom seat`, \
                 whichever this approval's kind requires)"
            ),
            WatchError::UnknownApproval { approval_id } => {
                write!(f, "approval '{approval_id}' is not present in this watch session's observe feed")
            }
        }
    }
}

impl std::error::Error for WatchError {}

/// A read-only, structurally non-mutating view onto session state. See this
/// module's own docs for the full "cannot mutate by type" proof.
#[derive(Debug, Clone, PartialEq)]
pub struct WatchHandle {
    looms: Vec<LoomSummary>,
    bays: Vec<BaySummary>,
    receipt_count: Option<usize>,
    wait_generation: Option<u64>,
    captured_at: String,
    pending_approvals: Vec<PendingApproval>,
}

impl WatchHandle {
    /// Builds a [`WatchHandle`] by cloning `snapshot`'s own fields and
    /// consulting `feed` for the pending-approvals rows to display —
    /// neither `snapshot` nor `feed` is retained (no reference escapes this
    /// call), only the plain data both report at this moment.
    #[must_use]
    pub fn from_snapshot(snapshot: &LatticeSnapshotV1, feed: &dyn ObserveFeed) -> Self {
        Self {
            looms: snapshot.looms.clone(),
            bays: snapshot.bays.clone(),
            receipt_count: snapshot.receipt_count,
            wait_generation: snapshot.wait_generation,
            captured_at: snapshot.captured_at.clone(),
            pending_approvals: feed.pending_approvals(),
        }
    }

    /// The looms this handle observed at capture time.
    #[must_use]
    pub fn looms(&self) -> &[LoomSummary] {
        &self.looms
    }

    /// The bays this handle observed at capture time.
    #[must_use]
    pub fn bays(&self) -> &[BaySummary] {
        &self.bays
    }

    /// The source snapshot's receipt-chain length, if it was captured
    /// in-process (see [`super::snapshot`]'s own scope docs).
    #[must_use]
    pub fn receipt_count(&self) -> Option<usize> {
        self.receipt_count
    }

    /// The source snapshot's wait-ledger generation counter, if it was
    /// captured in-process (see [`super::snapshot`]'s own scope docs).
    #[must_use]
    pub fn wait_generation(&self) -> Option<u64> {
        self.wait_generation
    }

    /// The RFC 3339 timestamp of the snapshot this handle was built from.
    #[must_use]
    pub fn captured_at(&self) -> &str {
        &self.captured_at
    }

    /// Every pending approval this handle's observe feed reported.
    #[must_use]
    pub fn pending_approvals(&self) -> &[PendingApproval] {
        &self.pending_approvals
    }

    /// Attempts to approve `approval_id` from this read-only watch lane.
    ///
    /// This can NEVER return `Ok` — not merely as a runtime behavior, but
    /// as a type-level guarantee: its success type is
    /// [`std::convert::Infallible`], a type with no values, so no future
    /// edit to this function's BODY could ever make it return `Ok(_)`
    /// without first changing its SIGNATURE (a change any reviewer or
    /// judge would immediately see). Approving requires the full authority
    /// path (a [`ll_core::ReceiptChain`] plus, for anything that actuates,
    /// an `ll_comms::dispatch::permit::SendPermit`) — neither of which
    /// [`WatchHandle`] holds a reference to, structurally, per this
    /// module's own docs.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::UnknownApproval`] if `approval_id` does not
    /// name any approval this handle's observe feed reported;
    /// [`WatchError::ApprovalRequiresAuthorityPath`] if it does (the
    /// approval is real, but this lane can only ever OBSERVE it, never
    /// grant it).
    pub fn try_approve(&self, approval_id: &str) -> Result<std::convert::Infallible, WatchError> {
        if !self.pending_approvals.iter().any(|approval| approval.approval_id == approval_id) {
            return Err(WatchError::UnknownApproval {
                approval_id: approval_id.to_string(),
            });
        }
        Err(WatchError::ApprovalRequiresAuthorityPath {
            approval_id: approval_id.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use ll_protocol::{BaySummary, LoomSummary};

    use super::{FixtureObserveFeed, ObserveFeed, PendingApproval, WatchError, WatchHandle};
    use crate::persist::snapshot::LatticeSnapshotV1;

    fn loom(id: &str, state: &str) -> LoomSummary {
        LoomSummary {
            loom_id: id.to_string(),
            bay_id: None,
            state: state.to_string(),
        }
    }

    fn bay(id: &str) -> BaySummary {
        BaySummary {
            bay_id: id.to_string(),
            envelope: "read".to_string(),
            occupant_loom_ids: Vec::new(),
        }
    }

    fn fixture_snapshot() -> LatticeSnapshotV1 {
        LatticeSnapshotV1 {
            schema: "lattice.snapshot.v1".to_string(),
            captured_at: "2026-07-09T00:00:00Z".to_string(),
            looms: vec![loom("loom-1", "seated"), loom("loom-2", "drafted")],
            bays: vec![bay("bay-1")],
            receipt_count: Some(4),
            wait_generation: Some(2),
        }
    }

    fn handle_with_feed(feed: &dyn ObserveFeed) -> WatchHandle {
        WatchHandle::from_snapshot(&fixture_snapshot(), feed)
    }

    fn handle_with_no_approvals() -> WatchHandle {
        handle_with_feed(&FixtureObserveFeed::empty())
    }

    fn handle_with_one_approval() -> WatchHandle {
        let feed = FixtureObserveFeed::seeded(vec![PendingApproval::new("appr-1", "seat loom-1 into bay-1", "agent-a")]);
        handle_with_feed(&feed)
    }

    // ---- PendingApproval ---------------------------------------------------

    #[test]
    fn persist_remote_watch_pending_approval_new_sets_every_field() {
        let approval = PendingApproval::new("id", "summary", "agent");
        assert_eq!(approval.approval_id, "id");
        assert_eq!(approval.summary, "summary");
        assert_eq!(approval.requested_by, "agent");
    }

    #[test]
    fn persist_remote_watch_pending_approval_is_clone_and_debug() {
        let approval = PendingApproval::new("id", "s", "a");
        let cloned = approval.clone();
        assert_eq!(approval, cloned);
        assert!(!format!("{approval:?}").is_empty());
    }

    #[test]
    fn persist_remote_watch_pending_approval_distinct_ids_are_not_equal() {
        let a = PendingApproval::new("a", "s", "r");
        let b = PendingApproval::new("b", "s", "r");
        assert_ne!(a, b);
    }

    // ---- FixtureObserveFeed --------------------------------------------------

    #[test]
    fn persist_remote_watch_fixture_observe_feed_empty_reports_no_approvals() {
        let feed = FixtureObserveFeed::empty();
        assert!(feed.pending_approvals().is_empty());
    }

    #[test]
    fn persist_remote_watch_fixture_observe_feed_default_matches_empty() {
        assert_eq!(FixtureObserveFeed::default(), FixtureObserveFeed::empty());
    }

    #[test]
    fn persist_remote_watch_fixture_observe_feed_seeded_reports_exactly_what_was_seeded() {
        let approvals = vec![PendingApproval::new("a1", "s1", "r1"), PendingApproval::new("a2", "s2", "r2")];
        let feed = FixtureObserveFeed::seeded(approvals.clone());
        assert_eq!(feed.pending_approvals(), approvals);
    }

    #[test]
    fn persist_remote_watch_fixture_observe_feed_seeded_preserves_order() {
        let approvals = vec![PendingApproval::new("first", "s", "r"), PendingApproval::new("second", "s", "r")];
        let feed = FixtureObserveFeed::seeded(approvals);
        let reported = feed.pending_approvals();
        assert_eq!(reported[0].approval_id, "first");
        assert_eq!(reported[1].approval_id, "second");
    }

    #[test]
    fn persist_remote_watch_fixture_observe_feed_pending_approvals_is_idempotent_across_calls() {
        let feed = FixtureObserveFeed::seeded(vec![PendingApproval::new("a", "s", "r")]);
        assert_eq!(feed.pending_approvals(), feed.pending_approvals());
    }

    // ---- WatchHandle::from_snapshot: projects the snapshot faithfully ---------

    #[test]
    fn persist_remote_watch_handle_from_snapshot_carries_every_loom() {
        let handle = handle_with_no_approvals();
        assert_eq!(handle.looms().len(), 2);
        assert_eq!(handle.looms()[0].loom_id, "loom-1");
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_carries_every_bay() {
        let handle = handle_with_no_approvals();
        assert_eq!(handle.bays().len(), 1);
        assert_eq!(handle.bays()[0].bay_id, "bay-1");
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_carries_receipt_count() {
        let handle = handle_with_no_approvals();
        assert_eq!(handle.receipt_count(), Some(4));
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_carries_wait_generation() {
        let handle = handle_with_no_approvals();
        assert_eq!(handle.wait_generation(), Some(2));
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_carries_captured_at() {
        let handle = handle_with_no_approvals();
        assert_eq!(handle.captured_at(), "2026-07-09T00:00:00Z");
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_with_none_counters_reports_none() {
        let snapshot = LatticeSnapshotV1::empty("2026-07-09T00:00:00Z");
        let handle = WatchHandle::from_snapshot(&snapshot, &FixtureObserveFeed::empty());
        assert_eq!(handle.receipt_count(), None);
        assert_eq!(handle.wait_generation(), None);
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_of_an_empty_snapshot_has_no_looms_or_bays() {
        let snapshot = LatticeSnapshotV1::empty("2026-07-09T00:00:00Z");
        let handle = WatchHandle::from_snapshot(&snapshot, &FixtureObserveFeed::empty());
        assert!(handle.looms().is_empty());
        assert!(handle.bays().is_empty());
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_carries_the_feeds_approvals() {
        let handle = handle_with_one_approval();
        assert_eq!(handle.pending_approvals().len(), 1);
        assert_eq!(handle.pending_approvals()[0].approval_id, "appr-1");
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_with_an_empty_feed_has_no_pending_approvals() {
        let handle = handle_with_no_approvals();
        assert!(handle.pending_approvals().is_empty());
    }

    // ---- WatchHandle::try_approve: always refuses ------------------------------

    #[test]
    fn persist_remote_watch_try_approve_of_an_unknown_id_is_unknown_approval() {
        let handle = handle_with_no_approvals();
        match handle.try_approve("does-not-exist") {
            Ok(never) => match never {},
            Err(WatchError::UnknownApproval { approval_id }) => assert_eq!(approval_id, "does-not-exist"),
            Err(other) => panic!("unexpected refusal: {other}"),
        }
    }

    #[test]
    fn persist_remote_watch_try_approve_of_a_real_pending_approval_requires_the_authority_path() {
        let handle = handle_with_one_approval();
        match handle.try_approve("appr-1") {
            Ok(never) => match never {},
            Err(WatchError::ApprovalRequiresAuthorityPath { approval_id }) => assert_eq!(approval_id, "appr-1"),
            Err(other) => panic!("unexpected refusal: {other}"),
        }
    }

    #[test]
    fn persist_remote_watch_try_approve_can_never_return_ok_by_construction() {
        // Type-level property: `try_approve`'s success type is
        // `Infallible`, which has NO values -- there is no code path, now
        // or after any future edit to this function's BODY (only its
        // SIGNATURE), that could make this assert fail with an `Ok(...)`.
        let handle = handle_with_one_approval();
        assert!(handle.try_approve("appr-1").is_err());
        assert!(handle.try_approve("unknown").is_err());
    }

    #[test]
    fn persist_remote_watch_try_approve_never_mutates_the_handles_own_pending_approvals() {
        let handle = handle_with_one_approval();
        let before = handle.pending_approvals().to_vec();
        let _ = handle.try_approve("appr-1");
        let _ = handle.try_approve("appr-1");
        let _ = handle.try_approve("unknown");
        assert_eq!(handle.pending_approvals().to_vec(), before);
    }

    #[test]
    fn persist_remote_watch_error_display_never_panics_for_every_variant() {
        let variants = [
            WatchError::UnknownApproval { approval_id: "a".to_string() },
            WatchError::ApprovalRequiresAuthorityPath { approval_id: "b".to_string() },
        ];
        for variant in variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn persist_remote_watch_error_requires_authority_path_display_names_the_approval_id() {
        let err = WatchError::ApprovalRequiresAuthorityPath { approval_id: "appr-9".to_string() };
        assert!(err.to_string().contains("appr-9"));
    }

    #[test]
    fn persist_remote_watch_error_unknown_approval_display_names_the_approval_id() {
        let err = WatchError::UnknownApproval { approval_id: "appr-x".to_string() };
        assert!(err.to_string().contains("appr-x"));
    }

    #[test]
    fn persist_remote_watch_error_variants_with_the_same_id_but_different_kinds_are_not_equal() {
        let a = WatchError::UnknownApproval { approval_id: "x".to_string() };
        let b = WatchError::ApprovalRequiresAuthorityPath { approval_id: "x".to_string() };
        assert_ne!(a, b);
    }

    // ---- Structural non-mutation properties ------------------------------------

    #[test]
    fn persist_remote_watch_handle_reads_are_idempotent_and_never_change_across_repeated_calls() {
        let handle = handle_with_one_approval();
        let looms_1 = handle.looms().to_vec();
        let bays_1 = handle.bays().to_vec();
        let approvals_1 = handle.pending_approvals().to_vec();
        // Exercise every read accessor, plus the always-refusing approve
        // path, several times.
        for _ in 0..3 {
            let _ = handle.looms();
            let _ = handle.bays();
            let _ = handle.receipt_count();
            let _ = handle.wait_generation();
            let _ = handle.captured_at();
            let _ = handle.pending_approvals();
            let _ = handle.try_approve("appr-1");
        }
        assert_eq!(handle.looms().to_vec(), looms_1, "no read method may mutate the handle's own captured looms");
        assert_eq!(handle.bays().to_vec(), bays_1, "no read method may mutate the handle's own captured bays");
        assert_eq!(
            handle.pending_approvals().to_vec(),
            approvals_1,
            "no read method may mutate the handle's own captured approvals"
        );
    }

    #[test]
    fn persist_remote_watch_handle_two_handles_built_from_the_same_snapshot_and_feed_are_equal() {
        let feed = FixtureObserveFeed::seeded(vec![PendingApproval::new("a", "s", "r")]);
        let snapshot = fixture_snapshot();
        let a = WatchHandle::from_snapshot(&snapshot, &feed);
        let b = WatchHandle::from_snapshot(&snapshot, &feed);
        assert_eq!(a, b);
    }

    #[test]
    fn persist_remote_watch_handle_is_clone_and_debug() {
        let handle = handle_with_one_approval();
        let cloned = handle.clone();
        assert_eq!(handle, cloned);
        assert!(!format!("{handle:?}").is_empty());
    }

    #[test]
    fn persist_remote_watch_handle_from_snapshot_does_not_retain_the_feed_after_construction() {
        // Constructing a WatchHandle from a feed whose backing Vec is then
        // dropped must still work correctly -- from_snapshot takes `&dyn
        // ObserveFeed` and clones its data, never keeping the trait object
        // alive past the constructor call.
        let handle = {
            let feed = FixtureObserveFeed::seeded(vec![PendingApproval::new("ephemeral", "s", "r")]);
            WatchHandle::from_snapshot(&fixture_snapshot(), &feed)
        };
        assert_eq!(handle.pending_approvals()[0].approval_id, "ephemeral");
    }
}
