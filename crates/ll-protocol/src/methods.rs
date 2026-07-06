//! Socket API v1 method surface (T2.3): dot-namespaced method-name
//! constants plus the typed `params`/`result` wire shapes every method
//! defined at this phase carries.
//!
//! Boundary: no business logic, no IO — pure wire shapes, matching this
//! crate's existing boundary law (see [`crate::envelope`]/[`crate::response`]/
//! [`crate::event`]). Every type here uses only primitives (`String`/`bool`/
//! `u64`/`Vec`/`Option`/[`serde_json::Value`]) rather than another lattice
//! crate's typed identifiers — the same rule [`crate::id::MessageId`]
//! documents for itself ("`ll-protocol` does not depend on `ll-core`").
//! `ll-daemon`'s dispatch table and `ll-cli`'s client/cmd modules both parse
//! these shapes from/into raw `Value` at their own boundary instead.
//!
//! # Namespaces
//!
//! Eight dot-namespaced method groups: [`loom`](self)/`loom.*`,
//! `pane.*`, `bay.*`, `wait.*`, `dispatch.*`, `receipt.*`, `events.*`,
//! `readback.*`. `receipt.*` is fully typed here as a forward-compatible
//! wire contract even though no P2 daemon handler or CLI leaf wires it yet —
//! the socket API's wire shape is versioned as a whole, not per-handler (see
//! `ll_daemon::api` and `ll_cli::cmd::receipt`'s own module docs for the
//! honest, non-fabricating stub this phase ships instead). `wait.pane`/
//! `wait.output` (T3.5) are, unlike `wait.loom`, genuine server-side
//! blocking waits (`ll_daemon::waits::WaitLedger`): a timed-out wait is a
//! receipted outcome (`Verdict::Partial`), never a swallowed error.
//! `readback.*` (T3.5) subscribes a named capture to a topic and seals a
//! point-in-time dump with a `"readback.seal"` receipt.
//!
//! Every params type is `Deserialize` (the daemon parses it out of an
//! [`crate::envelope::Envelope`]'s `params` field) and every result type is
//! `Serialize` (the daemon serializes it into a
//! [`crate::response::Response`]'s `result` field); every type additionally
//! derives `Serialize`/`JsonSchema` so `ll-cli` can build request bodies
//! and (later) so `ll-protocol`'s schema export can pick them up without a
//! shape change if `T2.3+1` wires them into
//! [`crate::schema::generate_schema_document`].

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

// ── loom ────────────────────────────────────────────────────────────────

/// Method name: list known looms, optionally filtered by bay/state.
pub const METHOD_LOOM_LIST: &str = "loom.list";
/// Method name: create (draft) a loom from a `LoomContract` v1 JSON body.
pub const METHOD_LOOM_CREATE: &str = "loom.create";
/// Method name: seat a drafted loom into a bay.
pub const METHOD_LOOM_SEAT: &str = "loom.seat";
/// Method name: read a loom's current lifecycle state.
pub const METHOD_LOOM_STATE: &str = "loom.state";

/// `params` for [`METHOD_LOOM_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct LoomListParams {
    /// Restrict the result to looms currently seated in this bay id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bay: Option<String>,
    /// Restrict the result to looms currently in this lifecycle state
    /// (canonical wire string, e.g. `"seated"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// One row of a [`LoomListResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomSummary {
    /// The loom's identifier.
    pub loom_id: String,
    /// The bay this loom is currently seated in, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bay_id: Option<String>,
    /// The loom's current lifecycle state (canonical wire string).
    pub state: String,
}

/// `result` for [`METHOD_LOOM_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct LoomListResult {
    /// The matching looms, in an implementation-defined but deterministic
    /// order (the daemon returns them sorted by `loom_id`).
    pub looms: Vec<LoomSummary>,
}

/// `params` for [`METHOD_LOOM_CREATE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomCreateParams {
    /// A `LoomContract` v1 document, serialized as a JSON string (not a
    /// nested object) so the daemon can hand it verbatim to
    /// `LoomContract::from_json` without a re-serialization round trip.
    pub contract_json: String,
}

/// `result` for [`METHOD_LOOM_CREATE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomCreateResult {
    /// The newly created loom's identifier (echoed from the contract).
    pub loom_id: String,
    /// The loom's lifecycle state immediately after creation (always
    /// `"drafted"` on success).
    pub state: String,
}

/// `params` for [`METHOD_LOOM_SEAT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomSeatParams {
    /// The loom to seat (must already exist via a prior [`METHOD_LOOM_CREATE`]).
    pub loom_id: String,
    /// The bay to seat it into.
    pub bay_id: String,
    /// The seat slot within that bay.
    pub seat_id: String,
    /// An opaque memory-continuity handle (must be non-blank).
    pub memory_token: String,
    /// The bay's permission-envelope ceiling (canonical wire string:
    /// `"read"`/`"local_write"`/`"process_control"`). A bay's envelope is
    /// fixed by its first seat call; later calls into the same bay must
    /// repeat the same value.
    pub bay_envelope: String,
    /// Who/what performed this seating action (recorded on the minted
    /// receipt).
    pub actor: String,
    /// An RFC 3339 UTC timestamp for the minted receipt.
    pub ts: String,
}

/// `result` for [`METHOD_LOOM_SEAT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomSeatResult {
    /// The seated loom's identifier.
    pub loom_id: String,
    /// The bay the loom is now seated in.
    pub bay_id: String,
    /// The seat slot the loom occupies.
    pub seat_id: String,
    /// The loom's lifecycle state after seating (always `"seated"` on
    /// success).
    pub state: String,
    /// The identifier of the `"seat.create"` receipt minted for this action.
    pub receipt_id: String,
}

/// `params` for [`METHOD_LOOM_STATE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomStateParams {
    /// The loom to query.
    pub loom_id: String,
}

/// `result` for [`METHOD_LOOM_STATE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomStateResult {
    /// The queried loom's identifier (echoed back).
    pub loom_id: String,
    /// The loom's current lifecycle state (canonical wire string).
    pub state: String,
}

// ── pane ────────────────────────────────────────────────────────────────

/// Method name: list the daemon's best-known pane/seat rows (honest-
/// degraded: reflects the `lattice://fleet/seats` topic, empty if nothing
/// has ever published to it).
pub const METHOD_PANE_LIST: &str = "pane.list";

/// `params` for [`METHOD_PANE_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct PaneListParams {
    /// Restrict the result to panes in this bay id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bay: Option<String>,
}

/// One row of a [`PaneListResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PaneRow {
    /// The pane's identifier.
    pub pane_id: String,
    /// The bay this pane belongs to.
    pub bay_id: String,
    /// The pane's reported state (topic-specific wire string).
    pub state: String,
    /// The task currently assigned to this pane's occupant, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
}

/// `result` for [`METHOD_PANE_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PaneListResult {
    /// The matching pane rows.
    pub panes: Vec<PaneRow>,
    /// The freshness/delivery state of the underlying topic frame this
    /// result was read from (`"live"`/`"degraded"`/`"down"`/`"stale"`/
    /// `"unknown"`/`"malformed"` — `"unknown"` when the topic has never
    /// been published to; `"malformed"` when a frame exists but its
    /// payload does not parse into `[PaneRow, ...]` (a schema-drifted
    /// producer — distinct from "unknown" and never silently reported as
    /// "genuinely zero panes"); honest-degraded law: never reported as
    /// `"live"` unless the topic itself is).
    pub source_state: String,
}

// ── bay ─────────────────────────────────────────────────────────────────

/// Method name: list bays the daemon has learned about (a bay becomes known
/// the first time a loom is seated into it).
pub const METHOD_BAY_LIST: &str = "bay.list";
/// Method name: read one bay's summary.
pub const METHOD_BAY_GET: &str = "bay.get";

/// `params` for [`METHOD_BAY_LIST`] (no fields; present so the wire shape is
/// an explicit empty object rather than bare `null`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct BayListParams {}

/// One row of a [`BayListResult`], and the payload of [`BayGetResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaySummary {
    /// The bay's identifier.
    pub bay_id: String,
    /// The bay's permission-envelope ceiling (canonical wire string).
    pub envelope: String,
    /// The identifiers of looms currently seated in this bay, sorted.
    pub occupant_loom_ids: Vec<String>,
}

/// `result` for [`METHOD_BAY_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct BayListResult {
    /// The known bays, sorted by `bay_id`.
    pub bays: Vec<BaySummary>,
}

/// `params` for [`METHOD_BAY_GET`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BayGetParams {
    /// The bay to read.
    pub bay_id: String,
}

/// `result` for [`METHOD_BAY_GET`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BayGetResult {
    /// The requested bay's summary.
    pub bay: BaySummary,
}

// ── wait ────────────────────────────────────────────────────────────────

/// Method name: check whether a loom has reached a target lifecycle state.
///
/// Honest-scope note: at this phase the daemon has no background lifecycle
/// driver, so this is a single-shot state check, not a server-side blocking
/// wait — a genuinely blocking `lattice wait loom` is implemented
/// client-side (`ll_cli::cmd::wait`) as a bounded poll loop over repeated
/// calls to this method, never fabricated as an instantaneous "done".
pub const METHOD_WAIT_LOOM: &str = "wait.loom";

/// `params` for [`METHOD_WAIT_LOOM`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitLoomParams {
    /// The loom to check.
    pub loom_id: String,
    /// The target lifecycle state (canonical wire string, e.g. `"scored"`).
    pub until: String,
    /// An optional caller-side timeout hint in milliseconds (advisory only;
    /// this single-shot method does not itself wait).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `result` for [`METHOD_WAIT_LOOM`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitLoomResult {
    /// The queried loom's identifier (echoed back).
    pub loom_id: String,
    /// The loom's current lifecycle state (canonical wire string).
    pub state: String,
    /// `true` if `state == until` at the moment of this call.
    pub reached: bool,
}

/// Method name: block (server-side, event-driven — `ll_daemon::waits::
/// WaitLedger`) until the pane/seat identified by `pane_id` reports the wire
/// state `until` on the `lattice://fleet/seats` topic, or `timeout_ms`
/// elapses, whichever comes first.
///
/// Unlike [`METHOD_WAIT_LOOM`] (a single-shot check the CLI polls
/// client-side), this method genuinely blocks the daemon's worker thread
/// for this connection: a timed-out wait is a receipted outcome
/// (`Verdict::Partial`, action `"wait.timeout"`), never a swallowed error or
/// a busy-poll loop.
pub const METHOD_WAIT_PANE: &str = "wait.pane";
/// Method name: block (server-side, event-driven) until the pane identified
/// by `pane_id`'s latest captured output line (`lattice://fleet/
/// outputs_digest`) contains the substring `contains`, or `timeout_ms`
/// elapses, whichever comes first. See [`METHOD_WAIT_PANE`]'s docs for the
/// shared blocking/receipting contract.
pub const METHOD_WAIT_OUTPUT: &str = "wait.output";

/// `params` for [`METHOD_WAIT_PANE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitPaneParams {
    /// The pane/seat to check.
    pub pane_id: String,
    /// The target wire state string (e.g. `"working"`, `"idle"`).
    pub until: String,
    /// How long (milliseconds) the daemon may block this connection's
    /// worker thread before minting a `"wait.timeout"` receipt and
    /// returning. Required (unlike `wait.loom`'s advisory, client-side-only
    /// `timeout_ms`) so a server-side blocking wait is always bounded.
    pub timeout_ms: u64,
    /// Who/what issued this wait (recorded on the minted receipt).
    pub actor: String,
    /// An RFC 3339 UTC timestamp for the minted receipt.
    pub ts: String,
}

/// `result` for [`METHOD_WAIT_PANE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitPaneResult {
    /// The queried pane/seat identifier (echoed back).
    pub pane_id: String,
    /// `true` if the target state was observed before `timeout_ms` elapsed.
    pub reached: bool,
    /// `true` if `timeout_ms` elapsed before the target state was ever
    /// observed. Mutually exclusive with `reached`.
    pub timed_out: bool,
    /// The identifier of the `"wait.satisfied"`/`"wait.timeout"` receipt
    /// minted for this call.
    pub receipt_id: String,
}

/// `params` for [`METHOD_WAIT_OUTPUT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitOutputParams {
    /// The pane to check.
    pub pane_id: String,
    /// The substring the pane's latest output line must contain.
    pub contains: String,
    /// How long (milliseconds) the daemon may block this connection's
    /// worker thread before minting a `"wait.timeout"` receipt and
    /// returning.
    pub timeout_ms: u64,
    /// Who/what issued this wait (recorded on the minted receipt).
    pub actor: String,
    /// An RFC 3339 UTC timestamp for the minted receipt.
    pub ts: String,
}

/// `result` for [`METHOD_WAIT_OUTPUT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitOutputResult {
    /// The queried pane identifier (echoed back).
    pub pane_id: String,
    /// `true` if a matching output line was observed before `timeout_ms`
    /// elapsed.
    pub reached: bool,
    /// `true` if `timeout_ms` elapsed before a matching output line was ever
    /// observed. Mutually exclusive with `reached`.
    pub timed_out: bool,
    /// The identifier of the `"wait.satisfied"`/`"wait.timeout"` receipt
    /// minted for this call.
    pub receipt_id: String,
}

// ── dispatch ────────────────────────────────────────────────────────────

/// Method name: submit a dispatch intent onto the shared dispatch-queue
/// topic. Honest-scope note: this records intake (the hub genuinely
/// persists and sequences the submission) — it does not claim the task ran
/// or completed.
pub const METHOD_DISPATCH_RUN: &str = "dispatch.run";
/// Method name: read the dispatch-queue topic's current frame without
/// consuming it.
pub const METHOD_DISPATCH_STATUS: &str = "dispatch.status";
/// Method name: consume (drain) the dispatch-queue topic's pending frame.
pub const METHOD_DISPATCH_DRAIN: &str = "dispatch.drain";

/// `params` for [`METHOD_DISPATCH_RUN`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DispatchRunParams {
    /// The dispatch target (a bay id, `loom:<name>`, or pane id — this
    /// phase does not itself parse the target grammar, it is carried
    /// through verbatim).
    pub target: String,
    /// The task text to dispatch.
    pub task: String,
}

/// `result` for [`METHOD_DISPATCH_RUN`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DispatchRunResult {
    /// `true` if the submission was accepted onto the queue topic.
    pub accepted: bool,
    /// The queue topic's freshly assigned sequence number for this
    /// submission.
    pub sequence: u64,
}

/// `params` for [`METHOD_DISPATCH_STATUS`] (no fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct DispatchStatusParams {}

/// `result` for [`METHOD_DISPATCH_STATUS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DispatchStatusResult {
    /// `true` if a submission is currently pending (not yet drained).
    pub pending: bool,
    /// The pending submission's age in milliseconds, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<u64>,
}

/// `params` for [`METHOD_DISPATCH_DRAIN`] (no fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct DispatchDrainParams {}

/// `result` for [`METHOD_DISPATCH_DRAIN`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DispatchDrainResult {
    /// `true` if a pending submission was drained by this call.
    pub drained: bool,
    /// The drained submission's payload, if any was drained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

// ── receipt (typed wire contract only — no P2 handler/CLI leaf) ─────────

/// Method name: list receipts, optionally filtered by bay/loom.
///
/// Not wired to a daemon handler or CLI leaf at this phase (see the module
/// docs); typed here so the wire contract is ready the moment a later phase
/// adds the real handler.
pub const METHOD_RECEIPT_LIST: &str = "receipt.list";
/// Method name: show one receipt by id.
pub const METHOD_RECEIPT_SHOW: &str = "receipt.show";
/// Method name: verify the full receipt chain.
pub const METHOD_RECEIPT_VERIFY: &str = "receipt.verify";

/// `params` for [`METHOD_RECEIPT_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptListParams {
    /// Restrict to receipts recorded for this bay id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bay_id: Option<String>,
    /// Restrict to receipts recorded for this loom id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loom_id: Option<String>,
}

/// One row of a [`ReceiptListResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptSummary {
    /// The receipt's identifier.
    pub id: String,
    /// The receipted action (e.g. `"seat.create"`).
    pub action: String,
    /// The receipt's verdict (canonical wire string).
    pub verdict: String,
}

/// `result` for [`METHOD_RECEIPT_LIST`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptListResult {
    /// The matching receipts, in chain order.
    pub receipts: Vec<ReceiptSummary>,
}

/// `params` for [`METHOD_RECEIPT_SHOW`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptShowParams {
    /// The receipt to show.
    pub id: String,
}

/// `result` for [`METHOD_RECEIPT_SHOW`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptShowResult {
    /// The receipt's identifier (echoed back).
    pub id: String,
    /// The receipted action.
    pub action: String,
    /// The receipt's verdict (canonical wire string).
    pub verdict: String,
    /// The receipt's RFC 3339 UTC timestamp.
    pub ts: String,
}

/// `params` for [`METHOD_RECEIPT_VERIFY`] (no fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptVerifyParams {}

/// `result` for [`METHOD_RECEIPT_VERIFY`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptVerifyResult {
    /// `true` if the full chain verified.
    pub verified: bool,
    /// The chain's length at verification time.
    pub length: u64,
}

// ── events ──────────────────────────────────────────────────────────────

/// Method name: subscribe to one or more `lattice://` topics.
///
/// Acknowledges the subscription and returns a snapshot of each accepted
/// topic's current frame; it does not itself establish a push stream (a
/// later phase adds server-push `Event` delivery over the same connection).
pub const METHOD_EVENTS_SUBSCRIBE: &str = "events.subscribe";

/// `params` for [`METHOD_EVENTS_SUBSCRIBE`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct EventsSubscribeParams {
    /// The topic names to subscribe to.
    #[serde(default)]
    pub topics: Vec<String>,
}

/// One row of an [`EventsSubscribeResult`]'s snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TopicSnapshotRow {
    /// The topic name.
    pub topic: String,
    /// The topic's current freshness/delivery state (wire string).
    pub state: String,
    /// Milliseconds since the topic's last publish.
    pub age_ms: u64,
    /// The topic's current sequence number.
    pub sequence: u64,
}

/// `result` for [`METHOD_EVENTS_SUBSCRIBE`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct EventsSubscribeResult {
    /// The requested topic names that are registered and active (accepted).
    pub subscribed: Vec<String>,
    /// The requested topic names that are not registered, or are reserved
    /// (rejected; never silently dropped).
    pub unknown: Vec<String>,
    /// A best-effort current snapshot for each subscribed topic (omits a
    /// topic that has never been published to).
    pub snapshot: Vec<TopicSnapshotRow>,
}

// ── readback ────────────────────────────────────────────────────────────

/// Method name: start (or restart) a named capture accumulating frames
/// published to a `lattice://` topic (`ll_daemon::readback::ReadbackLedger`).
/// Re-subscribing an already-known `capture_id` resets its buffer.
pub const METHOD_READBACK_SUBSCRIBE: &str = "readback.subscribe";
/// Method name: return a point-in-time dump of a capture's accumulated
/// frames and mint a `"readback.seal"` receipt recording the topic, frame
/// count, and first/last captured sequence numbers — the receipt (plus the
/// returned frames) is the evidence a downstream seal check consumes.
pub const METHOD_READBACK_DUMP: &str = "readback.dump";

/// `params` for [`METHOD_READBACK_SUBSCRIBE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadbackSubscribeParams {
    /// The capture identifier to (re)subscribe.
    pub capture_id: String,
    /// The `lattice://` topic to capture frames from.
    pub topic: String,
}

/// `result` for [`METHOD_READBACK_SUBSCRIBE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadbackSubscribeResult {
    /// The capture identifier (echoed back).
    pub capture_id: String,
    /// The topic now being captured (echoed back).
    pub topic: String,
    /// `true` on success (the daemon never returns this result type on
    /// failure — an unknown/reserved topic is a protocol-level error
    /// instead).
    pub subscribed: bool,
}

/// `params` for [`METHOD_READBACK_DUMP`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadbackDumpParams {
    /// The capture to dump.
    pub capture_id: String,
    /// Who/what requested this dump (recorded on the minted receipt).
    pub actor: String,
    /// An RFC 3339 UTC timestamp for the minted receipt.
    pub ts: String,
}

/// One captured frame row of a [`ReadbackDumpResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadbackDumpRow {
    /// The topic this frame was published to.
    pub topic: String,
    /// The frame's sequence number at the moment it was captured.
    pub sequence: u64,
    /// The frame's age in milliseconds at the moment it was captured.
    pub age_ms: u64,
    /// The frame's freshness/delivery state (wire string) at the moment it
    /// was captured.
    pub state: String,
    /// The topic-specific JSON body.
    pub payload: Value,
}

/// `result` for [`METHOD_READBACK_DUMP`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadbackDumpResult {
    /// The capture identifier this dump was read from (echoed back).
    pub capture_id: String,
    /// The topic that capture is subscribed to.
    pub topic: String,
    /// The captured frames, oldest first.
    pub frames: Vec<ReadbackDumpRow>,
    /// The identifier of the `"readback.seal"` receipt minted for this dump.
    pub receipt_id: String,
}

// ── method registry ───────────────────────────────────────────────────────

/// Every method name this phase's wire contract defines, in declaration
/// order. Includes `receipt.*` (typed, not yet handler-wired — see the
/// module docs).
pub const ALL_METHODS: &[&str] = &[
    METHOD_LOOM_LIST,
    METHOD_LOOM_CREATE,
    METHOD_LOOM_SEAT,
    METHOD_LOOM_STATE,
    METHOD_PANE_LIST,
    METHOD_BAY_LIST,
    METHOD_BAY_GET,
    METHOD_WAIT_LOOM,
    METHOD_WAIT_PANE,
    METHOD_WAIT_OUTPUT,
    METHOD_DISPATCH_RUN,
    METHOD_DISPATCH_STATUS,
    METHOD_DISPATCH_DRAIN,
    METHOD_RECEIPT_LIST,
    METHOD_RECEIPT_SHOW,
    METHOD_RECEIPT_VERIFY,
    METHOD_EVENTS_SUBSCRIBE,
    METHOD_READBACK_SUBSCRIBE,
    METHOD_READBACK_DUMP,
];

/// Returns `true` if `method` is one of [`ALL_METHODS`].
#[must_use]
pub fn is_known_method(method: &str) -> bool {
    ALL_METHODS.contains(&method)
}

/// Returns the dot-namespace prefix of `method` (the text before the first
/// `.`), or the whole string if it has no `.`. Mirrors
/// [`crate::envelope::Envelope::method_namespace`]'s own splitting rule,
/// duplicated here (rather than called) because this is a free function
/// over a bare `&str`, not an `Envelope` method.
#[must_use]
pub fn method_namespace(method: &str) -> &str {
    method
        .split_once('.')
        .map_or(method, |(namespace, _rest)| namespace)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        is_known_method, method_namespace, BayGetParams, BayGetResult, BayListParams,
        BayListResult, BaySummary, DispatchDrainParams, DispatchDrainResult, DispatchRunParams,
        DispatchRunResult, DispatchStatusParams, DispatchStatusResult, EventsSubscribeParams,
        EventsSubscribeResult, LoomCreateParams, LoomCreateResult, LoomListParams, LoomListResult,
        LoomSeatParams, LoomSeatResult, LoomStateParams, LoomStateResult, LoomSummary,
        PaneListParams, PaneListResult, PaneRow, ReadbackDumpParams, ReadbackDumpResult,
        ReadbackDumpRow, ReadbackSubscribeParams, ReadbackSubscribeResult, ReceiptListParams,
        ReceiptListResult, ReceiptShowParams, ReceiptShowResult, ReceiptSummary,
        ReceiptVerifyParams, ReceiptVerifyResult, TopicSnapshotRow, WaitLoomParams, WaitLoomResult,
        WaitOutputParams, WaitOutputResult, WaitPaneParams, WaitPaneResult, ALL_METHODS,
        METHOD_BAY_GET, METHOD_BAY_LIST, METHOD_DISPATCH_DRAIN, METHOD_DISPATCH_RUN,
        METHOD_DISPATCH_STATUS, METHOD_EVENTS_SUBSCRIBE, METHOD_LOOM_CREATE, METHOD_LOOM_LIST,
        METHOD_LOOM_SEAT, METHOD_LOOM_STATE, METHOD_PANE_LIST, METHOD_READBACK_DUMP,
        METHOD_READBACK_SUBSCRIBE, METHOD_RECEIPT_LIST, METHOD_RECEIPT_SHOW, METHOD_RECEIPT_VERIFY,
        METHOD_WAIT_LOOM, METHOD_WAIT_OUTPUT, METHOD_WAIT_PANE,
    };

    // ---- method-name registry ------------------------------------------

    #[test]
    fn all_methods_has_nineteen_entries() {
        assert_eq!(ALL_METHODS.len(), 19);
    }

    #[test]
    fn all_methods_are_pairwise_unique() {
        let mut sorted = ALL_METHODS.to_vec();
        let before = sorted.len();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), before, "duplicate method name in ALL_METHODS");
    }

    #[test]
    fn every_method_name_is_dot_namespaced() {
        for method in ALL_METHODS {
            assert!(method.contains('.'), "{method} is not dot-namespaced");
        }
    }

    #[test]
    fn every_method_name_is_non_empty_and_lowercase() {
        for method in ALL_METHODS {
            assert!(!method.is_empty());
            assert_eq!(*method, method.to_lowercase());
        }
    }

    #[test]
    fn is_known_method_true_for_every_registered_method() {
        for method in ALL_METHODS {
            assert!(is_known_method(method), "{method} should be known");
        }
    }

    #[test]
    fn is_known_method_false_for_unregistered_method() {
        assert!(!is_known_method("loom.explode"));
        assert!(!is_known_method(""));
        assert!(!is_known_method("bay.list.extra"));
    }

    #[test]
    fn method_namespace_splits_on_first_dot() {
        assert_eq!(method_namespace(METHOD_LOOM_SEAT), "loom");
        assert_eq!(method_namespace(METHOD_DISPATCH_STATUS), "dispatch");
    }

    #[test]
    fn method_namespace_returns_whole_string_without_a_dot() {
        assert_eq!(method_namespace("ping"), "ping");
    }

    #[test]
    fn namespaces_match_the_eight_documented_groups() {
        let namespaces: std::collections::BTreeSet<&str> =
            ALL_METHODS.iter().map(|m| method_namespace(m)).collect();
        let expected: std::collections::BTreeSet<&str> =
            ["loom", "pane", "bay", "wait", "dispatch", "receipt", "events", "readback"]
                .into_iter()
                .collect();
        assert_eq!(namespaces, expected);
    }

    #[test]
    fn loom_namespace_has_four_methods() {
        let count = ALL_METHODS
            .iter()
            .filter(|m| method_namespace(m) == "loom")
            .count();
        assert_eq!(count, 4);
    }

    #[test]
    fn dispatch_namespace_has_three_methods() {
        let count = ALL_METHODS
            .iter()
            .filter(|m| method_namespace(m) == "dispatch")
            .count();
        assert_eq!(count, 3);
    }

    #[test]
    fn wait_namespace_has_three_methods() {
        let count = ALL_METHODS
            .iter()
            .filter(|m| method_namespace(m) == "wait")
            .count();
        assert_eq!(count, 3);
    }

    #[test]
    fn readback_namespace_has_two_methods() {
        let count = ALL_METHODS
            .iter()
            .filter(|m| method_namespace(m) == "readback")
            .count();
        assert_eq!(count, 2);
    }

    // ---- loom types -----------------------------------------------------

    #[test]
    fn loom_list_params_defaults_have_no_filters() {
        let params = LoomListParams::default();
        assert_eq!(params.bay, None);
        assert_eq!(params.state, None);
    }

    #[test]
    fn loom_list_params_roundtrips_through_json() {
        let params = LoomListParams {
            bay: Some("bay-command".to_string()),
            state: Some("seated".to_string()),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: LoomListParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn loom_list_params_deserializes_missing_fields_as_none() {
        let params: LoomListParams = serde_json::from_str("{}").expect("deserializes");
        assert_eq!(params, LoomListParams::default());
    }

    #[test]
    fn loom_list_params_omits_none_fields_on_serialize() {
        let text = serde_json::to_string(&LoomListParams::default()).expect("serializes");
        assert_eq!(text, "{}");
    }

    #[test]
    fn loom_summary_roundtrips_with_bay_id() {
        let summary = LoomSummary {
            loom_id: "loom-1".to_string(),
            bay_id: Some("bay-command".to_string()),
            state: "seated".to_string(),
        };
        let text = serde_json::to_string(&summary).expect("serializes");
        let back: LoomSummary = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, summary);
    }

    #[test]
    fn loom_summary_roundtrips_without_bay_id() {
        let summary = LoomSummary {
            loom_id: "loom-1".to_string(),
            bay_id: None,
            state: "drafted".to_string(),
        };
        let text = serde_json::to_string(&summary).expect("serializes");
        assert!(!text.contains("bay_id"));
        let back: LoomSummary = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, summary);
    }

    #[test]
    fn loom_list_result_default_is_empty() {
        assert!(LoomListResult::default().looms.is_empty());
    }

    #[test]
    fn loom_list_result_roundtrips_with_entries() {
        let result = LoomListResult {
            looms: vec![LoomSummary {
                loom_id: "loom-1".to_string(),
                bay_id: None,
                state: "drafted".to_string(),
            }],
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: LoomListResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn loom_create_params_roundtrips() {
        let params = LoomCreateParams {
            contract_json: "{\"schema\":\"x\"}".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: LoomCreateParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn loom_create_params_rejects_missing_contract_json() {
        let result: Result<LoomCreateParams, _> = serde_json::from_str("{}");
        assert!(result.is_err());
    }

    #[test]
    fn loom_create_result_roundtrips() {
        let result = LoomCreateResult {
            loom_id: "loom-1".to_string(),
            state: "drafted".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: LoomCreateResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn loom_seat_params_roundtrips() {
        let params = LoomSeatParams {
            loom_id: "loom-1".to_string(),
            bay_id: "bay-command".to_string(),
            seat_id: "seat-1".to_string(),
            memory_token: "mem-abc".to_string(),
            bay_envelope: "local_write".to_string(),
            actor: "tester".to_string(),
            ts: "2026-07-06T12:00:00Z".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: LoomSeatParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn loom_seat_params_rejects_missing_required_field() {
        let value = json!({
            "loom_id": "loom-1",
            "bay_id": "bay-command",
            "seat_id": "seat-1",
            "memory_token": "mem-abc",
            "bay_envelope": "read",
            "actor": "tester",
        });
        let result: Result<LoomSeatParams, _> = serde_json::from_value(value);
        assert!(result.is_err(), "missing ts must fail to deserialize");
    }

    #[test]
    fn loom_seat_result_roundtrips() {
        let result = LoomSeatResult {
            loom_id: "loom-1".to_string(),
            bay_id: "bay-command".to_string(),
            seat_id: "seat-1".to_string(),
            state: "seated".to_string(),
            receipt_id: "seat-0000".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: LoomSeatResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn loom_state_params_and_result_roundtrip() {
        let params = LoomStateParams {
            loom_id: "loom-1".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: LoomStateParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);

        let result = LoomStateResult {
            loom_id: "loom-1".to_string(),
            state: "running".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: LoomStateResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    // ---- pane types ------------------------------------------------------

    #[test]
    fn pane_list_params_default_has_no_bay_filter() {
        assert_eq!(PaneListParams::default().bay, None);
    }

    #[test]
    fn pane_list_params_roundtrips_with_bay_filter() {
        let params = PaneListParams {
            bay: Some("bay-command".to_string()),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: PaneListParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn pane_row_roundtrips_with_and_without_task() {
        let with_task = PaneRow {
            pane_id: "pane-1".to_string(),
            bay_id: "bay-command".to_string(),
            state: "working".to_string(),
            task: Some("build".to_string()),
        };
        let text = serde_json::to_string(&with_task).expect("serializes");
        let back: PaneRow = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, with_task);

        let without_task = PaneRow {
            task: None,
            ..with_task
        };
        let text = serde_json::to_string(&without_task).expect("serializes");
        assert!(!text.contains("\"task\""));
    }

    #[test]
    fn pane_list_result_roundtrips() {
        let result = PaneListResult {
            panes: vec![],
            source_state: "unknown".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: PaneListResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    // ---- bay types --------------------------------------------------------

    #[test]
    fn bay_list_params_serializes_as_empty_object() {
        let text = serde_json::to_string(&BayListParams::default()).expect("serializes");
        assert_eq!(text, "{}");
    }

    #[test]
    fn bay_list_params_deserializes_from_empty_object() {
        let params: BayListParams = serde_json::from_str("{}").expect("deserializes");
        assert_eq!(params, BayListParams::default());
    }

    #[test]
    fn bay_summary_roundtrips() {
        let summary = BaySummary {
            bay_id: "bay-command".to_string(),
            envelope: "local_write".to_string(),
            occupant_loom_ids: vec!["loom-1".to_string(), "loom-2".to_string()],
        };
        let text = serde_json::to_string(&summary).expect("serializes");
        let back: BaySummary = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, summary);
    }

    #[test]
    fn bay_summary_allows_empty_occupants() {
        let summary = BaySummary {
            bay_id: "bay-command".to_string(),
            envelope: "read".to_string(),
            occupant_loom_ids: vec![],
        };
        assert!(summary.occupant_loom_ids.is_empty());
    }

    #[test]
    fn bay_list_result_default_is_empty() {
        assert!(BayListResult::default().bays.is_empty());
    }

    #[test]
    fn bay_get_params_and_result_roundtrip() {
        let params = BayGetParams {
            bay_id: "bay-command".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: BayGetParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);

        let result = BayGetResult {
            bay: BaySummary {
                bay_id: "bay-command".to_string(),
                envelope: "read".to_string(),
                occupant_loom_ids: vec![],
            },
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: BayGetResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    // ---- wait types -------------------------------------------------------

    #[test]
    fn wait_loom_params_roundtrips_with_timeout() {
        let params = WaitLoomParams {
            loom_id: "loom-1".to_string(),
            until: "scored".to_string(),
            timeout_ms: Some(5000),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: WaitLoomParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn wait_loom_params_omits_none_timeout() {
        let params = WaitLoomParams {
            loom_id: "loom-1".to_string(),
            until: "scored".to_string(),
            timeout_ms: None,
        };
        let text = serde_json::to_string(&params).expect("serializes");
        assert!(!text.contains("timeout_ms"));
    }

    #[test]
    fn wait_loom_result_roundtrips() {
        let result = WaitLoomResult {
            loom_id: "loom-1".to_string(),
            state: "seated".to_string(),
            reached: false,
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: WaitLoomResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    // ---- wait.pane / wait.output types --------------------------------------

    #[test]
    fn wait_pane_params_roundtrips() {
        let params = WaitPaneParams {
            pane_id: "pane-1".to_string(),
            until: "working".to_string(),
            timeout_ms: 5_000,
            actor: "tester".to_string(),
            ts: "2026-07-06T12:00:00Z".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: WaitPaneParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn wait_pane_params_rejects_missing_until() {
        let value = json!({"pane_id": "pane-1", "timeout_ms": 100, "actor": "tester", "ts": "2026-07-06T12:00:00Z"});
        let result: Result<WaitPaneParams, _> = serde_json::from_value(value);
        assert!(result.is_err());
    }

    #[test]
    fn wait_pane_params_rejects_missing_timeout_ms() {
        let value = json!({"pane_id": "pane-1", "until": "working", "actor": "tester", "ts": "2026-07-06T12:00:00Z"});
        let result: Result<WaitPaneParams, _> = serde_json::from_value(value);
        assert!(result.is_err());
    }

    #[test]
    fn wait_pane_result_roundtrips() {
        let result = WaitPaneResult {
            pane_id: "pane-1".to_string(),
            reached: true,
            timed_out: false,
            receipt_id: "wait-0000".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: WaitPaneResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn wait_output_params_roundtrips() {
        let params = WaitOutputParams {
            pane_id: "pane-2".to_string(),
            contains: "finished".to_string(),
            timeout_ms: 2_500,
            actor: "tester".to_string(),
            ts: "2026-07-06T12:00:00Z".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: WaitOutputParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn wait_output_params_rejects_missing_contains() {
        let value = json!({"pane_id": "pane-2", "timeout_ms": 100, "actor": "tester", "ts": "2026-07-06T12:00:00Z"});
        let result: Result<WaitOutputParams, _> = serde_json::from_value(value);
        assert!(result.is_err());
    }

    #[test]
    fn wait_output_result_roundtrips() {
        let result = WaitOutputResult {
            pane_id: "pane-2".to_string(),
            reached: false,
            timed_out: true,
            receipt_id: "wait-0001".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: WaitOutputResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn wait_pane_result_reached_and_timed_out_are_never_both_true_by_construction_in_tests() {
        // Not an enforced invariant at the type level (both are plain
        // `bool`s), but every daemon-side constructor sets exactly one --
        // this test documents/pins that expectation at the wire-type level.
        let reached = WaitPaneResult {
            pane_id: "p".to_string(),
            reached: true,
            timed_out: false,
            receipt_id: "wait-0000".to_string(),
        };
        let timed_out = WaitPaneResult {
            reached: false,
            timed_out: true,
            ..reached.clone()
        };
        assert_ne!(reached, timed_out);
    }

    // ---- dispatch types -----------------------------------------------------

    #[test]
    fn dispatch_run_params_and_result_roundtrip() {
        let params = DispatchRunParams {
            target: "bay:command".to_string(),
            task: "run the gate".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: DispatchRunParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);

        let result = DispatchRunResult {
            accepted: true,
            sequence: 1,
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: DispatchRunResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn dispatch_status_params_serializes_as_empty_object() {
        assert_eq!(
            serde_json::to_string(&DispatchStatusParams::default()).expect("serializes"),
            "{}"
        );
    }

    #[test]
    fn dispatch_status_result_roundtrips_with_and_without_age() {
        let pending = DispatchStatusResult {
            pending: true,
            age_ms: Some(120),
        };
        let text = serde_json::to_string(&pending).expect("serializes");
        let back: DispatchStatusResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, pending);

        let empty = DispatchStatusResult {
            pending: false,
            age_ms: None,
        };
        let text = serde_json::to_string(&empty).expect("serializes");
        assert!(!text.contains("age_ms"));
    }

    #[test]
    fn dispatch_drain_params_serializes_as_empty_object() {
        assert_eq!(
            serde_json::to_string(&DispatchDrainParams::default()).expect("serializes"),
            "{}"
        );
    }

    #[test]
    fn dispatch_drain_result_roundtrips_with_payload() {
        let result = DispatchDrainResult {
            drained: true,
            payload: Some(json!({"target": "bay:command", "task": "x"})),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: DispatchDrainResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn dispatch_drain_result_omits_none_payload() {
        let result = DispatchDrainResult {
            drained: false,
            payload: None,
        };
        let text = serde_json::to_string(&result).expect("serializes");
        assert!(!text.contains("payload"));
    }

    // ---- receipt types ------------------------------------------------------

    #[test]
    fn receipt_list_params_default_has_no_filters() {
        let params = ReceiptListParams::default();
        assert_eq!(params.bay_id, None);
        assert_eq!(params.loom_id, None);
    }

    #[test]
    fn receipt_summary_roundtrips() {
        let summary = ReceiptSummary {
            id: "seat-0000".to_string(),
            action: "seat.create".to_string(),
            verdict: "pass".to_string(),
        };
        let text = serde_json::to_string(&summary).expect("serializes");
        let back: ReceiptSummary = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, summary);
    }

    #[test]
    fn receipt_list_result_default_is_empty() {
        assert!(ReceiptListResult::default().receipts.is_empty());
    }

    #[test]
    fn receipt_show_params_and_result_roundtrip() {
        let params = ReceiptShowParams {
            id: "seat-0000".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: ReceiptShowParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);

        let result = ReceiptShowResult {
            id: "seat-0000".to_string(),
            action: "seat.create".to_string(),
            verdict: "pass".to_string(),
            ts: "2026-07-06T12:00:00Z".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: ReceiptShowResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn receipt_verify_params_serializes_as_empty_object() {
        assert_eq!(
            serde_json::to_string(&ReceiptVerifyParams::default()).expect("serializes"),
            "{}"
        );
    }

    #[test]
    fn receipt_verify_result_roundtrips() {
        let result = ReceiptVerifyResult {
            verified: true,
            length: 3,
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: ReceiptVerifyResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    // ---- events types -------------------------------------------------------

    #[test]
    fn events_subscribe_params_default_has_no_topics() {
        assert!(EventsSubscribeParams::default().topics.is_empty());
    }

    #[test]
    fn events_subscribe_params_roundtrips_with_topics() {
        let params = EventsSubscribeParams {
            topics: vec!["lattice://spine".to_string(), "lattice://navigator".to_string()],
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: EventsSubscribeParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn events_subscribe_params_deserializes_missing_topics_as_empty() {
        let params: EventsSubscribeParams = serde_json::from_str("{}").expect("deserializes");
        assert!(params.topics.is_empty());
    }

    #[test]
    fn topic_snapshot_row_roundtrips() {
        let row = TopicSnapshotRow {
            topic: "lattice://spine".to_string(),
            state: "live".to_string(),
            age_ms: 42,
            sequence: 7,
        };
        let text = serde_json::to_string(&row).expect("serializes");
        let back: TopicSnapshotRow = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, row);
    }

    #[test]
    fn events_subscribe_result_default_is_all_empty() {
        let result = EventsSubscribeResult::default();
        assert!(result.subscribed.is_empty());
        assert!(result.unknown.is_empty());
        assert!(result.snapshot.is_empty());
    }

    #[test]
    fn events_subscribe_result_roundtrips_with_content() {
        let result = EventsSubscribeResult {
            subscribed: vec!["lattice://spine".to_string()],
            unknown: vec!["lattice://bogus".to_string()],
            snapshot: vec![TopicSnapshotRow {
                topic: "lattice://spine".to_string(),
                state: "live".to_string(),
                age_ms: 10,
                sequence: 1,
            }],
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: EventsSubscribeResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    // ---- readback types -------------------------------------------------

    #[test]
    fn readback_subscribe_params_roundtrips() {
        let params = ReadbackSubscribeParams {
            capture_id: "cap-1".to_string(),
            topic: "lattice://spine".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: ReadbackSubscribeParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn readback_subscribe_params_rejects_missing_topic() {
        let value = json!({"capture_id": "cap-1"});
        let result: Result<ReadbackSubscribeParams, _> = serde_json::from_value(value);
        assert!(result.is_err());
    }

    #[test]
    fn readback_subscribe_result_roundtrips() {
        let result = ReadbackSubscribeResult {
            capture_id: "cap-1".to_string(),
            topic: "lattice://spine".to_string(),
            subscribed: true,
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: ReadbackSubscribeResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn readback_dump_params_roundtrips() {
        let params = ReadbackDumpParams {
            capture_id: "cap-1".to_string(),
            actor: "tester".to_string(),
            ts: "2026-07-06T12:00:00Z".to_string(),
        };
        let text = serde_json::to_string(&params).expect("serializes");
        let back: ReadbackDumpParams = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, params);
    }

    #[test]
    fn readback_dump_params_rejects_missing_actor() {
        let value = json!({"capture_id": "cap-1", "ts": "2026-07-06T12:00:00Z"});
        let result: Result<ReadbackDumpParams, _> = serde_json::from_value(value);
        assert!(result.is_err());
    }

    #[test]
    fn readback_dump_row_roundtrips_with_payload() {
        let row = ReadbackDumpRow {
            topic: "lattice://spine".to_string(),
            sequence: 3,
            age_ms: 12,
            state: "live".to_string(),
            payload: json!({"r": 0.9}),
        };
        let text = serde_json::to_string(&row).expect("serializes");
        let back: ReadbackDumpRow = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, row);
    }

    #[test]
    fn readback_dump_result_roundtrips_with_frames() {
        let result = ReadbackDumpResult {
            capture_id: "cap-1".to_string(),
            topic: "lattice://spine".to_string(),
            frames: vec![ReadbackDumpRow {
                topic: "lattice://spine".to_string(),
                sequence: 1,
                age_ms: 0,
                state: "live".to_string(),
                payload: json!(null),
            }],
            receipt_id: "readback-0000".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: ReadbackDumpResult = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, result);
    }

    #[test]
    fn readback_dump_result_roundtrips_with_no_frames() {
        let result = ReadbackDumpResult {
            capture_id: "cap-1".to_string(),
            topic: "lattice://spine".to_string(),
            frames: vec![],
            receipt_id: "readback-0000".to_string(),
        };
        let text = serde_json::to_string(&result).expect("serializes");
        let back: ReadbackDumpResult = serde_json::from_str(&text).expect("deserializes");
        assert!(back.frames.is_empty());
    }

    // ---- schemars smoke tests (every type must derive a usable schema) -----

    #[test]
    fn every_params_and_result_type_derives_a_json_schema() {
        // A coarse but real drift guard: schemars must be able to produce a
        // schema for every type in this module without panicking, and every
        // schema must be a non-null JSON value.
        let schemas = [
            serde_json::to_value(schemars::schema_for!(LoomListParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(LoomListResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(LoomCreateParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(LoomCreateResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(LoomSeatParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(LoomSeatResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(LoomStateParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(LoomStateResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(PaneListParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(PaneListResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(BayListParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(BayListResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(BayGetParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(BayGetResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(WaitLoomParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(WaitLoomResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(WaitPaneParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(WaitPaneResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(WaitOutputParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(WaitOutputResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(DispatchRunParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(DispatchRunResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(DispatchStatusParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(DispatchStatusResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(DispatchDrainParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(DispatchDrainResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReceiptListParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReceiptListResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReceiptShowParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReceiptShowResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReceiptVerifyParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReceiptVerifyResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(EventsSubscribeParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(EventsSubscribeResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReadbackSubscribeParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReadbackSubscribeResult)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReadbackDumpParams)).unwrap(),
            serde_json::to_value(schemars::schema_for!(ReadbackDumpResult)).unwrap(),
        ];
        for schema in &schemas {
            assert!(schema.is_object(), "schema must be a JSON object");
        }
        assert_eq!(schemas.len(), 38);
    }

    #[test]
    fn method_name_consts_match_expected_strings() {
        assert_eq!(METHOD_LOOM_LIST, "loom.list");
        assert_eq!(METHOD_LOOM_CREATE, "loom.create");
        assert_eq!(METHOD_LOOM_SEAT, "loom.seat");
        assert_eq!(METHOD_LOOM_STATE, "loom.state");
        assert_eq!(METHOD_PANE_LIST, "pane.list");
        assert_eq!(METHOD_BAY_LIST, "bay.list");
        assert_eq!(METHOD_BAY_GET, "bay.get");
        assert_eq!(METHOD_WAIT_LOOM, "wait.loom");
        assert_eq!(METHOD_WAIT_PANE, "wait.pane");
        assert_eq!(METHOD_WAIT_OUTPUT, "wait.output");
        assert_eq!(METHOD_DISPATCH_RUN, "dispatch.run");
        assert_eq!(METHOD_DISPATCH_STATUS, "dispatch.status");
        assert_eq!(METHOD_DISPATCH_DRAIN, "dispatch.drain");
        assert_eq!(METHOD_RECEIPT_LIST, "receipt.list");
        assert_eq!(METHOD_RECEIPT_SHOW, "receipt.show");
        assert_eq!(METHOD_RECEIPT_VERIFY, "receipt.verify");
        assert_eq!(METHOD_EVENTS_SUBSCRIBE, "events.subscribe");
        assert_eq!(METHOD_READBACK_SUBSCRIBE, "readback.subscribe");
        assert_eq!(METHOD_READBACK_DUMP, "readback.dump");
    }

    #[test]
    fn loom_seat_params_bay_envelope_accepts_every_canonical_wire_string() {
        for envelope in ["read", "local_write", "process_control"] {
            let params = LoomSeatParams {
                loom_id: "loom-1".to_string(),
                bay_id: "bay-command".to_string(),
                seat_id: "seat-1".to_string(),
                memory_token: "mem".to_string(),
                bay_envelope: envelope.to_string(),
                actor: "tester".to_string(),
                ts: "2026-07-06T12:00:00Z".to_string(),
            };
            let text = serde_json::to_string(&params).expect("serializes");
            let back: LoomSeatParams = serde_json::from_str(&text).expect("deserializes");
            assert_eq!(back.bay_envelope, envelope);
        }
    }

    #[test]
    fn bay_get_params_rejects_missing_bay_id() {
        let result: Result<BayGetParams, _> = serde_json::from_str("{}");
        assert!(result.is_err());
    }

    #[test]
    fn wait_loom_params_rejects_missing_until() {
        let value = json!({"loom_id": "loom-1"});
        let result: Result<WaitLoomParams, _> = serde_json::from_value(value);
        assert!(result.is_err());
    }

    #[test]
    fn dispatch_run_params_rejects_missing_task() {
        let value = json!({"target": "bay:command"});
        let result: Result<DispatchRunParams, _> = serde_json::from_value(value);
        assert!(result.is_err());
    }
}
