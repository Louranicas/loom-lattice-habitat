//! Socket API v1 dispatch routing table (T2.3): `method` string -> typed
//! handler, wired over the shared [`TopicHub`](crate::hub::TopicHub) plus a
//! bounded, purely in-memory loom/bay registry ([`ApiState`]).
//!
//! ## Boundary
//!
//! This module consumes only `ll-loom`'s B2-sealed surface
//! (`LoomContract`/`LoomState`/`seat`/`SeatPlacement`) — the contract and
//! lifecycle/seating modules T2.1/T2.2 already landed and gated. It does
//! **not** invent a `LoomEngine` type inside `ll-loom` (that crate exposes
//! no such type at this phase): `t2.4`'s concurrent `ll-loom`/`ll-memory`
//! work (genome binding, stacks, scoring ledger) is a disjoint file lease
//! from this task, so [`ApiState`] owns its own small, explicit registry
//! here in `ll-daemon` instead of reaching for a not-yet-sealed module.
//!
//! ## Honest-degraded law
//!
//! Every handler below reflects only what has actually been recorded
//! (created/seated/published) in this daemon instance; nothing is
//! fabricated. `receipt.*`/`agent.*`/`skill.*`/`daemon.*` methods are
//! deliberately not wired at this phase — matching `ll-cli`'s honest B4
//! stubs one-for-one — and fall through to
//! [`ll_protocol::ProtocolError::method_not_found`], never a fake success.
//! `pane.list` reflects the `lattice://fleet/seats` topic verbatim
//! (`"unknown"` source state, empty rows, until something publishes to it);
//! `dispatch.run` genuinely records intake onto the shared hub (a real,
//! sequenced, testable side effect) without ever claiming the dispatched
//! task ran or completed.
//!
//! ## T8.2 addition (disclosed, wiring-required, P8/GATE-LL-8)
//!
//! [`ApiState::export_loom_summaries`]/[`ApiState::export_bay_summaries`]/
//! [`ApiState::wait_generation`] are the three read-only accessors
//! `crate::persist::snapshot::capture` composes to build a session snapshot
//! — the identical loom/bay projections [`handle_loom_list`]/
//! [`handle_bay_list`] already serve over the wire, reused directly rather
//! than reaching into this module's private `LoomRecord`/`BayRecord` types
//! from a different module. No dispatch-table method, wire shape, or
//! existing handler's behavior changes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ll_core::{validate_timestamp, BayId, ReceiptChain, SeatId};
use ll_loom::{seat as loom_seat, LoomContract, LoomEnvelope, LoomState, Seat, SeatError, SeatPlacement};
use ll_protocol::{
    BayGetParams, BayGetResult, BayListParams, BayListResult, BaySummary, DispatchDrainParams,
    DispatchDrainResult, DispatchRunParams, DispatchRunResult, DispatchStatusParams,
    DispatchStatusResult, Envelope, EventsSubscribeParams, EventsSubscribeResult, LoomCreateParams,
    LoomCreateResult, LoomListParams, LoomListResult, LoomSeatParams, LoomSeatResult,
    LoomStateParams, LoomStateResult, LoomSummary, PaneListParams, PaneListResult, PaneRow,
    ProtocolError, ReadbackDumpParams, ReadbackDumpResult, ReadbackDumpRow, ReadbackSubscribeParams,
    ReadbackSubscribeResult, Response, TopicSnapshotRow, WaitLoomParams, WaitLoomResult,
    WaitOutputParams, WaitOutputResult, WaitPaneParams, WaitPaneResult,
    METHOD_BAY_GET, METHOD_BAY_LIST, METHOD_DISPATCH_DRAIN, METHOD_DISPATCH_RUN,
    METHOD_DISPATCH_STATUS, METHOD_EVENTS_SUBSCRIBE, METHOD_LOOM_CREATE, METHOD_LOOM_LIST,
    METHOD_LOOM_SEAT, METHOD_LOOM_STATE, METHOD_PANE_LIST, METHOD_READBACK_DUMP,
    METHOD_READBACK_SUBSCRIBE, METHOD_WAIT_LOOM, METHOD_WAIT_OUTPUT, METHOD_WAIT_PANE,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

use crate::hub::{HubError, TopicHub};
use crate::readback::{ReadbackError, ReadbackLedger};
use crate::substrate::build_substrate_response;
use crate::topics::{find_topic, FrameState};
use crate::waits::{WaitLedger, WaitPredicate};

/// `status.substrate` (P5/T5.5, `SPEC_p5-ops-resolutions_LL20260707.md`
/// §1): not one of `ll-protocol`'s own `METHOD_*` constants (this crate does
/// not own that crate's file lease) — a plain wire-method string, matched by
/// [`dispatch`] exactly like every `METHOD_*` constant imported above.
pub const METHOD_STATUS_SUBSTRATE: &str = "status.substrate";

/// The `lattice://` topic [`handle_dispatch_run`]/[`handle_dispatch_status`]/
/// [`handle_dispatch_drain`] read and write.
const DISPATCH_QUEUE_TOPIC: &str = "lattice://command/dispatch_queue";

/// The `lattice://` topic [`handle_pane_list`] reads (honest-degraded: empty
/// until a producer publishes to it — no P2 producer exists yet).
const PANE_TOPIC: &str = "lattice://fleet/seats";

/// The [`ReceiptChain`] checkpoint interval [`ApiState::new`] builds its
/// shared chain with. Large enough that no Merkle-anchor receipt is minted
/// at this phase's small in-session receipt volumes.
const CHECKPOINT_INTERVAL: usize = 1_000;

/// Maximum time a single server-side wait may occupy a connection worker.
const MAX_SERVER_WAIT_MS: u64 = 60_000;

/// Maximum number of loom records retained by one daemon instance.
const MAX_LOOMS: usize = 1024;

/// A loom this daemon instance knows about: its contract, its seat (once
/// seated), and its current lifecycle state.
#[derive(Debug, Clone)]
struct LoomRecord {
    contract: LoomContract,
    seat: Option<Seat>,
    state: LoomState,
}

/// A bay this daemon instance has learned about (first observed at the
/// moment a loom is seated into it) — occupant tracking only. The bay's
/// permission-envelope ceiling itself is never carried here (HIGH-1 fix):
/// it lives exclusively in [`ApiState::bay_authority`], resolved by
/// [`handle_loom_seat`] from the vendored manifest registry, never from a
/// caller's wire claim.
#[derive(Debug, Clone, Default)]
struct BayRecord {
    occupants: BTreeSet<String>,
}

/// The authoritative `bay_id -> LoomEnvelope` registry [`handle_loom_seat`]
/// resolves every bay's fixed permission ceiling from — sourced at
/// [`ApiState`] construction time from the vendored `bays/<id>.toml`
/// manifests (`crate::bay_authority::load_bay_authority_dir`), never from a
/// caller's `params.bay_envelope` wire claim (HIGH-1 fix: a caller could
/// otherwise mint a fresh bay id declaring any envelope it liked and have
/// the daemon believe it).
pub type BayAuthority = BTreeMap<String, LoomEnvelope>;

/// The Socket API v1's shared, in-memory, in-process state: every loom
/// created/seated this daemon instance has observed, every bay that
/// resulted from a seat call, the single shared receipt chain seat/reseat
/// actions mint into, and the authoritative bay-envelope registry seat
/// requests are checked against.
///
/// Deliberately does not persist across daemon restarts at this phase (an
/// honest, documented scope limit — not a fabricated durability claim).
pub struct ApiState {
    looms: Mutex<BTreeMap<String, LoomRecord>>,
    bays: Mutex<BTreeMap<String, BayRecord>>,
    bay_authority: BayAuthority,
    chain: Mutex<ReceiptChain>,
    waits: Arc<WaitLedger>,
    readback: Arc<ReadbackLedger>,
    /// This repo's own root, `status.substrate`'s (P5/T5.5) filesystem
    /// probes for the `ll-just`/`ll-runbook`/`ll-fabric` P5 organs are
    /// rooted at. Defaults to `.` via [`ApiState::new`] — correct whenever
    /// this daemon is started from the repo root (`bin/lattice-daemon.rs`'s
    /// documented convention), and never load-bearing for any method other
    /// than `status.substrate`.
    repo_root: PathBuf,
    /// The parent habitat workspace `status.substrate`'s loom-registry probe
    /// ([`crate::substrate::build_substrate_response`], composing
    /// [`ll_loom::gating::probe_registry`]) is rooted at. Defaults to `..`
    /// via [`ApiState::new`] (the same convention
    /// `scripts/gate-loom-plan.sh`'s `probe` subcommand already uses for
    /// `../bin`/`../loom-dependencies`).
    loom_registry_root: PathBuf,
}

impl Default for ApiState {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiState {
    /// Builds a fresh, empty API state: no looms, no bays, an empty receipt
    /// chain, and — fail-closed — an EMPTY bay authority (no bay id is
    /// known, so every `loom.seat` call is refused until a real registry is
    /// supplied via [`Self::with_bay_authority`]). Production startup
    /// (`runtime::bind_and_serve`, wired from `bin/lattice-daemon.rs`) is
    /// expected to load the real `bays/` directory and use
    /// [`Self::with_bay_authority`] instead; this constructor's fail-closed
    /// default is deliberate, not an oversight.
    #[must_use]
    pub fn new() -> Self {
        Self::with_bay_authority(BayAuthority::new())
    }

    /// Builds a fresh, empty API state (no looms, no bays, an empty receipt
    /// chain) seeded with `bay_authority` as the authoritative bay-envelope
    /// registry [`handle_loom_seat`] will resolve every seat's ceiling from.
    #[must_use]
    pub fn with_bay_authority(bay_authority: BayAuthority) -> Self {
        Self {
            looms: Mutex::new(BTreeMap::new()),
            bays: Mutex::new(BTreeMap::new()),
            bay_authority,
            chain: Mutex::new(match ReceiptChain::new(CHECKPOINT_INTERVAL) {
                Ok(chain) => chain,
                Err(_) => unreachable!("CHECKPOINT_INTERVAL is a fixed non-zero constant"),
            }),
            waits: Arc::new(WaitLedger::new()),
            readback: Arc::new(ReadbackLedger::new()),
            repo_root: PathBuf::from("."),
            loom_registry_root: PathBuf::from(".."),
        }
    }

    /// Attaches explicit `repo_root`/`loom_registry_root` paths
    /// `status.substrate`'s (P5/T5.5) filesystem probes resolve against,
    /// overriding [`ApiState::new`]'s `.`/`..` defaults — useful when the
    /// daemon (or a test) is not started from this repo's own root.
    #[must_use]
    pub fn with_habitat_roots(mut self, repo_root: PathBuf, loom_registry_root: PathBuf) -> Self {
        self.repo_root = repo_root;
        self.loom_registry_root = loom_registry_root;
        self
    }

    /// OBS Wave 7 staged enablement: attaches the P3 observation facade to
    /// this state's wait and readback ledgers. MUST be called at
    /// construction time, before the state serves anything — it replaces
    /// both (still-empty) ledgers with observed ones. Absent this call the
    /// ledgers stay unobserved (the production default-off path).
    #[must_use]
    pub fn with_observation(mut self, taps: &ll_observe::P3Taps) -> Self {
        self.waits = Arc::new(WaitLedger::new().with_observation(taps.clone()));
        self.readback = Arc::new(ReadbackLedger::new().with_observation(taps.clone()));
        self
    }

    /// Returns the number of looms this instance has created (drafted or
    /// seated). Exposed for tests and diagnostics; not part of the wire
    /// protocol.
    #[must_use]
    pub fn loom_count(&self) -> usize {
        self.looms.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns the number of bays this instance has learned about. Exposed
    /// for tests and diagnostics; not part of the wire protocol.
    #[must_use]
    pub fn bay_count(&self) -> usize {
        self.bays.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns the number of bay ids this instance's authoritative registry
    /// knows about. Exposed for tests and diagnostics; not part of the wire
    /// protocol.
    #[must_use]
    pub fn known_bay_count(&self) -> usize {
        self.bay_authority.len()
    }

    /// Returns the number of receipts (including any Merkle-checkpoint
    /// anchors) minted into this instance's shared receipt chain so far.
    /// Exposed for tests and diagnostics; not part of the wire protocol.
    #[must_use]
    pub fn receipt_count(&self) -> usize {
        self.chain.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    #[cfg(test)]
    fn latest_receipt_actor(&self) -> Option<String> {
        self.chain
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .receipts()
            .last()
            .map(|receipt| receipt.actor.clone())
    }

    #[cfg(test)]
    fn latest_receipt_timestamp(&self) -> Option<String> {
        self.chain
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .receipts()
            .last()
            .map(|receipt| receipt.ts.clone())
    }

    /// T8.2 (`crate::persist::snapshot::capture`): exports every loom this
    /// instance has recorded as the EXACT [`LoomSummary`] rows
    /// [`handle_loom_list`] itself would report with no filter applied —
    /// reused directly (never a second, divergent projection) so a session
    /// snapshot's loom data can never drift from what the live `loom.list`
    /// method already serves.
    #[must_use]
    pub fn export_loom_summaries(&self) -> Vec<LoomSummary> {
        let looms = self.looms.lock().unwrap_or_else(PoisonError::into_inner);
        looms
            .iter()
            .map(|(loom_id, record)| LoomSummary {
                loom_id: loom_id.clone(),
                bay_id: record.seat.as_ref().map(|seat| seat.bay_id().as_str().to_string()),
                state: record.state.as_str().to_string(),
            })
            .collect()
    }

    /// T8.2's sibling of [`Self::export_loom_summaries`]: every bay this
    /// instance has recorded, as the EXACT [`BaySummary`] rows
    /// [`handle_bay_list`] itself would report.
    #[must_use]
    pub fn export_bay_summaries(&self) -> Vec<BaySummary> {
        let bays = self.bays.lock().unwrap_or_else(PoisonError::into_inner);
        bays.iter().map(|(bay_id, record)| bay_summary(bay_id, record, self)).collect()
    }

    /// The generation counter of this instance's wait ledger. T8.2's
    /// `persist::snapshot` module treats this as the "attention/ledger
    /// position" component of a session snapshot — see that module's own
    /// docs for why the ledger's live blocked-waiter set itself is never
    /// part of the restorable session state.
    #[must_use]
    pub fn wait_generation(&self) -> u64 {
        self.waits.generation()
    }

    /// Publishes `payload` to `topic` on `hub` (same contract as
    /// [`TopicHub::publish`]) and then feeds the daemon-wide event seam:
    /// wakes any [`WaitLedger`] waiters blocked in `wait.pane`/`wait.output`
    /// (so a server-side wait observes this publish without polling) and,
    /// if the freshly published frame can be re-read back off `hub`, feeds
    /// it to [`ReadbackLedger::on_publish`] (so any active capture on
    /// `topic` accumulates it). Every state-changing publish this dispatch
    /// table performs should route through this method rather than calling
    /// `hub.publish` directly, so both seams stay wired without touching
    /// the B1-sealed [`crate::hub`] module itself.
    ///
    /// # Errors
    ///
    /// Returns [`HubError`] under the same conditions as [`TopicHub::publish`]
    /// (an unknown or reserved topic); notifying waiters and feeding the
    /// readback ledger never fail.
    pub fn publish_and_notify(&self, hub: &TopicHub, topic: &str, state: FrameState, payload: Value) -> Result<u64, HubError> {
        // LLBUG-023: feed the readback ledger the EXACT frame this publish
        // produced (captured atomically inside `publish_capturing`), never a
        // `hub.latest(topic)` re-read. A re-read races a concurrent publisher
        // to the same topic: it would hand back the OTHER thread's newer frame,
        // so both callers feed that newest frame (double-counting its sequence)
        // while this call's own frame is silently dropped from every capture.
        let (sequence, frame) = hub.publish_capturing(topic, state, payload)?;
        self.waits.notify();
        self.readback.on_publish(topic, &frame);
        Ok(sequence)
    }
}

/// Parses `params` into `T`, treating the wire's "no arguments" shape
/// (`params` omitted, decoded as JSON `null`) as `T::default()` rather than
/// a parse failure — generalizing [`Envelope`]'s own "`params` defaults to
/// `null`" convention to every params type in this dispatch table that has
/// a meaningful default.
fn parse_params_or_default<T: DeserializeOwned + Default>(params: Value) -> Result<T, ProtocolError> {
    if params.is_null() {
        Ok(T::default())
    } else {
        parse_params(params)
    }
}

/// Parses `params` into `T`, mapping a deserialization failure to a
/// [`ProtocolError::invalid_params`].
fn parse_params<T: DeserializeOwned>(params: Value) -> Result<T, ProtocolError> {
    serde_json::from_value(params).map_err(|err| ProtocolError::invalid_params(err.to_string()))
}

/// Turns a handler's `Result<T, ProtocolError>` into a wire [`Response`],
/// serializing `T` into the success `result` field or carrying the error
/// through unchanged.
fn respond<T: Serialize>(id: ll_protocol::MessageId, outcome: Result<T, ProtocolError>) -> Response {
    match outcome {
        Ok(value) => match serde_json::to_value(value) {
            Ok(result) => Response::success(id, result),
            Err(err) => Response::failure(id, ProtocolError::internal(err.to_string())),
        },
        Err(err) => Response::failure(id, err),
    }
}

/// Maps a `ll-loom` [`SeatError`] onto a wire [`ProtocolError`]. Application
/// codes (`>= 0`) distinguish the seat-specific failure modes from the
/// reserved wire-protocol codes.
fn map_seat_error(err: &SeatError) -> ProtocolError {
    match err {
        SeatError::EnvelopeExceedsBay { loom, bay } => ProtocolError::new(
            4,
            format!(
                "loom envelope '{}' exceeds bay envelope '{}'",
                loom.as_str(),
                bay.as_str()
            ),
        ),
        SeatError::InvalidContract(inner) => {
            ProtocolError::invalid_params(format!("invalid contract: {inner}"))
        }
        SeatError::BlankMemoryToken => {
            ProtocolError::invalid_params("memory_token must not be blank")
        }
        SeatError::IllegalLifecycleTransition(inner) => ProtocolError::new(5, inner.to_string()),
        SeatError::Receipt(inner) => ProtocolError::internal(inner.to_string()),
    }
}

// ── loom handlers ─────────────────────────────────────────────────────────

fn handle_loom_create(state: &ApiState, params: &LoomCreateParams) -> Result<LoomCreateResult, ProtocolError> {
    let contract = LoomContract::from_json(&params.contract_json)
        .map_err(|err| ProtocolError::invalid_params(format!("invalid contract: {err}")))?;
    let loom_id = contract.identity.loom_id.clone();
    let mut looms = state.looms.lock().unwrap_or_else(PoisonError::into_inner);
    if looms.contains_key(&loom_id) {
        return Err(ProtocolError::new(1, format!("loom '{loom_id}' already exists")));
    }
    if looms.len() >= MAX_LOOMS {
        return Err(ProtocolError::new(9, format!("loom registry capacity ({MAX_LOOMS}) reached")));
    }
    looms.insert(
        loom_id.clone(),
        LoomRecord {
            contract,
            seat: None,
            state: LoomState::Drafted,
        },
    );
    Ok(LoomCreateResult {
        loom_id,
        state: LoomState::Drafted.as_str().to_string(),
    })
}

fn handle_loom_list(state: &ApiState, params: &LoomListParams) -> LoomListResult {
    let looms = state.looms.lock().unwrap_or_else(PoisonError::into_inner);
    let mut summaries = Vec::new();
    for (loom_id, record) in &*looms {
        let bay_id = record.seat.as_ref().map(|seat| seat.bay_id().as_str().to_string());
        if let Some(filter) = &params.bay {
            if bay_id.as_deref() != Some(filter.as_str()) {
                continue;
            }
        }
        if let Some(filter) = &params.state {
            if record.state.as_str() != filter {
                continue;
            }
        }
        summaries.push(LoomSummary {
            loom_id: loom_id.clone(),
            bay_id,
            state: record.state.as_str().to_string(),
        });
    }
    LoomListResult { looms: summaries }
}

fn handle_loom_seat(state: &ApiState, params: &LoomSeatParams) -> Result<LoomSeatResult, ProtocolError> {
    let bay_id = BayId::new(params.bay_id.clone()).map_err(|err| ProtocolError::invalid_params(err.to_string()))?;
    let seat_id =
        SeatId::new(params.seat_id.clone()).map_err(|err| ProtocolError::invalid_params(err.to_string()))?;

    // AUTHORITATIVE bay-envelope resolution (HIGH-1 fix): the bay's fixed
    // permission ceiling is looked up in `ApiState::bay_authority` (loaded
    // at daemon startup from the vendored `bays/<id>.toml` manifests via
    // `crate::bay_authority::load_bay_authority_dir`) — never trusted from
    // `params.bay_envelope`, which the caller fully controls. An unknown
    // bay id is refused outright; this handler never auto-registers a
    // caller-claimed envelope as if it were authoritative.
    let envelope = *state.bay_authority.get(&params.bay_id).ok_or_else(|| {
        ProtocolError::new(7, format!("bay '{}' is not a known bay (no manifest)", params.bay_id))
    })?;

    // If the wire request still carries a `bay_envelope` claim, it may only
    // be VERIFIED equal to the authoritative value — refused on mismatch,
    // never used to widen (or narrow) the ceiling the manifest declares.
    let claimed = LoomEnvelope::parse(&params.bay_envelope)
        .map_err(|err| ProtocolError::invalid_params(format!("invalid bay_envelope: {err}")))?;
    if claimed != envelope {
        return Err(ProtocolError::invalid_params(format!(
            "bay '{}' envelope is authoritatively '{}'; caller claimed '{}'",
            params.bay_id,
            envelope.as_str(),
            claimed.as_str()
        )));
    }

    let mut looms = state.looms.lock().unwrap_or_else(PoisonError::into_inner);
    let record = looms
        .get(&params.loom_id)
        .ok_or_else(|| ProtocolError::new(2, format!("loom '{}' does not exist", params.loom_id)))?;
    if record.seat.is_some() {
        return Err(ProtocolError::new(3, format!("loom '{}' is already seated", params.loom_id)));
    }
    let contract = record.contract.clone();

    let mut chain = state.chain.lock().unwrap_or_else(PoisonError::into_inner);
    if chain.len() >= crate::MAX_RUNTIME_RECEIPTS {
        return Err(ProtocolError::new(10, "runtime receipt capacity reached"));
    }
    let placement = SeatPlacement::new(
        bay_id,
        seat_id,
        params.memory_token.clone(),
        params.actor.clone(),
        params.ts.clone(),
    );
    let seat = loom_seat(&contract, envelope, &mut chain, placement).map_err(|err| map_seat_error(&err))?;

    let result = LoomSeatResult {
        loom_id: params.loom_id.clone(),
        bay_id: params.bay_id.clone(),
        seat_id: params.seat_id.clone(),
        state: seat.state().as_str().to_string(),
        receipt_id: seat.last_receipt_id().as_str().to_string(),
    };

    // Occupant tracking only, recorded after the seat itself succeeds — the
    // envelope ceiling is never derived from this map (see the authority
    // resolution above).
    let mut bays = state.bays.lock().unwrap_or_else(PoisonError::into_inner);
    bays.entry(params.bay_id.clone()).or_default().occupants.insert(params.loom_id.clone());
    if let Some(record) = looms.get_mut(&params.loom_id) {
        record.state = seat.state();
        record.seat = Some(seat);
    }

    Ok(result)
}

fn handle_loom_state(state: &ApiState, params: &LoomStateParams) -> Result<LoomStateResult, ProtocolError> {
    let looms = state.looms.lock().unwrap_or_else(PoisonError::into_inner);
    let record = looms
        .get(&params.loom_id)
        .ok_or_else(|| ProtocolError::new(2, format!("loom '{}' does not exist", params.loom_id)))?;
    Ok(LoomStateResult {
        loom_id: params.loom_id.clone(),
        state: record.state.as_str().to_string(),
    })
}

// ── pane handler ──────────────────────────────────────────────────────────

/// The `source_state` [`handle_pane_list`] reports when the underlying
/// topic frame's payload does not parse into `[PaneRow, ...]` — distinct
/// from `"unknown"` (no producer has ever published to the topic at all),
/// so a schema-drifted/malformed payload is never silently reported as
/// "genuinely zero panes" (MED-2 fix).
const PANE_SOURCE_STATE_MALFORMED: &str = "malformed";

/// Parses `payload` into `[PaneRow, ...]`.
///
/// # Errors
///
/// Returns the underlying [`serde_json::Error`] if `payload` does not
/// match that shape — never silently collapsed to an empty list, which
/// would be indistinguishable from a topic that genuinely reports zero
/// panes.
fn parse_pane_rows(payload: &Value) -> Result<Vec<PaneRow>, serde_json::Error> {
    serde_json::from_value(payload.clone())
}

fn handle_pane_list(hub: &TopicHub, params: &PaneListParams) -> PaneListResult {
    match hub.latest(PANE_TOPIC) {
        None => PaneListResult {
            panes: Vec::new(),
            source_state: "unknown".to_string(),
        },
        Some(frame) => match parse_pane_rows(&frame.payload) {
            Ok(mut panes) => {
                if let Some(bay) = &params.bay {
                    panes.retain(|pane| &pane.bay_id == bay);
                }
                PaneListResult {
                    panes,
                    source_state: frame.state.wire_name().to_string(),
                }
            }
            Err(_) => PaneListResult {
                panes: Vec::new(),
                source_state: PANE_SOURCE_STATE_MALFORMED.to_string(),
            },
        },
    }
}

// ── bay handlers ──────────────────────────────────────────────────────────

fn bay_summary(bay_id: &str, record: &BayRecord, state: &ApiState) -> BaySummary {
    BaySummary {
        bay_id: bay_id.to_string(),
        envelope: state
            .bay_authority
            .get(bay_id)
            .map_or_else(|| "unknown".to_string(), |e| e.as_str().to_string()),
        occupant_loom_ids: record.occupants.iter().cloned().collect(),
    }
}

fn handle_bay_list(state: &ApiState) -> BayListResult {
    let bays = state.bays.lock().unwrap_or_else(PoisonError::into_inner);
    let bays_out = bays
        .iter()
        .map(|(bay_id, record)| bay_summary(bay_id, record, state))
        .collect();
    BayListResult { bays: bays_out }
}

fn handle_bay_get(state: &ApiState, params: &BayGetParams) -> Result<BayGetResult, ProtocolError> {
    let bays = state.bays.lock().unwrap_or_else(PoisonError::into_inner);
    let record = bays
        .get(&params.bay_id)
        .ok_or_else(|| ProtocolError::new(6, format!("bay '{}' is not known", params.bay_id)))?;
    Ok(BayGetResult {
        bay: bay_summary(&params.bay_id, record, state),
    })
}

// ── wait handler ──────────────────────────────────────────────────────────

fn handle_wait_loom(state: &ApiState, params: &WaitLoomParams) -> Result<WaitLoomResult, ProtocolError> {
    let looms = state.looms.lock().unwrap_or_else(PoisonError::into_inner);
    let record = looms
        .get(&params.loom_id)
        .ok_or_else(|| ProtocolError::new(2, format!("loom '{}' does not exist", params.loom_id)))?;
    let current = record.state.as_str();
    Ok(WaitLoomResult {
        loom_id: params.loom_id.clone(),
        state: current.to_string(),
        reached: current == params.until,
    })
}

/// Validates the two fields every receipt-minting method carries onto its
/// receipt: `actor` must not be blank, and `ts` must be a well-formed RFC
/// 3339 UTC timestamp. Socket dispatch replaces both values with trusted
/// ingress metadata before this validation; direct in-memory callers retain
/// their supplied values for deterministic embedding and tests.
fn validate_actor_and_ts(actor: &str, ts: &str) -> Result<(), ProtocolError> {
    if actor.trim().is_empty() {
        return Err(ProtocolError::invalid_params("actor must not be blank"));
    }
    validate_timestamp(ts).map_err(|err| ProtocolError::invalid_params(format!("invalid ts: {err}")))?;
    Ok(())
}

/// Converts a day count since the Unix epoch into a Gregorian calendar date.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

/// Returns the daemon's current UTC wall-clock time in receipt format.
/// Clock or representability failures refuse receipt-bearing dispatches;
/// they never silently mint an epoch or malformed timestamp.
fn current_receipt_timestamp() -> Result<String, ProtocolError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ProtocolError::internal(format!("daemon wall clock precedes Unix epoch: {err}")))?;
    let total_seconds = elapsed.as_secs();
    let days = i64::try_from(total_seconds / 86_400).unwrap_or(i64::MAX);
    let seconds_of_day = total_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    let timestamp = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    validate_timestamp(&timestamp)
        .map_err(|err| ProtocolError::internal(format!("daemon wall clock is not receipt-representable: {err}")))?;
    Ok(timestamp)
}

/// Builds a bounded [`Instant`] deadline for a server-side wait.
fn deadline_from_timeout_ms(timeout_ms: u64) -> Result<Instant, ProtocolError> {
    if timeout_ms > MAX_SERVER_WAIT_MS {
        return Err(ProtocolError::invalid_params(format!(
            "timeout_ms must be <= {MAX_SERVER_WAIT_MS}"
        )));
    }
    Instant::now()
        .checked_add(Duration::from_millis(timeout_ms))
        .ok_or_else(|| ProtocolError::invalid_params("timeout_ms overflows the monotonic clock"))
}

fn handle_wait_pane(state: &ApiState, hub: &TopicHub, params: &WaitPaneParams) -> Result<WaitPaneResult, ProtocolError> {
    validate_actor_and_ts(&params.actor, &params.ts)?;
    let predicate = WaitPredicate::PaneState {
        pane_id: params.pane_id.clone(),
        until: params.until.clone(),
    };
    let deadline = deadline_from_timeout_ms(params.timeout_ms)?;
    let outcome = state.waits.wait_until(hub, &predicate, deadline, &state.chain, &params.actor, &params.ts);
    if let Some(reason) = outcome.receipt_mint_failure() {
        return Err(ProtocolError::internal(format!("wait outcome was not receipted: {reason}")));
    }
    Ok(WaitPaneResult {
        pane_id: params.pane_id.clone(),
        reached: outcome.reached,
        timed_out: outcome.timed_out,
        receipt_id: outcome.receipt_id,
    })
}

fn handle_wait_output(state: &ApiState, hub: &TopicHub, params: &WaitOutputParams) -> Result<WaitOutputResult, ProtocolError> {
    validate_actor_and_ts(&params.actor, &params.ts)?;
    let predicate = WaitPredicate::Output {
        pane_id: params.pane_id.clone(),
        contains: params.contains.clone(),
    };
    let deadline = deadline_from_timeout_ms(params.timeout_ms)?;
    let outcome = state.waits.wait_until(hub, &predicate, deadline, &state.chain, &params.actor, &params.ts);
    if let Some(reason) = outcome.receipt_mint_failure() {
        return Err(ProtocolError::internal(format!("wait outcome was not receipted: {reason}")));
    }
    Ok(WaitOutputResult {
        pane_id: params.pane_id.clone(),
        reached: outcome.reached,
        timed_out: outcome.timed_out,
        receipt_id: outcome.receipt_id,
    })
}

// ── readback handlers ────────────────────────────────────────────────────

/// Maps a [`ReadbackError`] onto a wire [`ProtocolError`]. `UnknownCapture`
/// gets its own application code (`8`, following the `loom.seat` family's
/// `2`..`7` numbering); an unknown/reserved topic is treated the same as
/// any other malformed-input rejection (`invalid_params`); a receipt-mint
/// failure is an internal error (the caller's `actor`/`ts` are already
/// validated by [`validate_actor_and_ts`] before either readback handler
/// reaches the ledger, so this path is expected to be unreachable in
/// practice — never silently swallowed if it somehow is).
fn map_readback_error(err: &ReadbackError) -> ProtocolError {
    match err {
        ReadbackError::UnknownTopic(topic) => ProtocolError::invalid_params(format!("unknown topic '{topic}'")),
        ReadbackError::ReservedTopic(topic) => ProtocolError::invalid_params(format!("topic '{topic}' is reserved")),
        ReadbackError::UnknownCapture(capture_id) => ProtocolError::new(
            8,
            format!("capture '{capture_id}' is not known (call readback.subscribe first)"),
        ),
        ReadbackError::Receipt(reason) => ProtocolError::internal(reason.clone()),
        ReadbackError::InvalidCaptureId => ProtocolError::invalid_params("invalid capture_id"),
        ReadbackError::CaptureCapacityReached => ProtocolError::new(11, "readback capture capacity reached"),
    }
}

fn handle_readback_subscribe(
    state: &ApiState,
    params: &ReadbackSubscribeParams,
) -> Result<ReadbackSubscribeResult, ProtocolError> {
    state
        .readback
        .subscribe(params.capture_id.clone(), params.topic.clone())
        .map_err(|err| map_readback_error(&err))?;
    Ok(ReadbackSubscribeResult {
        capture_id: params.capture_id.clone(),
        topic: params.topic.clone(),
        subscribed: true,
    })
}

fn handle_readback_dump(state: &ApiState, params: &ReadbackDumpParams) -> Result<ReadbackDumpResult, ProtocolError> {
    validate_actor_and_ts(&params.actor, &params.ts)?;
    let dump = state
        .readback
        .dump(&params.capture_id, &state.chain, &params.actor, &params.ts)
        .map_err(|err| map_readback_error(&err))?;
    let frames = dump
        .frames
        .iter()
        .map(|frame| ReadbackDumpRow {
            topic: frame.topic.clone(),
            sequence: frame.sequence,
            age_ms: frame.age_ms,
            state: frame.state.wire_name().to_string(),
            payload: frame.payload.clone(),
        })
        .collect();
    Ok(ReadbackDumpResult {
        capture_id: dump.capture_id,
        topic: dump.topic,
        frames,
        receipt_id: dump.receipt_id,
    })
}

// ── dispatch handlers ─────────────────────────────────────────────────────

fn handle_dispatch_run(state: &ApiState, hub: &TopicHub, params: &DispatchRunParams) -> Result<DispatchRunResult, ProtocolError> {
    let payload = json!({"target": params.target, "task": params.task});
    let sequence = state
        .publish_and_notify(hub, DISPATCH_QUEUE_TOPIC, FrameState::Live, payload)
        .map_err(|err| ProtocolError::internal(err.to_string()))?;
    Ok(DispatchRunResult {
        accepted: true,
        sequence,
    })
}

fn handle_dispatch_status(hub: &TopicHub) -> DispatchStatusResult {
    if hub.has_pending(DISPATCH_QUEUE_TOPIC) {
        let age_ms = hub.latest(DISPATCH_QUEUE_TOPIC).map(|frame| frame.age_ms);
        DispatchStatusResult {
            pending: true,
            age_ms,
        }
    } else {
        DispatchStatusResult {
            pending: false,
            age_ms: None,
        }
    }
}

fn handle_dispatch_drain(hub: &TopicHub) -> DispatchDrainResult {
    match hub.drain(DISPATCH_QUEUE_TOPIC) {
        Some(frame) => DispatchDrainResult {
            drained: true,
            payload: Some(frame.payload),
        },
        None => DispatchDrainResult {
            drained: false,
            payload: None,
        },
    }
}

// ── status handler (P5/T5.5) ─────────────────────────────────────────────

/// Handles `status.substrate`: aggregates the live probes
/// ([`build_substrate_response`]) into ONE result value. Takes no
/// parameters and never fails — an absent substrate or a dead service
/// renders `"absent"`/`"degraded"` inside the result, never a wire-level
/// error (the honest-degraded law applies to the *content*, not the RPC
/// outcome).
fn handle_status_substrate(state: &ApiState, hub: &TopicHub) -> Value {
    build_substrate_response(hub, &state.repo_root, &state.loom_registry_root)
}

// ── events handler ────────────────────────────────────────────────────────

fn handle_events_subscribe(hub: &TopicHub, params: &EventsSubscribeParams) -> EventsSubscribeResult {
    let mut subscribed = Vec::new();
    let mut unknown = Vec::new();
    let mut snapshot = Vec::new();
    for topic in &params.topics {
        match find_topic(topic) {
            Some(spec) if !spec.reserved => {
                subscribed.push(topic.clone());
                if let Some(frame) = hub.latest(topic) {
                    snapshot.push(TopicSnapshotRow {
                        topic: topic.clone(),
                        state: frame.state.wire_name().to_string(),
                        age_ms: frame.age_ms,
                        sequence: frame.sequence,
                    });
                }
            }
            _ => unknown.push(topic.clone()),
        }
    }
    EventsSubscribeResult {
        subscribed,
        unknown,
        snapshot,
    }
}

// ── OBS Wave 3: the observed dispatch wrapper (OBS-P2-002) ────────────────

/// Routes one envelope exactly as [`dispatch`] does, additionally emitting
/// one observation per call: the method (bucketed to `"unknown"` unless it
/// is a method this daemon actually dispatches — [`ll_protocol::ALL_METHODS`]
/// (the closed 19-method wire registry) plus the one daemon-local P5 method
/// [`METHOD_STATUS_SUBSTRATE`], so hostile/unknown method strings never enter
/// telemetry while every genuinely-dispatchable method is bucketed under its
/// own name), the outcome (success vs error response), and the wall-to-wall
/// handler duration from a monotonic clock.
///
/// With `taps == None` this IS [`dispatch`] — same code path, no timing, no
/// allocation (the Wave-1 production default). The sealed dispatch table
/// above is not modified; observation wraps it (`OBS-ARCH-001`: the
/// response is returned unchanged whatever observation does).
#[must_use]
pub fn dispatch_observed(
    hub: &TopicHub,
    state: &ApiState,
    envelope: Envelope,
    taps: Option<&ll_observe::P2Taps>,
) -> Response {
    let Some(taps) = taps else {
        return dispatch(hub, state, envelope);
    };
    // LLBUG-022: `status.substrate` is a genuine, dispatchable daemon method
    // (handled in `dispatch` above) but lives in this crate, not
    // `ll_protocol`'s phase-1 wire registry, so `is_known_method` alone
    // bucketed every successful `status.substrate` call to `"unknown"` —
    // conflating a legitimate operation with the hostile/unknown method
    // strings that bucket exists to isolate. Recognize the daemon-local
    // method here too, exactly as the dispatch table already does, so real
    // hostile-method signal in `"unknown"` is not diluted by a valid call.
    let method_op = if ll_protocol::is_known_method(&envelope.method) || envelope.method == METHOD_STATUS_SUBSTRATE {
        envelope.method.clone()
    } else {
        "unknown".to_string()
    };
    let started = std::time::Instant::now();
    let response = dispatch(hub, state, envelope);
    let duration = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let outcome = match response.outcome {
        ll_protocol::ResponseOutcome::Success { .. } => ll_observe::Outcome::Ok,
        ll_protocol::ResponseOutcome::Failure { .. } => ll_observe::Outcome::Error,
    };
    let _ = taps.api_dispatch(&method_op, outcome, duration);
    response
}

/// Dispatches a request accepted over the daemon's owner-only UDS while
/// replacing every receipt-bearing method's caller-supplied `actor` and `ts`
/// fields with identity derived from kernel peer credentials and the daemon's
/// current wall clock. Direct in-memory callers keep
/// [`dispatch_observed`]'s existing behavior; only the socket trust boundary
/// applies this authentication step.
#[must_use]
pub(crate) fn dispatch_peer_authenticated(
    hub: &TopicHub,
    state: &ApiState,
    mut envelope: Envelope,
    peer_actor: &str,
    taps: Option<&ll_observe::P2Taps>,
) -> Response {
    if matches!(
        envelope.method.as_str(),
        METHOD_LOOM_SEAT | METHOD_WAIT_PANE | METHOD_WAIT_OUTPUT | METHOD_READBACK_DUMP
    ) {
        if let Some(params) = envelope.params.as_object_mut() {
            params.insert("actor".to_string(), Value::String(peer_actor.to_string()));
            let trusted_ts = match current_receipt_timestamp() {
                Ok(timestamp) => timestamp,
                Err(error) => return Response::failure(envelope.id.clone(), error),
            };
            params.insert("ts".to_string(), Value::String(trusted_ts));
        }
    }
    dispatch_observed(hub, state, envelope, taps)
}

// ── the dispatch table ────────────────────────────────────────────────────

/// Routes one decoded [`Envelope`] to its handler and returns the wire
/// [`Response`].
///
/// Unknown methods (including the fully-typed-but-unwired `receipt.*`, and
/// the not-yet-typed `agent.*`/`skill.*`/`daemon.*`) return
/// [`ProtocolError::method_not_found`] — never a fabricated success.
#[must_use]
pub fn dispatch(hub: &TopicHub, state: &ApiState, envelope: Envelope) -> Response {
    let id = envelope.id.clone();
    match envelope.method.as_str() {
        METHOD_LOOM_LIST => respond(
            id,
            parse_params_or_default::<LoomListParams>(envelope.params)
                .map(|params| handle_loom_list(state, &params)),
        ),
        METHOD_LOOM_CREATE => respond(
            id,
            parse_params::<LoomCreateParams>(envelope.params).and_then(|params| handle_loom_create(state, &params)),
        ),
        METHOD_LOOM_SEAT => respond(
            id,
            parse_params::<LoomSeatParams>(envelope.params).and_then(|params| handle_loom_seat(state, &params)),
        ),
        METHOD_LOOM_STATE => respond(
            id,
            parse_params::<LoomStateParams>(envelope.params).and_then(|params| handle_loom_state(state, &params)),
        ),
        METHOD_PANE_LIST => respond(
            id,
            parse_params_or_default::<PaneListParams>(envelope.params)
                .map(|params| handle_pane_list(hub, &params)),
        ),
        METHOD_BAY_LIST => respond(
            id,
            parse_params_or_default::<BayListParams>(envelope.params).map(|_params| handle_bay_list(state)),
        ),
        METHOD_BAY_GET => respond(
            id,
            parse_params::<BayGetParams>(envelope.params).and_then(|params| handle_bay_get(state, &params)),
        ),
        METHOD_WAIT_LOOM => respond(
            id,
            parse_params::<WaitLoomParams>(envelope.params).and_then(|params| handle_wait_loom(state, &params)),
        ),
        METHOD_WAIT_PANE => respond(
            id,
            parse_params::<WaitPaneParams>(envelope.params).and_then(|params| handle_wait_pane(state, hub, &params)),
        ),
        METHOD_WAIT_OUTPUT => respond(
            id,
            parse_params::<WaitOutputParams>(envelope.params)
                .and_then(|params| handle_wait_output(state, hub, &params)),
        ),
        METHOD_READBACK_SUBSCRIBE => respond(
            id,
            parse_params::<ReadbackSubscribeParams>(envelope.params)
                .and_then(|params| handle_readback_subscribe(state, &params)),
        ),
        METHOD_READBACK_DUMP => respond(
            id,
            parse_params::<ReadbackDumpParams>(envelope.params).and_then(|params| handle_readback_dump(state, &params)),
        ),
        METHOD_DISPATCH_RUN => respond(
            id,
            parse_params::<DispatchRunParams>(envelope.params)
                .and_then(|params| handle_dispatch_run(state, hub, &params)),
        ),
        METHOD_DISPATCH_STATUS => respond(
            id,
            parse_params_or_default::<DispatchStatusParams>(envelope.params)
                .map(|_params| handle_dispatch_status(hub)),
        ),
        METHOD_DISPATCH_DRAIN => respond(
            id,
            parse_params_or_default::<DispatchDrainParams>(envelope.params)
                .map(|_params| handle_dispatch_drain(hub)),
        ),
        METHOD_EVENTS_SUBSCRIBE => respond(
            id,
            parse_params_or_default::<EventsSubscribeParams>(envelope.params)
                .map(|params| handle_events_subscribe(hub, &params)),
        ),
        METHOD_STATUS_SUBSTRATE => Response::success(id, handle_status_substrate(state, hub)),
        other => Response::failure(id, ProtocolError::method_not_found(other)),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{ApiState, TopicHub};
    use crate::hub::TopicHub as ConcreteHub;
    use crate::topics::FrameState;
    use ll_protocol::{
        Envelope, MessageId, METHOD_BAY_GET, METHOD_BAY_LIST, METHOD_DISPATCH_DRAIN,
        METHOD_DISPATCH_RUN, METHOD_DISPATCH_STATUS, METHOD_EVENTS_SUBSCRIBE, METHOD_LOOM_CREATE,
        METHOD_LOOM_LIST, METHOD_LOOM_SEAT, METHOD_LOOM_STATE, METHOD_PANE_LIST,
        METHOD_READBACK_DUMP, METHOD_READBACK_SUBSCRIBE, METHOD_RECEIPT_LIST, METHOD_WAIT_LOOM,
        METHOD_WAIT_OUTPUT, METHOD_WAIT_PANE,
    };

    fn hub() -> ConcreteHub {
        TopicHub::new()
    }

    fn state() -> ApiState {
        ApiState::new()
    }

    /// Builds a state whose authoritative bay registry declares exactly the
    /// given `(bay_id, envelope)` pairs — the HIGH-1-era stand-in for the
    /// old "any bay id is auto-registered on first seat" behavior: tests
    /// below that exercise `loom.seat` now declare up front which bay id/
    /// envelope pairing they need the (fail-closed) authority to already
    /// know about, rather than relying on the daemon to trust a caller's
    /// claim.
    fn state_with_bays(pairs: &[(&str, &str)]) -> ApiState {
        let mut authority = super::BayAuthority::new();
        for (bay_id, envelope) in pairs {
            authority.insert(
                (*bay_id).to_string(),
                ll_loom::LoomEnvelope::parse(envelope).expect("valid fixture envelope"),
            );
        }
        ApiState::with_bay_authority(authority)
    }

    /// [`state_with_bays`] for the common single-bay case.
    fn state_with_bay(bay_id: &str, envelope: &str) -> ApiState {
        state_with_bays(&[(bay_id, envelope)])
    }

    fn contract_json(loom_id: &str) -> String {
        json!({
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

    fn call(hub: &ConcreteHub, state: &ApiState, method: &str, params: serde_json::Value) -> ll_protocol::Response {
        let envelope = Envelope::new(1u64, method, params).expect("valid method name");
        super::dispatch(hub, state, envelope)
    }

    // ---- ApiState basics ------------------------------------------------

    #[test]
    fn fresh_state_has_no_looms_or_bays() {
        let s = state();
        assert_eq!(s.loom_count(), 0);
        assert_eq!(s.bay_count(), 0);
    }

    #[test]
    fn default_builds_an_empty_state() {
        let s = ApiState::default();
        assert_eq!(s.loom_count(), 0);
    }

    #[test]
    fn new_builds_a_state_with_a_fail_closed_empty_bay_authority() {
        // HIGH-1: `ApiState::new()`'s default must know ZERO bay ids, so
        // every `loom.seat` call is refused until a real registry is
        // supplied -- never an implicit "trust whatever the caller claims"
        // fallback.
        assert_eq!(state().known_bay_count(), 0);
    }

    #[test]
    fn with_bay_authority_reports_the_supplied_bay_count() {
        let s = state_with_bays(&[("bay-a", "read"), ("bay-b", "local_write")]);
        assert_eq!(s.known_bay_count(), 2);
    }

    // ---- dispatch: unknown/malformed ------------------------------------

    #[test]
    fn unknown_method_returns_method_not_found() {
        let response = call(&hub(), &state(), "not.a.real.method", json!(null));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_METHOD_NOT_FOUND)
        );
    }

    #[test]
    fn receipt_list_is_not_wired_at_this_phase() {
        let response = call(&hub(), &state(), METHOD_RECEIPT_LIST, json!(null));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_METHOD_NOT_FOUND)
        );
    }

    #[test]
    fn agent_skill_daemon_methods_are_not_wired() {
        for method in ["agent.list", "skill.show", "daemon.status"] {
            let response = call(&hub(), &state(), method, json!(null));
            assert!(response.is_failure(), "{method} must not be wired yet");
        }
    }

    #[test]
    fn malformed_params_returns_invalid_params() {
        let response = call(&hub(), &state(), METHOD_LOOM_STATE, json!({"wrong_field": 1}));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn response_echoes_the_request_id() {
        let envelope = Envelope::new("req-42", METHOD_LOOM_LIST, json!(null)).expect("valid");
        let response = super::dispatch(&hub(), &state(), envelope);
        assert_eq!(response.id, MessageId::Text("req-42".to_string()));
    }

    // ---- loom.create ------------------------------------------------------

    #[test]
    fn loom_create_succeeds_with_a_valid_contract() {
        let response = call(
            &hub(),
            &state(),
            METHOD_LOOM_CREATE,
            json!({"contract_json": contract_json("loom-1")}),
        );
        assert!(response.is_success());
        let result = response.outcome.result().expect("success").clone();
        assert_eq!(result["loom_id"], "loom-1");
        assert_eq!(result["state"], "drafted");
    }

    #[test]
    fn loom_create_rejects_duplicate_loom_id() {
        let h = hub();
        let s = state();
        let params = json!({"contract_json": contract_json("loom-dup")});
        let first = call(&h, &s, METHOD_LOOM_CREATE, params.clone());
        assert!(first.is_success());
        let second = call(&h, &s, METHOD_LOOM_CREATE, params);
        assert!(second.is_failure());
    }

    #[test]
    fn loom_create_rejects_malformed_contract_json() {
        let response = call(
            &hub(),
            &state(),
            METHOD_LOOM_CREATE,
            json!({"contract_json": "{not valid json"}),
        );
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn loom_create_rejects_missing_contract_json_field() {
        let response = call(&hub(), &state(), METHOD_LOOM_CREATE, json!({}));
        assert!(response.is_failure());
    }

    #[test]
    fn loom_create_increments_loom_count() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-count")}));
        assert_eq!(s.loom_count(), 1);
    }

    // ---- loom.list ----------------------------------------------------------

    #[test]
    fn loom_list_is_empty_before_any_create() {
        let response = call(&hub(), &state(), METHOD_LOOM_LIST, json!(null));
        assert!(response.is_success());
        assert_eq!(response.outcome.result().unwrap()["looms"], json!([]));
    }

    #[test]
    fn loom_list_accepts_no_params_shape_via_null() {
        // exercises parse_params_or_default's null-coalescing path
        let response = call(&hub(), &state(), METHOD_LOOM_LIST, json!(null));
        assert!(response.is_success());
    }

    #[test]
    fn loom_list_lists_a_created_loom_as_drafted() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-a")}));
        let response = call(&h, &s, METHOD_LOOM_LIST, json!(null));
        let looms = response.outcome.result().unwrap()["looms"].clone();
        assert_eq!(looms.as_array().unwrap().len(), 1);
        assert_eq!(looms[0]["state"], "drafted");
        assert_eq!(looms[0]["bay_id"], serde_json::Value::Null);
    }

    #[test]
    fn loom_list_filters_by_state() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-b")}));
        let response = call(&h, &s, METHOD_LOOM_LIST, json!({"state": "seated"}));
        assert_eq!(response.outcome.result().unwrap()["looms"], json!([]));
    }

    #[test]
    fn loom_list_filters_by_bay_before_any_seat() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-c")}));
        let response = call(&h, &s, METHOD_LOOM_LIST, json!({"bay": "bay-command"}));
        assert_eq!(response.outcome.result().unwrap()["looms"], json!([]));
    }

    // ---- loom.seat ------------------------------------------------------

    fn seat_params(loom_id: &str, bay_id: &str, envelope: &str) -> serde_json::Value {
        json!({
            "loom_id": loom_id,
            "bay_id": bay_id,
            "seat_id": "seat-1",
            "memory_token": "mem-abc",
            "bay_envelope": envelope,
            "actor": "tester",
            "ts": "2026-07-06T12:00:00Z",
        })
    }

    #[test]
    fn loom_seat_succeeds_for_a_drafted_loom() {
        let h = hub();
        let s = state_with_bay("bay-command", "local_write");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-1")}));
        let response = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-1", "bay-command", "local_write"));
        assert!(response.is_success());
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["state"], "seated");
        assert_eq!(result["bay_id"], "bay-command");
        assert!(result["receipt_id"].as_str().unwrap().starts_with("seat-"));
    }

    #[test]
    fn loom_seat_rejects_unknown_loom() {
        let s = state_with_bay("bay-command", "read");
        let response = call(&hub(), &s, METHOD_LOOM_SEAT, seat_params("loom-ghost", "bay-command", "read"));
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 2);
    }

    #[test]
    fn loom_seat_rejects_double_seat() {
        let h = hub();
        let s = state_with_bays(&[("bay-command", "local_write"), ("bay-dev", "local_write")]);
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-2")}));
        let first = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-2", "bay-command", "local_write"));
        assert!(first.is_success());
        let second = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-2", "bay-dev", "local_write"));
        assert!(second.is_failure());
        assert_eq!(second.outcome.error().unwrap().code, 3);
    }

    #[test]
    fn loom_seat_rejects_envelope_exceeding_the_bay() {
        // contract envelope is local_write; the bay's AUTHORITATIVE
        // envelope is "read", making contract.envelope (local_write) >
        // bay_envelope (read).
        let h = hub();
        let s = state_with_bay("bay-command", "read");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-3")}));
        let response = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-3", "bay-command", "read"));
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 4);
    }

    #[test]
    fn loom_seat_rejects_a_second_bay_envelope_mismatch() {
        // The bay's authoritative envelope is fixed at "local_write"; a
        // later seat attempt claiming "process_control" for the SAME bay
        // must be refused as a mismatch against the manifest, not treated
        // as a widening of the ceiling (HIGH-1: caller-claimed envelopes
        // are verified, never trusted).
        let h = hub();
        let s = state_with_bay("bay-command", "local_write");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-4")}));
        let _ = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-4", "bay-command", "local_write"));
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-5")}));
        let response = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-5", "bay-command", "process_control"));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().unwrap().code,
            ll_protocol::CODE_INVALID_PARAMS
        );
    }

    #[test]
    fn loom_seat_rejects_blank_memory_token() {
        let h = hub();
        let s = state_with_bay("bay-command", "local_write");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-6")}));
        let mut params = seat_params("loom-seat-6", "bay-command", "local_write");
        params["memory_token"] = json!("   ");
        let response = call(&h, &s, METHOD_LOOM_SEAT, params);
        assert!(response.is_failure());
        // The bay/envelope resolution must have succeeded (it is a known,
        // matching bay) so this failure is genuinely the blank-token
        // rejection, not an incidental bay-authority failure.
        assert!(response
            .outcome
            .error()
            .unwrap()
            .message
            .contains("memory_token"));
    }

    #[test]
    fn loom_seat_rejects_invalid_bay_envelope_string() {
        let h = hub();
        let s = state_with_bay("bay-command", "local_write");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-7")}));
        let response = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-7", "bay-command", "external_write"));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().unwrap().code,
            ll_protocol::CODE_INVALID_PARAMS
        );
    }

    #[test]
    fn loom_seat_updates_loom_list_bay_and_state() {
        let h = hub();
        let s = state_with_bay("bay-command", "local_write");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-seat-8")}));
        let _ = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-seat-8", "bay-command", "local_write"));
        let response = call(&h, &s, METHOD_LOOM_LIST, json!({"bay": "bay-command"}));
        let looms = response.outcome.result().unwrap()["looms"].clone();
        assert_eq!(looms.as_array().unwrap().len(), 1);
        assert_eq!(looms[0]["state"], "seated");
        assert_eq!(looms[0]["bay_id"], "bay-command");
    }

    // ---- loom.seat: HIGH-1 trust-boundary regression tests ---------------

    #[test]
    fn loom_seat_refuses_an_unknown_bay_id_rather_than_auto_registering_it() {
        // The core HIGH-1 regression: a caller minting a brand-new bay id
        // the daemon has never seen a manifest for must be REFUSED, never
        // silently accepted with whatever envelope the caller happened to
        // claim.
        let h = hub();
        let s = state(); // empty authority -- no bay id is known.
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-unknown-bay")}));
        let response = call(
            &h,
            &s,
            METHOD_LOOM_SEAT,
            seat_params("loom-unknown-bay", "bay-never-registered", "process_control"),
        );
        assert!(response.is_failure(), "an unknown bay id must be refused");
        assert_eq!(response.outcome.error().unwrap().code, 7);
        // and it must NOT have been auto-registered as a side effect of the
        // refused attempt:
        assert_eq!(s.bay_count(), 0);
    }

    #[test]
    fn loom_seat_refuses_a_process_control_loom_into_a_read_only_bay() {
        // Finding requirement (1): seating a process_control loom into a
        // read-only bay is refused, using the bay's REAL authoritative
        // ceiling (never a caller-supplied one).
        let h = hub();
        let s = state_with_bay("bay-read-only", "read");
        let contract = json!({
            "schema": "habitat.loom_contract.v1",
            "schema_version": "1.1.0",
            "contract_version": "0.1.0",
            "identity": {
                "loom_id": "loom-process-control",
                "loom_type": "sequential_stage",
                "campaign": "ll-genesis",
                "owner": "tester",
            },
            "genome_hash": "a".repeat(64),
            "capability_floor": "t1",
            "proof_floor": "p2_behavioral",
            "envelope": "process_control",
            "mutable_surfaces": [],
            "tools": [],
        })
        .to_string();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract}));
        let response = call(
            &h,
            &s,
            METHOD_LOOM_SEAT,
            seat_params("loom-process-control", "bay-read-only", "read"),
        );
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 4);
    }

    #[test]
    fn loom_seat_a_caller_claiming_a_wider_envelope_than_the_manifest_cannot_widen_the_ceiling() {
        // Finding requirement (3): the manifest fixes "bay-read-only" at
        // Read; a caller claiming "process_control" for that same bay id
        // must be refused outright -- the claim never becomes the ceiling
        // ll-loom's seat-math checks against.
        let h = hub();
        let s = state_with_bay("bay-read-only", "read");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-widen-attempt")}));
        let response = call(
            &h,
            &s,
            METHOD_LOOM_SEAT,
            seat_params("loom-widen-attempt", "bay-read-only", "process_control"),
        );
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().unwrap().code,
            ll_protocol::CODE_INVALID_PARAMS
        );
        // The bay's occupant registry must never have been touched by the
        // refused attempt.
        let bay_get = call(&h, &s, METHOD_BAY_GET, json!({"bay_id": "bay-read-only"}));
        assert!(bay_get.is_failure(), "no loom was ever legitimately seated");
    }

    // ---- loom.state -----------------------------------------------------

    #[test]
    fn loom_state_returns_drafted_immediately_after_create() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-state-1")}));
        let response = call(&h, &s, METHOD_LOOM_STATE, json!({"loom_id": "loom-state-1"}));
        assert_eq!(response.outcome.result().unwrap()["state"], "drafted");
    }

    #[test]
    fn loom_state_rejects_unknown_loom() {
        let response = call(&hub(), &state(), METHOD_LOOM_STATE, json!({"loom_id": "ghost"}));
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 2);
    }

    // ---- pane.list --------------------------------------------------------

    #[test]
    fn pane_list_is_unknown_before_anything_publishes() {
        let response = call(&hub(), &state(), METHOD_PANE_LIST, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["source_state"], "unknown");
        assert_eq!(result["panes"], json!([]));
    }

    #[test]
    fn pane_list_reflects_a_published_frame() {
        let h = hub();
        h.publish(
            PANE_TOPIC_FOR_TESTS,
            FrameState::Live,
            json!([{"pane_id": "p1", "bay_id": "bay-command", "state": "working", "task": "gate"}]),
        )
        .expect("valid topic");
        let response = call(&h, &state(), METHOD_PANE_LIST, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["source_state"], "live");
        assert_eq!(result["panes"].as_array().unwrap().len(), 1);
        assert_eq!(result["panes"][0]["pane_id"], "p1");
    }

    #[test]
    fn pane_list_filters_by_bay() {
        let h = hub();
        h.publish(
            PANE_TOPIC_FOR_TESTS,
            FrameState::Live,
            json!([
                {"pane_id": "p1", "bay_id": "bay-command", "state": "working"},
                {"pane_id": "p2", "bay_id": "bay-dev", "state": "idle"},
            ]),
        )
        .expect("valid topic");
        let response = call(&h, &state(), METHOD_PANE_LIST, json!({"bay": "bay-dev"}));
        let panes = response.outcome.result().unwrap()["panes"].clone();
        assert_eq!(panes.as_array().unwrap().len(), 1);
        assert_eq!(panes[0]["pane_id"], "p2");
    }

    #[test]
    fn pane_list_reports_malformed_source_state_on_an_unparsable_payload() {
        // MED-2 regression: a schema-drifted/malformed payload must be
        // reported as "malformed", distinguishable from a topic that
        // genuinely reports zero panes ("live" + `panes: []`) and from a
        // topic nobody has ever published to ("unknown"). Before the fix
        // this silently collapsed to `source_state: "live"` with an empty
        // list -- indistinguishable from a healthy, empty pane roster.
        let h = hub();
        h.publish(PANE_TOPIC_FOR_TESTS, FrameState::Live, json!({"not": "a list of panes"}))
            .expect("valid topic");
        let response = call(&h, &state(), METHOD_PANE_LIST, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["source_state"], "malformed");
        assert_eq!(result["panes"], json!([]));
    }

    const PANE_TOPIC_FOR_TESTS: &str = "lattice://fleet/seats";

    // ---- bay.list / bay.get -----------------------------------------------

    #[test]
    fn bay_list_is_empty_before_any_seat() {
        let response = call(&hub(), &state(), METHOD_BAY_LIST, json!(null));
        assert_eq!(response.outcome.result().unwrap()["bays"], json!([]));
    }

    #[test]
    fn bay_get_rejects_unknown_bay() {
        let response = call(&hub(), &state(), METHOD_BAY_GET, json!({"bay_id": "bay-ghost"}));
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 6);
    }

    #[test]
    fn bay_list_and_get_reflect_a_seated_loom() {
        let h = hub();
        let s = state_with_bay("bay-command", "local_write");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-bay-1")}));
        let _ = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-bay-1", "bay-command", "local_write"));

        let list = call(&h, &s, METHOD_BAY_LIST, json!(null));
        let bays = list.outcome.result().unwrap()["bays"].clone();
        assert_eq!(bays.as_array().unwrap().len(), 1);
        assert_eq!(bays[0]["bay_id"], "bay-command");
        assert_eq!(bays[0]["envelope"], "local_write");
        assert_eq!(bays[0]["occupant_loom_ids"], json!(["loom-bay-1"]));

        let get = call(&h, &s, METHOD_BAY_GET, json!({"bay_id": "bay-command"}));
        assert!(get.is_success());
        assert_eq!(get.outcome.result().unwrap()["bay"]["envelope"], "local_write");
    }

    #[test]
    fn bay_occupants_are_sorted() {
        let h = hub();
        let s = state_with_bay("bay-shared", "local_write");
        for loom_id in ["loom-zz", "loom-aa"] {
            let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json(loom_id)}));
            let _ = call(&h, &s, METHOD_LOOM_SEAT, {
                let mut p = seat_params(loom_id, "bay-shared", "local_write");
                p["seat_id"] = json!(format!("seat-{loom_id}"));
                p
            });
        }
        let get = call(&h, &s, METHOD_BAY_GET, json!({"bay_id": "bay-shared"}));
        let occupants = get.outcome.result().unwrap()["bay"]["occupant_loom_ids"].clone();
        assert_eq!(occupants, json!(["loom-aa", "loom-zz"]));
    }

    // ---- wait.loom --------------------------------------------------------

    #[test]
    fn wait_loom_reports_reached_false_when_state_differs() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-wait-1")}));
        let response = call(&h, &s, METHOD_WAIT_LOOM, json!({"loom_id": "loom-wait-1", "until": "seated"}));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["reached"], false);
        assert_eq!(result["state"], "drafted");
    }

    #[test]
    fn wait_loom_reports_reached_true_when_state_matches() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-wait-2")}));
        let response = call(&h, &s, METHOD_WAIT_LOOM, json!({"loom_id": "loom-wait-2", "until": "drafted"}));
        assert_eq!(response.outcome.result().unwrap()["reached"], true);
    }

    #[test]
    fn wait_loom_reflects_state_after_seat() {
        let h = hub();
        let s = state_with_bay("bay-command", "local_write");
        let _ = call(&h, &s, METHOD_LOOM_CREATE, json!({"contract_json": contract_json("loom-wait-3")}));
        let _ = call(&h, &s, METHOD_LOOM_SEAT, seat_params("loom-wait-3", "bay-command", "local_write"));
        let response = call(&h, &s, METHOD_WAIT_LOOM, json!({"loom_id": "loom-wait-3", "until": "seated"}));
        assert_eq!(response.outcome.result().unwrap()["reached"], true);
    }

    #[test]
    fn wait_loom_rejects_unknown_loom() {
        let response = call(&hub(), &state(), METHOD_WAIT_LOOM, json!({"loom_id": "ghost", "until": "seated"}));
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 2);
    }

    // ---- dispatch.run / status / drain --------------------------------------

    #[test]
    fn dispatch_status_is_idle_before_any_run() {
        let response = call(&hub(), &state(), METHOD_DISPATCH_STATUS, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["pending"], false);
        assert_eq!(result["age_ms"], serde_json::Value::Null);
    }

    #[test]
    fn dispatch_run_is_accepted_and_sequenced() {
        let h = hub();
        let response = call(&h, &state(), METHOD_DISPATCH_RUN, json!({"target": "bay:command", "task": "gate"}));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["accepted"], true);
        assert_eq!(result["sequence"], 1);
    }

    #[test]
    fn dispatch_run_then_status_reports_pending() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_DISPATCH_RUN, json!({"target": "bay:command", "task": "gate"}));
        let status = call(&h, &s, METHOD_DISPATCH_STATUS, json!(null));
        assert_eq!(status.outcome.result().unwrap()["pending"], true);
    }

    #[test]
    fn dispatch_drain_returns_the_queued_payload() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_DISPATCH_RUN, json!({"target": "bay:command", "task": "gate"}));
        let drained = call(&h, &s, METHOD_DISPATCH_DRAIN, json!(null));
        let result = drained.outcome.result().unwrap().clone();
        assert_eq!(result["drained"], true);
        assert_eq!(result["payload"]["target"], "bay:command");
    }

    #[test]
    fn dispatch_drain_is_false_when_nothing_pending() {
        let response = call(&hub(), &state(), METHOD_DISPATCH_DRAIN, json!(null));
        assert_eq!(response.outcome.result().unwrap()["drained"], false);
    }

    #[test]
    fn dispatch_drain_then_status_is_idle_again() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_DISPATCH_RUN, json!({"target": "t", "task": "x"}));
        let _ = call(&h, &s, METHOD_DISPATCH_DRAIN, json!(null));
        let status = call(&h, &s, METHOD_DISPATCH_STATUS, json!(null));
        assert_eq!(status.outcome.result().unwrap()["pending"], false);
    }

    #[test]
    fn dispatch_run_sequence_increments_across_calls() {
        let h = hub();
        let s = state();
        let first = call(&h, &s, METHOD_DISPATCH_RUN, json!({"target": "a", "task": "1"}));
        let second = call(&h, &s, METHOD_DISPATCH_RUN, json!({"target": "b", "task": "2"}));
        assert_eq!(first.outcome.result().unwrap()["sequence"], 1);
        assert_eq!(second.outcome.result().unwrap()["sequence"], 2);
    }

    #[test]
    fn dispatch_run_rejects_missing_task_field() {
        let response = call(&hub(), &state(), METHOD_DISPATCH_RUN, json!({"target": "a"}));
        assert!(response.is_failure());
    }

    // ---- events.subscribe ---------------------------------------------------

    #[test]
    fn events_subscribe_accepts_a_known_active_topic() {
        let response = call(&hub(), &state(), METHOD_EVENTS_SUBSCRIBE, json!({"topics": ["lattice://spine"]}));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["subscribed"], json!(["lattice://spine"]));
        assert_eq!(result["unknown"], json!([]));
    }

    #[test]
    fn events_subscribe_rejects_an_unknown_topic() {
        let response = call(&hub(), &state(), METHOD_EVENTS_SUBSCRIBE, json!({"topics": ["lattice://bogus"]}));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["subscribed"], json!([]));
        assert_eq!(result["unknown"], json!(["lattice://bogus"]));
    }

    #[test]
    fn events_subscribe_treats_a_reserved_topic_as_unknown() {
        let response = call(&hub(), &state(), METHOD_EVENTS_SUBSCRIBE, json!({"topics": ["lattice://reception"]}));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["unknown"], json!(["lattice://reception"]));
    }

    #[test]
    fn events_subscribe_with_no_topics_accepts_nothing() {
        let response = call(&hub(), &state(), METHOD_EVENTS_SUBSCRIBE, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["subscribed"], json!([]));
        assert_eq!(result["snapshot"], json!([]));
    }

    #[test]
    fn events_subscribe_includes_a_snapshot_for_a_published_topic() {
        let h = hub();
        h.publish("lattice://spine", FrameState::Live, json!({"r": 0.9}))
            .expect("valid topic");
        let response = call(&h, &state(), METHOD_EVENTS_SUBSCRIBE, json!({"topics": ["lattice://spine"]}));
        let snapshot = response.outcome.result().unwrap()["snapshot"].clone();
        assert_eq!(snapshot.as_array().unwrap().len(), 1);
        assert_eq!(snapshot[0]["topic"], "lattice://spine");
        assert_eq!(snapshot[0]["state"], "live");
    }

    #[test]
    fn events_subscribe_omits_snapshot_for_a_topic_never_published() {
        let response = call(&hub(), &state(), METHOD_EVENTS_SUBSCRIBE, json!({"topics": ["lattice://navigator"]}));
        assert_eq!(response.outcome.result().unwrap()["snapshot"], json!([]));
    }

    #[test]
    fn events_subscribe_handles_a_mix_of_known_unknown_and_reserved() {
        let response = call(
            &hub(),
            &state(),
            METHOD_EVENTS_SUBSCRIBE,
            json!({"topics": ["lattice://spine", "lattice://bogus", "lattice://reception"]}),
        );
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["subscribed"], json!(["lattice://spine"]));
        let unknown = result["unknown"].as_array().unwrap();
        assert_eq!(unknown.len(), 2);
    }

    // ---- publish_and_notify / receipt_count --------------------------------

    #[test]
    fn publish_and_notify_returns_the_sequence_number() {
        let h = hub();
        let s = state();
        let sequence = s
            .publish_and_notify(&h, "lattice://spine", FrameState::Live, json!({"r": 1}))
            .expect("valid topic");
        assert_eq!(sequence, 1);
    }

    #[test]
    fn publish_and_notify_rejects_an_unknown_topic() {
        let s = state();
        let err = s
            .publish_and_notify(&hub(), "lattice://bogus", FrameState::Live, json!(null))
            .expect_err("must fail");
        assert_eq!(err, crate::hub::HubError::UnknownTopic("lattice://bogus".to_string()));
    }

    #[test]
    fn publish_and_notify_wakes_a_blocked_wait_pane_call() {
        use std::sync::Arc;
        use std::thread;
        use std::time::{Duration, Instant};

        let h = hub();
        let s = Arc::new(state());
        let waiter_hub = h.clone();
        let waiter_state = Arc::clone(&s);
        let handle = thread::spawn(move || {
            let started = Instant::now();
            let response = call(
                &waiter_hub,
                &waiter_state,
                METHOD_WAIT_PANE,
                json!({
                    "pane_id": "pane-notify",
                    "until": "seated",
                    "timeout_ms": 10_000,
                    "actor": "tester",
                    "ts": "2026-07-06T00:00:00Z",
                }),
            );
            (response, started.elapsed())
        });
        thread::sleep(Duration::from_millis(50));
        s.publish_and_notify(
            &h,
            "lattice://fleet/seats",
            FrameState::Live,
            json!([{"pane_id": "pane-notify", "state": "seated"}]),
        )
        .expect("valid topic");
        let (response, elapsed) = handle.join().expect("waiter thread does not panic");
        assert_eq!(response.outcome.result().unwrap()["reached"], true);
        assert!(elapsed < Duration::from_secs(2), "notify should wake the waiter promptly: {elapsed:?}");
    }

    #[test]
    fn receipt_count_starts_at_zero() {
        assert_eq!(state().receipt_count(), 0);
    }

    #[test]
    fn peer_authenticated_dispatch_overrides_spoofed_receipt_provenance() {
        let h = hub();
        let s = state();
        let request = Envelope::new(
            1u64,
            METHOD_WAIT_PANE,
            json!({
                "pane_id": "pane-missing",
                "until": "working",
                "timeout_ms": 0,
                "actor": "spoofed-admin",
                "ts": "2001-01-01T00:00:00Z"
            }),
        )
        .expect("valid envelope");
        let response = super::dispatch_peer_authenticated(
            &h,
            &s,
            request,
            "uds:uid=1000:pid=4242",
            None,
        );
        assert!(response.is_success());
        assert_eq!(s.latest_receipt_actor().as_deref(), Some("uds:uid=1000:pid=4242"));
        let trusted_ts = s.latest_receipt_timestamp().expect("receipt timestamp");
        assert_ne!(trusted_ts, "2001-01-01T00:00:00Z");
        assert!(ll_core::validate_timestamp(&trusted_ts).is_ok());
    }

    #[test]
    fn receipt_count_grows_after_a_wait_pane_timeout() {
        let h = hub();
        let s = state();
        let _ = call(
            &h,
            &s,
            METHOD_WAIT_PANE,
            json!({"pane_id": "pane-x", "until": "seated", "timeout_ms": 10, "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert_eq!(s.receipt_count(), 1);
    }

    #[test]
    fn wait_pane_refuses_a_timeout_above_the_server_bound_without_blocking() {
        let started = std::time::Instant::now();
        let response = call(
            &hub(),
            &state(),
            METHOD_WAIT_PANE,
            json!({
                "pane_id": "pane-x",
                "until": "working",
                "timeout_ms": super::MAX_SERVER_WAIT_MS + 1,
                "actor": "tester",
                "ts": "2026-07-10T00:00:00Z"
            }),
        );
        assert!(response.is_failure());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    // ---- wait.pane ----------------------------------------------------------

    #[test]
    fn wait_pane_reaches_immediately_when_the_state_already_matches() {
        let h = hub();
        let s = state();
        h.publish("lattice://fleet/seats", FrameState::Live, json!([{"pane_id": "pane-1", "state": "working"}]))
            .expect("valid topic");
        let response = call(
            &h,
            &s,
            METHOD_WAIT_PANE,
            json!({"pane_id": "pane-1", "until": "working", "timeout_ms": 5_000, "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert!(response.is_success());
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["reached"], true);
        assert_eq!(result["timed_out"], false);
        assert!(result["receipt_id"].as_str().unwrap().starts_with("wait-"));
    }

    #[test]
    fn wait_pane_times_out_when_the_state_never_matches() {
        let response = call(
            &hub(),
            &state(),
            METHOD_WAIT_PANE,
            json!({"pane_id": "pane-ghost", "until": "working", "timeout_ms": 15, "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert!(response.is_success());
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["reached"], false);
        assert_eq!(result["timed_out"], true);
    }

    #[test]
    fn wait_pane_rejects_a_blank_actor() {
        let response = call(
            &hub(),
            &state(),
            METHOD_WAIT_PANE,
            json!({"pane_id": "pane-1", "until": "working", "timeout_ms": 10, "actor": "  ", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn wait_pane_rejects_an_invalid_ts() {
        let response = call(
            &hub(),
            &state(),
            METHOD_WAIT_PANE,
            json!({"pane_id": "pane-1", "until": "working", "timeout_ms": 10, "actor": "tester", "ts": "not-a-timestamp"}),
        );
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn wait_pane_rejects_missing_required_fields() {
        let response = call(&hub(), &state(), METHOD_WAIT_PANE, json!({"pane_id": "pane-1"}));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    // ---- wait.output ----------------------------------------------------------

    #[test]
    fn wait_output_reaches_immediately_when_the_output_contains_the_substring() {
        let h = hub();
        let s = state();
        h.publish(
            "lattice://fleet/outputs_digest",
            FrameState::Live,
            json!([{"pane_id": "pane-2", "line": "build finished successfully"}]),
        )
        .expect("valid topic");
        let response = call(
            &h,
            &s,
            METHOD_WAIT_OUTPUT,
            json!({"pane_id": "pane-2", "contains": "finished", "timeout_ms": 5_000, "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert!(response.is_success());
        assert_eq!(response.outcome.result().unwrap()["reached"], true);
    }

    #[test]
    fn wait_output_times_out_when_the_substring_never_appears() {
        let response = call(
            &hub(),
            &state(),
            METHOD_WAIT_OUTPUT,
            json!({"pane_id": "pane-ghost", "contains": "finished", "timeout_ms": 15, "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["reached"], false);
        assert_eq!(result["timed_out"], true);
        assert!(result["receipt_id"].as_str().unwrap().starts_with("wait-"));
    }

    #[test]
    fn wait_output_mints_a_receipt_visible_via_receipt_count() {
        let h = hub();
        let s = state();
        let _ = call(
            &h,
            &s,
            METHOD_WAIT_OUTPUT,
            json!({"pane_id": "pane-3", "contains": "x", "timeout_ms": 10, "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert_eq!(s.receipt_count(), 1);
    }

    // ---- readback.subscribe / readback.dump ------------------------------

    #[test]
    fn readback_subscribe_accepts_a_known_topic() {
        let response = call(
            &hub(),
            &state(),
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-1", "topic": "lattice://spine"}),
        );
        assert!(response.is_success());
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["subscribed"], true);
        assert_eq!(result["capture_id"], "cap-1");
    }

    #[test]
    fn readback_subscribe_rejects_an_unknown_topic() {
        let response = call(
            &hub(),
            &state(),
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-1", "topic": "lattice://bogus"}),
        );
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn readback_subscribe_rejects_a_reserved_topic() {
        let response = call(
            &hub(),
            &state(),
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-1", "topic": "lattice://reception"}),
        );
        assert!(response.is_failure());
    }

    #[test]
    fn readback_dump_rejects_an_unknown_capture() {
        let response = call(
            &hub(),
            &state(),
            METHOD_READBACK_DUMP,
            json!({"capture_id": "cap-ghost", "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 8);
    }

    #[test]
    fn readback_dump_rejects_an_invalid_ts() {
        let h = hub();
        let s = state();
        let _ = call(&h, &s, METHOD_READBACK_SUBSCRIBE, json!({"capture_id": "cap-1", "topic": "lattice://spine"}));
        let response = call(
            &h,
            &s,
            METHOD_READBACK_DUMP,
            json!({"capture_id": "cap-1", "actor": "tester", "ts": "not-a-timestamp"}),
        );
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn readback_subscribe_then_publish_via_dispatch_run_then_dump_round_trips() {
        // dispatch.run publishes onto the shared DISPATCH_QUEUE_TOPIC via
        // `ApiState::publish_and_notify` -- proving the wiring end-to-end:
        // a capture subscribed to that same topic sees the frame without
        // ever polling the hub itself.
        let h = hub();
        let s = state();
        let _ = call(
            &h,
            &s,
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-dispatch", "topic": "lattice://command/dispatch_queue"}),
        );
        let _ = call(&h, &s, METHOD_DISPATCH_RUN, json!({"target": "bay:command", "task": "gate"}));
        let response = call(
            &h,
            &s,
            METHOD_READBACK_DUMP,
            json!({"capture_id": "cap-dispatch", "actor": "tester", "ts": "2026-07-06T00:00:00Z"}),
        );
        assert!(response.is_success());
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["frames"].as_array().unwrap().len(), 1);
        assert_eq!(result["frames"][0]["payload"]["target"], "bay:command");
        assert!(result["receipt_id"].as_str().unwrap().starts_with("readback-"));
    }

    #[test]
    fn readback_dump_malformed_params_returns_invalid_params() {
        let response = call(&hub(), &state(), METHOD_READBACK_DUMP, json!({"nonsense": true}));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn readback_subscribe_malformed_params_returns_invalid_params() {
        let response = call(&hub(), &state(), METHOD_READBACK_SUBSCRIBE, json!({"nonsense": true}));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    // ---- status.substrate (P5/T5.5) ------------------------------------------

    #[test]
    fn status_substrate_succeeds_with_no_params() {
        let response = call(&hub(), &state(), super::METHOD_STATUS_SUBSTRATE, json!(null));
        assert!(response.is_success());
    }

    #[test]
    fn status_substrate_result_carries_services_and_substrates_sections() {
        let response = call(&hub(), &state(), super::METHOD_STATUS_SUBSTRATE, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert!(result.get("services").is_some());
        assert!(result.get("substrates").is_some());
    }

    #[test]
    fn status_substrate_ignores_any_supplied_params_and_still_succeeds() {
        let response = call(&hub(), &state(), super::METHOD_STATUS_SUBSTRATE, json!({"whatever": true}));
        assert!(response.is_success());
    }

    #[test]
    fn status_substrate_services_known_false_before_any_fleet_vitals_publish() {
        let response = call(&hub(), &state(), super::METHOD_STATUS_SUBSTRATE, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["services"]["known"], false);
    }

    #[test]
    fn status_substrate_services_known_true_after_a_fleet_vitals_publish() {
        let h = hub();
        let s = state();
        h.publish(
            "lattice://command/fleet_vitals",
            crate::topics::FrameState::Live,
            json!({"services": [{"service": "wfe2", "state": "healthy", "message": null, "latency_ms": 4}]}),
        )
        .expect("valid topic");
        let response = call(&h, &s, super::METHOD_STATUS_SUBSTRATE, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["services"]["known"], true);
    }

    #[test]
    fn status_substrate_default_state_reports_absent_loom_registry_surfaces() {
        // A fresh ApiState defaults its loom_registry_root to ".." and its
        // repo_root to "." (ApiState::new); whatever those resolve to in the
        // test process's own cwd, the result must never fabricate
        // "present" for a surface it never actually confirmed.
        let response = call(&hub(), &state(), super::METHOD_STATUS_SUBSTRATE, json!(null));
        let result = response.outcome.result().unwrap().clone();
        let state = result["substrates"]["loom_registry"]["tierwright_kernel"]["state"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(state, "healthy");
    }

    #[test]
    fn status_substrate_is_reachable_via_the_generic_dispatch_table_by_literal_method_string() {
        // status.substrate is not one of ll-protocol's own METHOD_* consts
        // (this crate's file lease does not include ll-protocol); this test
        // pins that the literal wire string still routes correctly.
        let response = call(&hub(), &state(), "status.substrate", json!(null));
        assert!(response.is_success());
    }

    #[test]
    fn unknown_status_method_still_falls_through_to_method_not_found() {
        let response = call(&hub(), &state(), "status.bogus", json!(null));
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_METHOD_NOT_FOUND)
        );
    }

    #[test]
    fn status_substrate_with_habitat_roots_overrides_the_defaults() {
        let dir = std::env::temp_dir().join(format!("ll-daemon-api-status-substrate-roots-{}", std::process::id()));
        let crate_dir = dir.join("crates").join("ll-just");
        std::fs::create_dir_all(&crate_dir).expect("create crate dir");
        std::fs::write(crate_dir.join("Cargo.toml"), "[package]\n").expect("write Cargo.toml");
        let s = ApiState::new().with_habitat_roots(dir.clone(), dir.join("no-such-loom-parent"));
        let response = call(&hub(), &s, super::METHOD_STATUS_SUBSTRATE, json!(null));
        let result = response.outcome.result().unwrap().clone();
        assert_eq!(result["substrates"]["ll_just"]["state"], "present");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── OBS Wave 3: dispatch_observed equivalence (SPEC §17.3, OBS-P2-002) ─
    fn observed_taps() -> (ll_observe::P2Taps, ll_observe::BusReceiver, std::sync::Arc<ll_observe::ObservationHub>) {
        let (tx, rx) = ll_observe::ObservationBus::bounded(64);
        let obs_hub = ll_observe::ObservationHub::enabled(tx);
        let taps = ll_observe::P2Taps::new(&obs_hub).expect("static component names");
        (taps, rx, obs_hub)
    }

    fn envelope(method: &str) -> Envelope {
        Envelope::new("obs-eq-1", method, json!(null)).expect("valid test envelope")
    }

    #[test]
    fn observed_dispatch_none_taps_is_plain_dispatch() {
        let h = hub();
        let s = state();
        let plain = super::dispatch(&h, &s, envelope(METHOD_LOOM_LIST));
        let wrapped = super::dispatch_observed(&h, &s, envelope(METHOD_LOOM_LIST), None);
        assert_eq!(plain, wrapped);
    }

    #[test]
    fn observed_dispatch_returns_identical_response_and_emits_one_record() {
        let h = hub();
        let s = state();
        let (taps, rx, _obs) = observed_taps();
        let plain = super::dispatch(&h, &s, envelope(METHOD_LOOM_LIST));
        let wrapped = super::dispatch_observed(&h, &s, envelope(METHOD_LOOM_LIST), Some(&taps));
        assert_eq!(plain, wrapped, "response identical observer off/on");
        let records = rx.drain(10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation.as_str(), METHOD_LOOM_LIST);
        assert_eq!(records[0].outcome, ll_observe::Outcome::Ok);
        match records[0].fields[0].1 {
            ll_observe::ObservationField::DurationNanos(n) => assert!(n > 0),
            ref other => panic!("expected duration, got {other:?}"),
        }
    }

    #[test]
    fn observed_unknown_method_buckets_to_unknown_and_error_outcome() {
        let h = hub();
        let s = state();
        let (taps, rx, _obs) = observed_taps();
        let response =
            super::dispatch_observed(&h, &s, envelope("agent.hijack"), Some(&taps));
        assert!(
            matches!(response.outcome, ll_protocol::ResponseOutcome::Failure { .. }),
            "unknown method still refuses on the wire"
        );
        let records = rx.drain(10);
        assert_eq!(records[0].operation.as_str(), "unknown", "hostile method never enters telemetry");
        assert_eq!(records[0].outcome, ll_observe::Outcome::Error);
    }

    #[test]
    fn observed_unwired_receipt_method_records_error_under_its_registry_name() {
        let h = hub();
        let s = state();
        let (taps, rx, _obs) = observed_taps();
        let response =
            super::dispatch_observed(&h, &s, envelope(METHOD_RECEIPT_LIST), Some(&taps));
        assert!(matches!(response.outcome, ll_protocol::ResponseOutcome::Failure { .. }));
        let records = rx.drain(10);
        assert_eq!(
            records[0].operation.as_str(),
            METHOD_RECEIPT_LIST,
            "wire-declared-but-unwired methods stay honestly visible under their own name (OBS-P2-003)"
        );
    }

    #[test]
    fn observed_status_substrate_buckets_under_its_own_name_not_unknown() {
        // LLBUG-022: `status.substrate` is a genuine, dispatchable daemon
        // method (handled in `dispatch`) but lives in THIS crate, not
        // `ll_protocol`'s wire registry, so `is_known_method` alone bucketed
        // every successful call to `"unknown"` — diluting the hostile/unknown
        // bucket with a legitimate operation. It must record under its own
        // name and succeed.
        let h = hub();
        let s = state();
        let (taps, rx, _obs) = observed_taps();
        let response = super::dispatch_observed(&h, &s, envelope(super::METHOD_STATUS_SUBSTRATE), Some(&taps));
        assert!(
            matches!(response.outcome, ll_protocol::ResponseOutcome::Success { .. }),
            "status.substrate dispatches successfully"
        );
        let records = rx.drain(10);
        assert_eq!(
            records[0].operation.as_str(),
            super::METHOD_STATUS_SUBSTRATE,
            "a real daemon method must bucket under its own name, never the hostile-string 'unknown' bucket"
        );
        assert_eq!(records[0].outcome, ll_observe::Outcome::Ok);
    }

    #[test]
    fn observed_full_method_matrix_emits_one_record_per_method() {
        let h = hub();
        let s = state();
        let (taps, rx, _obs) = observed_taps();
        for method in ll_protocol::ALL_METHODS {
            let _ = super::dispatch_observed(&h, &s, envelope(method), Some(&taps));
        }
        let records = rx.drain(64);
        assert_eq!(records.len(), ll_protocol::ALL_METHODS.len(), "19 methods, 19 records");
        for r in &records {
            assert_ne!(r.operation.as_str(), "unknown", "every registry method keeps its name");
        }
    }
}
