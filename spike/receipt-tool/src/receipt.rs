//! Spike capability-receipt types + hash-chain minting/validation logic.
//!
//! These types are a **throwaway extension** of the vendored base schema
//! `schemas/fable-receipt.schema.json` (`fable.receipt.v1`): every
//! `fable.receipt.v1` required field is present, plus a `spike` extension
//! object carrying the [`Capability`] under proof and the
//! pre-authorized-downgrade bookkeeping that `gates/gate-map.toml`'s
//! `GATE-LL-SPIKE` row requires ("4 capability receipts minted (PASS or
//! DOWNGRADE-AUTHORIZED)"). This is NOT the canonical `lattice.receipt.v1`
//! implementation — that lands with `ll-core` at T0.3/T0.9 (a different
//! fiber, a different crate); cross-fiber contracts law (`DESIGN_P0.md` §4)
//! is honored by keeping this module self-contained rather than reaching
//! across the DAG for not-yet-landed types.

use crate::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The literal `schema` discriminator required by the vendored base schema.
pub const SCHEMA_ID: &str = "fable.receipt.v1";

/// The gate id every spike receipt's `spike.gate` field must carry.
pub const GATE_ID: &str = "GATE-LL-SPIKE";

/// Sentinel `hash_prev` value for the first receipt in a chain (there is no
/// prior receipt to link to).
pub const GENESIS_HASH_PREV: &str = "GENESIS";

/// The four substrate capabilities T0.7 proves (`DESIGN_P0.md` §3 T0.7 row;
/// `gates/gate-map.toml` `GATE-LL-SPIKE.live_criteria`).
///
/// Serialized in kebab-case, e.g. [`Capability::AMouse`] -> `"a-mouse"` —
/// tests in this module pin the exact serialized ids, since the burn-in
/// script and the receipt filenames it writes key off these strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    /// (a) Mouse event subscribe/log.
    AMouse,
    /// (b) plugin-driven focus/tab-switch.
    BFocusTabSwitch,
    /// (c) plugin -> daemon command channel via `run_command`.
    CDaemonChannel,
    /// (d) tab-bar badge injection.
    DTabBarBadge,
}

impl Capability {
    /// All four capabilities, in the canonical (a, b, c, d) proof order.
    #[must_use]
    pub const fn all() -> [Capability; 4] {
        [
            Capability::AMouse,
            Capability::BFocusTabSwitch,
            Capability::CDaemonChannel,
            Capability::DTabBarBadge,
        ]
    }

    /// The kebab-case id used in filenames and CLI arguments.
    ///
    /// # Errors
    ///
    /// Returns an error if the internal serialization of a fixed, always
    /// well-formed enum somehow fails (structurally unreachable, but the
    /// signature stays fallible so callers never need to special-case a
    /// serializer failure differently for this type than any other).
    pub fn id(self) -> Result<String, ReceiptError> {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or(ReceiptError::CapabilitySerialize)
    }

    /// Parses a kebab-case capability id (e.g. `"a-mouse"`) back into a
    /// [`Capability`].
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptError::UnknownCapability`] if `id` is not one of the
    /// four recognized capability ids.
    pub fn from_id(id: &str) -> Result<Capability, ReceiptError> {
        serde_json::from_value(serde_json::Value::String(id.to_string()))
            .map_err(|_| ReceiptError::UnknownCapability(id.to_string()))
    }
}

/// Verdict values from the vendored `fable.receipt.v1` base schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The capability was proven live.
    Pass,
    /// The capability failed and no downgrade was authorized (gate-failing).
    Fail,
    /// The capability partially worked (treated like `Fail` unless a
    /// downgrade is separately authorized).
    Partial,
    /// The capability probe was not attempted.
    Skipped,
    /// The capability was structurally refused/unavailable in this
    /// environment.
    Blocked,
}

impl Verdict {
    /// True for the single verdict that represents unqualified success.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(self, Verdict::Pass)
    }
}

/// Permission class values from the vendored `fable.receipt.v1` base schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionClass {
    /// Observation only (e.g. subscribing to an event stream).
    Read,
    /// A write confined to the local host/session (e.g. renaming a tab).
    LocalWrite,
    /// Spawning or controlling a local process (e.g. `run_command`).
    ProcessControl,
    /// A write that escapes the local host/session.
    ExternalWrite,
    /// Gated behind an armed campaign key.
    Armed,
    /// Gated behind the (excluded, post-MVP) evolution-apply path.
    EvolutionApply,
}

/// One piece of supporting evidence for a receipt (schema: `kind`, `value`,
/// optional `hash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// The evidence category (e.g. `"run_command_result"`, `"tab_update"`).
    pub kind: String,
    /// The evidence payload, as an opaque string (JSON-encoded where richer
    /// structure is needed).
    pub value: String,
    /// An optional content hash of `value` (useful when `value` is itself a
    /// pointer to a larger artifact rather than the artifact itself).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

impl Evidence {
    /// Builds a new evidence entry with no content hash.
    #[must_use]
    pub fn new(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Evidence {
            kind: kind.into(),
            value: value.into(),
            hash: None,
        }
    }

    /// Builds a new evidence entry with an explicit content hash.
    #[must_use]
    pub fn with_hash(kind: impl Into<String>, value: impl Into<String>, hash: impl Into<String>) -> Self {
        Evidence {
            kind: kind.into(),
            value: value.into(),
            hash: Some(hash.into()),
        }
    }
}

/// The `spike` extension object carried by every [`SpikeReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpikeExt {
    /// The capability this receipt proves (or records a downgrade for).
    pub capability: Capability,
    /// Always [`GATE_ID`] — kept as a field (rather than a hard-coded
    /// constant on the wire) so a validator can catch cross-gate copy-paste.
    pub gate: String,
    /// Whether a failed/blocked/skipped capability was pre-authorized to
    /// downgrade to a keyboard-only path (R-6).
    pub downgrade_authorized: bool,
    /// Why the downgrade was necessary (required when `downgrade_authorized`
    /// is `true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downgrade_reason: Option<String>,
    /// The keyboard-only alternative that replaces the failed capability
    /// (required when `downgrade_authorized` is `true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyboard_fallback: Option<String>,
}

/// A single capability-proof receipt, shaped as a `fable.receipt.v1`
/// extension (see module docs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpikeReceipt {
    /// Must equal [`SCHEMA_ID`].
    pub schema: String,
    /// A unique receipt id.
    pub id: String,
    /// An RFC-3339-shaped timestamp string.
    pub ts: String,
    /// The actor that minted this receipt (e.g. `"scripts/spike-capabilities.sh"`).
    pub actor: String,
    /// A short human-readable description of what was attempted.
    pub action: String,
    /// The permission class this action falls under.
    pub permission_class: PermissionClass,
    /// The outcome of the attempt.
    pub verdict: Verdict,
    /// Supporting evidence entries. MUST be non-empty when `verdict` is
    /// [`Verdict::Pass`].
    pub evidence: Vec<Evidence>,
    /// Free-form cross-references (receipt ids, WFE row ids, etc.).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub links: Vec<String>,
    /// The [`SpikeReceipt::hash_self`] of the previous receipt in the chain,
    /// or [`GENESIS_HASH_PREV`] for the first receipt. `None` before the
    /// chain has been minted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_prev: Option<String>,
    /// The SHA-256 hex digest of this receipt (every field except this one).
    /// `None` before the chain has been minted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_self: Option<String>,
    /// The spike-specific extension object.
    pub spike: SpikeExt,
}

impl SpikeReceipt {
    /// Builds a receipt for a genuinely successful capability proof.
    #[must_use]
    pub fn pass(
        id: impl Into<String>,
        ts: impl Into<String>,
        actor: impl Into<String>,
        action: impl Into<String>,
        permission_class: PermissionClass,
        capability: Capability,
        evidence: Vec<Evidence>,
    ) -> Self {
        SpikeReceipt {
            schema: SCHEMA_ID.to_string(),
            id: id.into(),
            ts: ts.into(),
            actor: actor.into(),
            action: action.into(),
            permission_class,
            verdict: Verdict::Pass,
            evidence,
            links: Vec::new(),
            hash_prev: None,
            hash_self: None,
            spike: SpikeExt {
                capability,
                gate: GATE_ID.to_string(),
                downgrade_authorized: false,
                downgrade_reason: None,
                keyboard_fallback: None,
            },
        }
    }

    /// Builds a receipt for a capability that failed but carries a
    /// pre-authorized keyboard-only downgrade (R-6) — this still satisfies
    /// `GATE-LL-SPIKE`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn downgrade(
        id: impl Into<String>,
        ts: impl Into<String>,
        actor: impl Into<String>,
        action: impl Into<String>,
        permission_class: PermissionClass,
        capability: Capability,
        verdict: Verdict,
        evidence: Vec<Evidence>,
        downgrade_reason: impl Into<String>,
        keyboard_fallback: impl Into<String>,
    ) -> Self {
        SpikeReceipt {
            schema: SCHEMA_ID.to_string(),
            id: id.into(),
            ts: ts.into(),
            actor: actor.into(),
            action: action.into(),
            permission_class,
            verdict,
            evidence,
            links: Vec::new(),
            hash_prev: None,
            hash_self: None,
            spike: SpikeExt {
                capability,
                gate: GATE_ID.to_string(),
                downgrade_authorized: true,
                downgrade_reason: Some(downgrade_reason.into()),
                keyboard_fallback: Some(keyboard_fallback.into()),
            },
        }
    }

    /// Serializes the receipt EXCLUDING `hash_self`, for hashing purposes.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptError::Serialize`] if serialization fails (only
    /// possible for pathological non-UTF8 strings the JSON serializer
    /// rejects, which this struct never constructs).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ReceiptError> {
        let mut clone = self.clone();
        clone.hash_self = None;
        serde_json::to_vec(&clone).map_err(|e| ReceiptError::Serialize(e.to_string()))
    }
}

/// Errors raised while minting, hashing, or validating spike receipts.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    /// `schema` did not equal [`SCHEMA_ID`].
    #[error("schema mismatch: expected `{SCHEMA_ID}`, got `{0}`")]
    SchemaMismatch(String),
    /// `spike.gate` did not equal [`GATE_ID`].
    #[error("gate mismatch: expected `{GATE_ID}`, got `{0}`")]
    GateMismatch(String),
    /// `id` was empty.
    #[error("receipt id is empty")]
    EmptyId,
    /// `ts` was empty or not RFC-3339-shaped.
    #[error("timestamp `{0}` does not look like RFC-3339")]
    BadTimestamp(String),
    /// `actor` was empty.
    #[error("receipt actor is empty")]
    EmptyActor,
    /// `action` was empty.
    #[error("receipt action is empty")]
    EmptyAction,
    /// A `Pass` verdict carried no evidence.
    #[error("capability {0:?} verdict is Pass but evidence is empty")]
    PassWithoutEvidence(Capability),
    /// A non-`Pass` verdict was recorded without an authorized downgrade.
    #[error("capability {0:?} verdict {1:?} has no authorized downgrade — gate fails")]
    UnauthorizedFailure(Capability, Verdict),
    /// `downgrade_authorized` was true but the reason/fallback fields were
    /// missing or empty.
    #[error("capability {0:?} downgrade is authorized but reason/keyboard_fallback is missing")]
    IncompleteDowngrade(Capability),
    /// A `Pass` verdict also carried downgrade bookkeeping (contradictory).
    #[error("capability {0:?} verdict is Pass but downgrade_authorized is also true")]
    PassWithDowngrade(Capability),
    /// The chain contained the same capability more than once.
    #[error("capability {0:?} appears more than once in the chain")]
    DuplicateCapability(Capability),
    /// The chain was missing one of the four required capabilities.
    #[error("capability {0:?} is missing from the chain")]
    MissingCapability(Capability),
    /// `hash_prev` at chain position 0 was not [`GENESIS_HASH_PREV`].
    #[error("first receipt's hash_prev is `{0}`, expected `{GENESIS_HASH_PREV}`")]
    BadGenesisLink(String),
    /// `hash_prev` at position `index` did not equal the previous receipt's
    /// `hash_self`.
    #[error("receipt at index {index} has hash_prev `{found}`, expected `{expected}` (chain broken)")]
    BrokenLink {
        /// The chain position where the break was found.
        index: usize,
        /// The `hash_prev` actually stored at that position.
        found: String,
        /// The `hash_self` of the preceding receipt.
        expected: String,
    },
    /// `hash_self` did not match a fresh recomputation (tamper detected).
    #[error("receipt at index {index} hash_self does not match recomputed hash (tamper detected)")]
    TamperDetected {
        /// The chain position where tampering was detected.
        index: usize,
    },
    /// `hash_self` was absent (chain not yet minted).
    #[error("receipt at index {0} has no hash_self set — call chain_receipts first")]
    MissingHashSelf(usize),
    /// Serialization failed.
    #[error("serialize failure: {0}")]
    Serialize(String),
    /// A capability enum somehow failed to round-trip through JSON.
    #[error("internal capability serialization failure")]
    CapabilitySerialize,
    /// A capability id string did not match any known [`Capability`].
    #[error("unknown capability id `{0}`")]
    UnknownCapability(String),
}

/// A light RFC-3339-shaped check (no full calendar validation, no new
/// dependency): non-empty, contains a `T` date/time separator, and the part
/// AFTER `T` ends in either `Z` or a `+HH:MM`/`-HH:MM` offset.
///
/// The offset check is deliberately scoped to the substring after `T` —
/// checking the whole string for the last `+`/`-` would false-positive on
/// the date portion's own `-` separators (e.g. `2026-07-06T00:00:00`, which
/// has no zone at all, contains a `-` in `2026-07-06`).
#[must_use]
pub fn looks_like_rfc3339(ts: &str) -> bool {
    let Some((_, time_part)) = ts.split_once('T') else {
        return false;
    };
    if time_part.is_empty() {
        return false;
    }
    if time_part.ends_with('Z') {
        return true;
    }
    time_part
        .rsplit_once(['+', '-'])
        .is_some_and(|(_, offset)| offset.contains(':'))
}

/// Validates a single [`SpikeReceipt`] in isolation (no chain-linkage
/// checks — see [`validate_chain`] for those).
///
/// # Errors
///
/// Returns the first structural or gate-law defect found (schema id,
/// timestamp shape, empty fields, evidence-for-pass, or an unauthorized
/// failure/downgrade-bookkeeping inconsistency).
pub fn validate_receipt(receipt: &SpikeReceipt) -> Result<(), ReceiptError> {
    if receipt.schema != SCHEMA_ID {
        return Err(ReceiptError::SchemaMismatch(receipt.schema.clone()));
    }
    if receipt.spike.gate != GATE_ID {
        return Err(ReceiptError::GateMismatch(receipt.spike.gate.clone()));
    }
    if receipt.id.is_empty() {
        return Err(ReceiptError::EmptyId);
    }
    if !looks_like_rfc3339(&receipt.ts) {
        return Err(ReceiptError::BadTimestamp(receipt.ts.clone()));
    }
    if receipt.actor.is_empty() {
        return Err(ReceiptError::EmptyActor);
    }
    if receipt.action.is_empty() {
        return Err(ReceiptError::EmptyAction);
    }

    if receipt.verdict.is_pass() {
        if receipt.evidence.is_empty() {
            return Err(ReceiptError::PassWithoutEvidence(receipt.spike.capability));
        }
        if receipt.spike.downgrade_authorized {
            return Err(ReceiptError::PassWithDowngrade(receipt.spike.capability));
        }
        return Ok(());
    }

    if !receipt.spike.downgrade_authorized {
        return Err(ReceiptError::UnauthorizedFailure(
            receipt.spike.capability,
            receipt.verdict,
        ));
    }
    let reason_ok = receipt
        .spike
        .downgrade_reason
        .as_deref()
        .is_some_and(|s| !s.is_empty());
    let fallback_ok = receipt
        .spike
        .keyboard_fallback
        .as_deref()
        .is_some_and(|s| !s.is_empty());
    if !reason_ok || !fallback_ok {
        return Err(ReceiptError::IncompleteDowngrade(receipt.spike.capability));
    }
    Ok(())
}

/// Recomputes `hash_prev`/`hash_self` across `receipts` IN THE GIVEN ORDER,
/// mutating each element. The first element's `hash_prev` becomes
/// [`GENESIS_HASH_PREV`]; each subsequent element links to the previous
/// element's freshly computed `hash_self`.
///
/// # Errors
///
/// Returns [`ReceiptError::Serialize`] if any receipt fails to serialize
/// (see [`SpikeReceipt::canonical_bytes`]).
pub fn chain_receipts(receipts: &mut [SpikeReceipt]) -> Result<(), ReceiptError> {
    let mut prev_hash: Option<String> = None;
    for receipt in receipts.iter_mut() {
        receipt.hash_prev = Some(
            prev_hash
                .clone()
                .unwrap_or_else(|| GENESIS_HASH_PREV.to_string()),
        );
        receipt.hash_self = None;
        let bytes = receipt.canonical_bytes()?;
        let digest = sha256_hex(&bytes);
        receipt.hash_self = Some(digest.clone());
        prev_hash = Some(digest);
    }
    Ok(())
}

/// Validates a full spike chain: exactly-once coverage of all four
/// [`Capability`] variants (which — since there are exactly four possible
/// values — also pins the chain length to exactly 4 as an emergent
/// property, rather than as a separate redundant check), per-receipt
/// structural validity (see [`validate_receipt`]), correct `hash_prev`
/// linkage, and tamper-evident `hash_self` recomputation.
///
/// # Errors
///
/// Returns the first defect found, in the order: a missing capability (any
/// of the four with zero occurrences, checked in `a,b,c,d` order), a
/// duplicated capability (checked only once none are missing), per-receipt
/// validation failure, genesis-link mismatch, broken link, missing
/// `hash_self`, or tamper detection.
pub fn validate_chain(receipts: &[SpikeReceipt]) -> Result<(), ReceiptError> {
    let mut counts: [usize; 4] = [0; 4];
    for receipt in receipts {
        let idx = Capability::all()
            .iter()
            .position(|c| *c == receipt.spike.capability)
            .unwrap_or(0);
        counts[idx] += 1;
    }
    for (capability, count) in Capability::all().into_iter().zip(counts) {
        if count == 0 {
            return Err(ReceiptError::MissingCapability(capability));
        }
    }
    for (capability, count) in Capability::all().into_iter().zip(counts) {
        if count > 1 {
            return Err(ReceiptError::DuplicateCapability(capability));
        }
    }

    for receipt in receipts {
        validate_receipt(receipt)?;
    }

    let mut expected_prev = GENESIS_HASH_PREV.to_string();
    for (index, receipt) in receipts.iter().enumerate() {
        let hash_prev = receipt
            .hash_prev
            .clone()
            .ok_or(ReceiptError::MissingHashSelf(index))?;
        if index == 0 && hash_prev != GENESIS_HASH_PREV {
            return Err(ReceiptError::BadGenesisLink(hash_prev));
        }
        if hash_prev != expected_prev {
            return Err(ReceiptError::BrokenLink {
                index,
                found: hash_prev,
                expected: expected_prev,
            });
        }
        let stored_hash_self = receipt
            .hash_self
            .clone()
            .ok_or(ReceiptError::MissingHashSelf(index))?;
        let recomputed = sha256_hex(&receipt.canonical_bytes()?);
        if recomputed != stored_hash_self {
            return Err(ReceiptError::TamperDetected { index });
        }
        expected_prev = stored_hash_self;
    }

    Ok(())
}

/// A summary verdict for a chain that has already passed [`validate_chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    /// All four capabilities genuinely passed.
    AllPass,
    /// The gate passes, but `n` capabilities used an authorized downgrade.
    PassWithDowngrades(u8),
}

/// Validates the chain, then summarizes whether every capability genuinely
/// passed or some used an authorized downgrade.
///
/// # Errors
///
/// Propagates any [`ReceiptError`] from [`validate_chain`].
pub fn summarize_chain(receipts: &[SpikeReceipt]) -> Result<GateVerdict, ReceiptError> {
    validate_chain(receipts)?;
    let downgraded = receipts
        .iter()
        .filter(|r| r.spike.downgrade_authorized)
        .count();
    if downgraded == 0 {
        Ok(GateVerdict::AllPass)
    } else {
        Ok(GateVerdict::PassWithDowngrades(
            u8::try_from(downgraded).unwrap_or(u8::MAX),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        chain_receipts, looks_like_rfc3339, summarize_chain, validate_chain, validate_receipt,
        Capability, Evidence, GateVerdict, PermissionClass, ReceiptError, SpikeReceipt, Verdict,
        GATE_ID, GENESIS_HASH_PREV, SCHEMA_ID,
    };

    fn ts() -> &'static str {
        "2026-07-06T00:00:00Z"
    }

    fn pass_fixture(capability: Capability, actor: &str) -> SpikeReceipt {
        SpikeReceipt::pass(
            format!("spike-{actor}"),
            ts(),
            actor,
            "probe",
            PermissionClass::Read,
            capability,
            vec![Evidence::new("log", "ok")],
        )
    }

    fn downgrade_fixture(capability: Capability) -> SpikeReceipt {
        SpikeReceipt::downgrade(
            "spike-downgrade",
            ts(),
            "actor",
            "probe",
            PermissionClass::Read,
            capability,
            Verdict::Blocked,
            vec![Evidence::new("log", "blocked")],
            "terminal does not report mouse events",
            "arrow-key navigation",
        )
    }

    fn full_chain() -> Vec<SpikeReceipt> {
        vec![
            pass_fixture(Capability::AMouse, "a"),
            pass_fixture(Capability::BFocusTabSwitch, "b"),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::DTabBarBadge, "d"),
        ]
    }

    // ---- Capability id round-trip ----

    #[test]
    fn capability_a_mouse_id_is_kebab_case() {
        assert_eq!(Capability::AMouse.id().unwrap(), "a-mouse");
    }

    #[test]
    fn capability_b_id_is_kebab_case() {
        assert_eq!(Capability::BFocusTabSwitch.id().unwrap(), "b-focus-tab-switch");
    }

    #[test]
    fn capability_c_id_is_kebab_case() {
        assert_eq!(Capability::CDaemonChannel.id().unwrap(), "c-daemon-channel");
    }

    #[test]
    fn capability_d_id_is_kebab_case() {
        assert_eq!(Capability::DTabBarBadge.id().unwrap(), "d-tab-bar-badge");
    }

    #[test]
    fn capability_from_id_round_trips_all_four() {
        for capability in Capability::all() {
            let id = capability.id().unwrap();
            assert_eq!(Capability::from_id(&id).unwrap(), capability);
        }
    }

    #[test]
    fn capability_from_id_rejects_unknown() {
        assert_eq!(
            Capability::from_id("e-nonexistent"),
            Err(ReceiptError::UnknownCapability("e-nonexistent".to_string()))
        );
    }

    #[test]
    fn capability_all_has_four_entries_in_proof_order() {
        assert_eq!(
            Capability::all(),
            [
                Capability::AMouse,
                Capability::BFocusTabSwitch,
                Capability::CDaemonChannel,
                Capability::DTabBarBadge
            ]
        );
    }

    // ---- Timestamp shape ----

    #[test]
    fn rfc3339_zulu_is_accepted() {
        assert!(looks_like_rfc3339("2026-07-06T00:00:00Z"));
    }

    #[test]
    fn rfc3339_offset_is_accepted() {
        assert!(looks_like_rfc3339("2026-07-06T00:00:00+02:00"));
    }

    #[test]
    fn empty_timestamp_is_rejected() {
        assert!(!looks_like_rfc3339(""));
    }

    #[test]
    fn timestamp_without_t_is_rejected() {
        assert!(!looks_like_rfc3339("2026-07-06 00:00:00Z"));
    }

    #[test]
    fn timestamp_without_zone_is_rejected() {
        assert!(!looks_like_rfc3339("2026-07-06T00:00:00"));
    }

    // ---- Single-receipt validation ----

    #[test]
    fn valid_pass_receipt_validates() {
        assert!(validate_receipt(&pass_fixture(Capability::AMouse, "x")).is_ok());
    }

    #[test]
    fn valid_downgrade_receipt_validates() {
        assert!(validate_receipt(&downgrade_fixture(Capability::AMouse)).is_ok());
    }

    #[test]
    fn schema_mismatch_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.schema = "not.the.schema".to_string();
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::SchemaMismatch("not.the.schema".to_string()))
        );
    }

    #[test]
    fn gate_mismatch_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.spike.gate = "GATE-LL-0".to_string();
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::GateMismatch("GATE-LL-0".to_string()))
        );
    }

    #[test]
    fn empty_id_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.id = String::new();
        assert_eq!(validate_receipt(&r), Err(ReceiptError::EmptyId));
    }

    #[test]
    fn bad_timestamp_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.ts = "not-a-date".to_string();
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::BadTimestamp("not-a-date".to_string()))
        );
    }

    #[test]
    fn empty_actor_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.actor = String::new();
        assert_eq!(validate_receipt(&r), Err(ReceiptError::EmptyActor));
    }

    #[test]
    fn empty_action_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.action = String::new();
        assert_eq!(validate_receipt(&r), Err(ReceiptError::EmptyAction));
    }

    #[test]
    fn pass_without_evidence_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.evidence.clear();
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::PassWithoutEvidence(Capability::AMouse))
        );
    }

    #[test]
    fn pass_with_downgrade_flag_is_rejected() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.spike.downgrade_authorized = true;
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::PassWithDowngrade(Capability::AMouse))
        );
    }

    #[test]
    fn unauthorized_failure_is_rejected() {
        let r = SpikeReceipt {
            verdict: Verdict::Fail,
            ..pass_fixture(Capability::AMouse, "x")
        };
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::UnauthorizedFailure(Capability::AMouse, Verdict::Fail))
        );
    }

    #[test]
    fn downgrade_missing_reason_is_rejected() {
        let mut r = downgrade_fixture(Capability::AMouse);
        r.spike.downgrade_reason = None;
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::IncompleteDowngrade(Capability::AMouse))
        );
    }

    #[test]
    fn downgrade_missing_fallback_is_rejected() {
        let mut r = downgrade_fixture(Capability::AMouse);
        r.spike.keyboard_fallback = None;
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::IncompleteDowngrade(Capability::AMouse))
        );
    }

    #[test]
    fn downgrade_empty_reason_is_rejected() {
        let mut r = downgrade_fixture(Capability::AMouse);
        r.spike.downgrade_reason = Some(String::new());
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::IncompleteDowngrade(Capability::AMouse))
        );
    }

    #[test]
    fn skipped_verdict_needs_downgrade_too() {
        let r = SpikeReceipt {
            verdict: Verdict::Skipped,
            spike: super::SpikeExt {
                downgrade_authorized: false,
                ..downgrade_fixture(Capability::AMouse).spike
            },
            ..downgrade_fixture(Capability::AMouse)
        };
        assert_eq!(
            validate_receipt(&r),
            Err(ReceiptError::UnauthorizedFailure(Capability::AMouse, Verdict::Skipped))
        );
    }

    // ---- Chain minting + validation ----

    #[test]
    fn chain_receipts_sets_genesis_prev_on_first() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        assert_eq!(chain[0].hash_prev.as_deref(), Some(GENESIS_HASH_PREV));
    }

    #[test]
    fn chain_receipts_links_each_to_previous_hash_self() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        for i in 1..chain.len() {
            assert_eq!(chain[i].hash_prev, chain[i - 1].hash_self);
        }
    }

    #[test]
    fn chain_receipts_produces_distinct_hashes() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        let hashes: Vec<_> = chain.iter().filter_map(|r| r.hash_self.clone()).collect();
        let unique: std::collections::HashSet<_> = hashes.iter().collect();
        assert_eq!(hashes.len(), unique.len());
    }

    #[test]
    fn full_valid_chain_passes() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        assert!(validate_chain(&chain).is_ok());
    }

    #[test]
    fn chain_with_downgrade_still_passes() {
        let mut chain = vec![
            downgrade_fixture(Capability::AMouse),
            pass_fixture(Capability::BFocusTabSwitch, "b"),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::DTabBarBadge, "d"),
        ];
        chain_receipts(&mut chain).unwrap();
        assert!(validate_chain(&chain).is_ok());
    }

    #[test]
    fn chain_too_short_reports_missing_capability() {
        // 3 receipts, D missing entirely — no duplicate exists, so the
        // "missing" branch (not a length check) is what must fire.
        let mut chain = vec![
            pass_fixture(Capability::AMouse, "a"),
            pass_fixture(Capability::BFocusTabSwitch, "b"),
            pass_fixture(Capability::CDaemonChannel, "c"),
        ];
        chain_receipts(&mut chain).unwrap();
        assert_eq!(
            validate_chain(&chain),
            Err(ReceiptError::MissingCapability(Capability::DTabBarBadge))
        );
    }

    #[test]
    fn chain_missing_a_middle_capability_is_detected() {
        // B missing (A, C, D present) — proves the scan isn't just checking
        // the last slot.
        let mut chain = vec![
            pass_fixture(Capability::AMouse, "a"),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::DTabBarBadge, "d"),
        ];
        chain_receipts(&mut chain).unwrap();
        assert_eq!(
            validate_chain(&chain),
            Err(ReceiptError::MissingCapability(Capability::BFocusTabSwitch))
        );
    }

    #[test]
    fn chain_with_extra_receipt_reports_duplicate() {
        // 5 receipts, A duplicated, nothing missing — no missing branch can
        // fire here, so the "duplicate" branch is what must fire.
        let mut chain = full_chain();
        chain.push(pass_fixture(Capability::AMouse, "dup"));
        chain_receipts(&mut chain).unwrap();
        assert_eq!(
            validate_chain(&chain),
            Err(ReceiptError::DuplicateCapability(Capability::AMouse))
        );
    }

    #[test]
    fn chain_duplicate_capability_is_rejected() {
        let mut chain = vec![
            pass_fixture(Capability::AMouse, "a1"),
            pass_fixture(Capability::AMouse, "a2"),
            pass_fixture(Capability::BFocusTabSwitch, "b"),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::DTabBarBadge, "d"),
        ];
        chain_receipts(&mut chain).unwrap();
        assert_eq!(
            validate_chain(&chain),
            Err(ReceiptError::DuplicateCapability(Capability::AMouse))
        );
    }

    #[test]
    fn chain_tamper_on_evidence_is_detected() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        chain[1].evidence.push(Evidence::new("tamper", "injected"));
        assert_eq!(validate_chain(&chain), Err(ReceiptError::TamperDetected { index: 1 }));
    }

    #[test]
    fn chain_tamper_on_verdict_is_detected() {
        let mut chain = vec![
            downgrade_fixture(Capability::AMouse),
            pass_fixture(Capability::BFocusTabSwitch, "b"),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::DTabBarBadge, "d"),
        ];
        chain_receipts(&mut chain).unwrap();
        // Flip the verdict to a DIFFERENT non-pass verdict (Blocked ->
        // Skipped) without recomputing the hash. This stays structurally
        // self-consistent (still non-pass + downgrade_authorized + reason/
        // fallback all present, so `validate_receipt` alone would accept
        // it) — isolating this test to the hash-chain tamper-detection
        // layer specifically, rather than the structural-consistency layer
        // (see `pass_with_downgrade_flag_is_rejected` for that one).
        chain[0].verdict = Verdict::Skipped;
        assert_eq!(validate_chain(&chain), Err(ReceiptError::TamperDetected { index: 0 }));
    }

    #[test]
    fn chain_broken_link_is_detected() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        chain[2].hash_prev = Some("00000000".to_string());
        // Recompute nothing else: hash_self at index 2 no longer matches
        // recompute either (hash_prev participates in canonical_bytes), so
        // this manifests as tamper detection, not a distinct broken-link —
        // both are "chain integrity broken" and both must fail the gate.
        assert!(validate_chain(&chain).is_err());
    }

    #[test]
    fn chain_bad_genesis_link_is_detected() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        chain[0].hash_prev = Some("not-genesis".to_string());
        assert!(validate_chain(&chain).is_err());
    }

    #[test]
    fn chain_missing_hash_self_is_rejected() {
        let chain = full_chain(); // never chained — hash_prev/hash_self are None
        assert!(matches!(
            validate_chain(&chain),
            Err(ReceiptError::MissingHashSelf(0))
        ));
    }

    #[test]
    fn chain_order_independence_of_input_still_chains_correctly() {
        // Regardless of which capability comes first, chaining links
        // strictly by position, not by capability identity.
        let mut chain = vec![
            pass_fixture(Capability::DTabBarBadge, "d"),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::BFocusTabSwitch, "b"),
            pass_fixture(Capability::AMouse, "a"),
        ];
        chain_receipts(&mut chain).unwrap();
        assert!(validate_chain(&chain).is_ok());
    }

    // ---- Summary ----

    #[test]
    fn summarize_all_pass_chain() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        assert_eq!(summarize_chain(&chain).unwrap(), GateVerdict::AllPass);
    }

    #[test]
    fn summarize_one_downgrade() {
        let mut chain = vec![
            downgrade_fixture(Capability::AMouse),
            pass_fixture(Capability::BFocusTabSwitch, "b"),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::DTabBarBadge, "d"),
        ];
        chain_receipts(&mut chain).unwrap();
        assert_eq!(
            summarize_chain(&chain).unwrap(),
            GateVerdict::PassWithDowngrades(1)
        );
    }

    #[test]
    fn summarize_two_downgrades() {
        let mut chain = vec![
            downgrade_fixture(Capability::AMouse),
            downgrade_fixture(Capability::BFocusTabSwitch),
            pass_fixture(Capability::CDaemonChannel, "c"),
            pass_fixture(Capability::DTabBarBadge, "d"),
        ];
        chain_receipts(&mut chain).unwrap();
        assert_eq!(
            summarize_chain(&chain).unwrap(),
            GateVerdict::PassWithDowngrades(2)
        );
    }

    #[test]
    fn summarize_propagates_validation_error() {
        let mut chain = full_chain();
        chain.truncate(2);
        assert!(summarize_chain(&chain).is_err());
    }

    // ---- Serialization round-trip ----

    #[test]
    fn receipt_round_trips_through_json() {
        let mut chain = full_chain();
        chain_receipts(&mut chain).unwrap();
        let json = serde_json::to_string(&chain[0]).unwrap();
        let back: SpikeReceipt = serde_json::from_str(&json).unwrap();
        assert_eq!(back, chain[0]);
    }

    #[test]
    fn receipt_json_carries_schema_and_gate_constants() {
        let r = pass_fixture(Capability::AMouse, "x");
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(SCHEMA_ID));
        assert!(json.contains(GATE_ID));
    }

    #[test]
    fn evidence_with_hash_serializes_hash_field() {
        let e = Evidence::with_hash("log", "value", "deadbeef");
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("deadbeef"));
    }

    #[test]
    fn evidence_without_hash_omits_hash_field() {
        let e = Evidence::new("log", "value");
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("\"hash\""));
    }

    #[test]
    fn canonical_bytes_excludes_hash_self() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.hash_self = Some("should-not-appear".to_string());
        let bytes = r.canonical_bytes().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("should-not-appear"));
    }

    #[test]
    fn canonical_bytes_includes_hash_prev() {
        let mut r = pass_fixture(Capability::AMouse, "x");
        r.hash_prev = Some("prev-hash-marker".to_string());
        let bytes = r.canonical_bytes().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("prev-hash-marker"));
    }

    #[test]
    fn different_hash_prev_changes_hash_self() {
        let mut a = pass_fixture(Capability::AMouse, "x");
        let mut b = a.clone();
        a.hash_prev = Some(GENESIS_HASH_PREV.to_string());
        b.hash_prev = Some("something-else".to_string());
        let ha = super::sha256_hex(&a.canonical_bytes().unwrap());
        let hb = super::sha256_hex(&b.canonical_bytes().unwrap());
        assert_ne!(ha, hb);
    }
}
