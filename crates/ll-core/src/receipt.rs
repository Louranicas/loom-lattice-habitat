//! `lattice.receipt.v1`: the receipt type at the heart of the lattice's
//! "no green without receipt" law. Extends the vendored `fable.receipt.v1`
//! base (`schema`/`id`/`ts`/`actor`/`action`/`permission_class`/`verdict`/
//! `evidence[]`/`links`/`hash_prev`/`hash_self`) with loom+bay identity
//! (`bay_id`/`loom_id`/`seat_id`) and a `compacted` cold-storage marker used
//! by Merkle-checkpoint rotation ([`crate::chain`]). See
//! `schemas/lattice-receipt.schema.json` for the wire-level schema.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::evidence::Evidence;
use crate::hashutil::sha256_hex;
use crate::ids::{BayId, LoomId, ReceiptId, SeatId};
use crate::permission::PermissionClass;
use crate::timestamp::validate_timestamp;
use crate::verdict::Verdict;

/// The `schema` constant every `lattice.receipt.v1` receipt carries.
pub const LATTICE_RECEIPT_SCHEMA: &str = "lattice.receipt.v1";

// serde's `skip_serializing_if` contract always calls the named function
// with `&FieldType`, so this must take `&bool` even though `bool` is
// trivially `Copy` — the reference is dictated by serde's derive macro, not
// a style choice this crate can avoid.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// A `lattice.receipt.v1` hash-chain entry.
///
/// See the module docs for the extension fields over the vendored
/// `fable.receipt.v1` base. Every side effect in the lattice mints one of
/// these; [`crate::chain::ReceiptChain`] links them into an append-only,
/// tamper-evident chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatticeReceipt {
    /// Always [`LATTICE_RECEIPT_SCHEMA`]; enforced by [`Self::validate`].
    pub schema: String,
    /// This receipt's unique identifier.
    pub id: ReceiptId,
    /// RFC 3339 UTC timestamp of when the receipted action occurred.
    pub ts: String,
    /// Who/what performed the receipted action.
    pub actor: String,
    /// What action was performed (e.g. `"cargo test"`, `"seat.create"`).
    pub action: String,
    /// The permission class the action belongs to.
    pub permission_class: PermissionClass,
    /// The action's verdict.
    pub verdict: Verdict,
    /// Evidence backing the verdict.
    pub evidence: Vec<Evidence>,
    /// Related receipt/entity references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    /// The previous receipt's sealed `hash_self` (or
    /// [`crate::genesis_hash`] for the first receipt in a chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_prev: Option<String>,
    /// This receipt's sealed hash, computed over its own canonical bytes
    /// (excluding this field) by [`crate::chain::ReceiptChain::append`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_self: Option<String>,
    /// The Loom Bay this receipt fired in, if any (`lattice.receipt.v1` bay
    /// extension).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bay_id: Option<BayId>,
    /// The Loom this receipt fired for, if any (`lattice.receipt.v1` loom
    /// extension).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loom_id: Option<LoomId>,
    /// The seat this receipt fired in, if any (`lattice.receipt.v1` loom
    /// extension).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_id: Option<SeatId>,
    /// `true` once this receipt's body has been redacted by cold-segment
    /// rotation ([`crate::chain::ReceiptChain::rotate_cold`]); its sealed
    /// `hash_self` remains authoritative and is never recomputed from the
    /// (now-tombstoned) content.
    #[serde(default, skip_serializing_if = "is_false")]
    pub compacted: bool,
}

impl LatticeReceipt {
    /// Builds a new, unsealed `lattice.receipt.v1` receipt (`hash_prev`/
    /// `hash_self` unset; seal it via
    /// [`crate::chain::ReceiptChain::append`]).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `ts`, `actor`, or `action` are empty, `ts` is
    /// not a well-formed RFC 3339 timestamp, or any evidence entry is
    /// missing `kind`/`value`.
    pub fn new(
        id: ReceiptId,
        ts: impl Into<String>,
        actor: impl Into<String>,
        action: impl Into<String>,
        permission_class: PermissionClass,
        verdict: Verdict,
        evidence: Vec<Evidence>,
    ) -> Result<Self, CoreError> {
        let ts = ts.into();
        let actor = actor.into();
        let action = action.into();
        validate_timestamp(&ts)?;
        if actor.trim().is_empty() {
            return Err(CoreError::MissingField { field: "actor" });
        }
        if action.trim().is_empty() {
            return Err(CoreError::MissingField { field: "action" });
        }
        validate_evidence(&evidence)?;
        Ok(Self {
            schema: LATTICE_RECEIPT_SCHEMA.to_string(),
            id,
            ts,
            actor,
            action,
            permission_class,
            verdict,
            evidence,
            links: Vec::new(),
            hash_prev: None,
            hash_self: None,
            bay_id: None,
            loom_id: None,
            seat_id: None,
            compacted: false,
        })
    }

    /// Attaches related-entity links, returning `self` for chaining.
    #[must_use]
    pub fn with_links(mut self, links: Vec<String>) -> Self {
        self.links = links;
        self
    }

    /// Attaches the Loom Bay this receipt fired in.
    #[must_use]
    pub fn with_bay_id(mut self, bay_id: BayId) -> Self {
        self.bay_id = Some(bay_id);
        self
    }

    /// Attaches the Loom this receipt fired for.
    #[must_use]
    pub fn with_loom_id(mut self, loom_id: LoomId) -> Self {
        self.loom_id = Some(loom_id);
        self
    }

    /// Attaches the seat this receipt fired in.
    #[must_use]
    pub fn with_seat_id(mut self, seat_id: SeatId) -> Self {
        self.seat_id = Some(seat_id);
        self
    }

    /// Validates this receipt's fields against the `lattice.receipt.v1`
    /// rules (a superset of the vendored `fable.receipt.v1` base schema's
    /// required-field/enum constraints).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::SchemaMismatch`] if `schema` is not
    /// [`LATTICE_RECEIPT_SCHEMA`], or the same field errors as [`Self::new`]
    /// if `ts`/`actor`/`action`/`evidence` are invalid.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema != LATTICE_RECEIPT_SCHEMA {
            return Err(CoreError::SchemaMismatch {
                expected: LATTICE_RECEIPT_SCHEMA,
                actual: self.schema.clone(),
            });
        }
        validate_timestamp(&self.ts)?;
        if self.actor.trim().is_empty() {
            return Err(CoreError::MissingField { field: "actor" });
        }
        if self.action.trim().is_empty() {
            return Err(CoreError::MissingField { field: "action" });
        }
        validate_evidence(&self.evidence)?;
        Ok(())
    }

    /// Returns the canonical JSON bytes this receipt hashes to, excluding
    /// `hash_self` (the field the hash itself becomes). Object keys
    /// serialize in alphabetical order (`serde_json`'s default
    /// `BTreeMap`-backed object), so the canonical form is independent of
    /// this struct's field declaration order.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::JsonSerialize`] if serialization fails (only
    /// possible for pathological inputs `serde_json` itself rejects).
    pub fn canonical_bytes_for_hash(&self) -> Result<Vec<u8>, CoreError> {
        let mut unsealed = self.clone();
        unsealed.hash_self = None;
        // Two-step conversion (struct -> Value -> bytes), not a direct
        // `to_vec(&unsealed)`: a derived `Serialize` impl writes struct
        // fields in DECLARATION order, but `serde_json::Value`'s `Map` is a
        // `BTreeMap` by default, so routing through `to_value` first forces
        // true alphabetical key order — the canonical form then stays
        // stable even if this struct's field declaration order is ever
        // refactored.
        let value = serde_json::to_value(&unsealed).map_err(|e| CoreError::JsonSerialize(e.to_string()))?;
        serde_json::to_vec(&value).map_err(|e| CoreError::JsonSerialize(e.to_string()))
    }

    /// Computes this receipt's `hash_self` (SHA-256 over
    /// [`Self::canonical_bytes_for_hash`]) without mutating `self`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::JsonSerialize`] under the same conditions as
    /// [`Self::canonical_bytes_for_hash`].
    pub fn compute_hash_self(&self) -> Result<String, CoreError> {
        Ok(sha256_hex(&self.canonical_bytes_for_hash()?))
    }

    /// Serializes this receipt to pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::JsonSerialize`] if serialization fails.
    pub fn to_json(&self) -> Result<String, CoreError> {
        serde_json::to_string_pretty(self).map_err(|e| CoreError::JsonSerialize(e.to_string()))
    }

    /// Parses a receipt from JSON and validates it — the pure-function core
    /// behind the future `lattice receipt validate <f>` CLI verb (`ll-cli`
    /// reads the file; this function does the parsing/validation with no
    /// IO of its own).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::JsonParse`] if `json` is not a well-formed
    /// `lattice.receipt.v1` document, or a [`Self::validate`] error if it
    /// parses but fails validation.
    pub fn from_json(json: &str) -> Result<Self, CoreError> {
        let receipt: Self = serde_json::from_str(json).map_err(|e| CoreError::JsonParse(e.to_string()))?;
        receipt.validate()?;
        Ok(receipt)
    }
}

fn validate_evidence(evidence: &[Evidence]) -> Result<(), CoreError> {
    for (index, e) in evidence.iter().enumerate() {
        if e.kind.trim().is_empty() {
            return Err(CoreError::InvalidEvidence { index, field: "kind" });
        }
        if e.value.trim().is_empty() {
            return Err(CoreError::InvalidEvidence { index, field: "value" });
        }
    }
    Ok(())
}

/// Parses a JSON array of `lattice.receipt.v1` receipts — the pure-function
/// core behind the future `lattice receipt verify --chain` CLI verb.
///
/// # Errors
///
/// Returns [`CoreError::JsonParse`] if `json` is not a well-formed JSON
/// array of receipts, or the first [`LatticeReceipt::validate`] failure
/// among its entries.
pub fn parse_chain_json(json: &str) -> Result<Vec<LatticeReceipt>, CoreError> {
    let receipts: Vec<LatticeReceipt> =
        serde_json::from_str(json).map_err(|e| CoreError::JsonParse(e.to_string()))?;
    for receipt in &receipts {
        receipt.validate()?;
    }
    Ok(receipts)
}

/// Serializes a chain of receipts to a pretty-printed JSON array.
///
/// # Errors
///
/// Returns [`CoreError::JsonSerialize`] if serialization fails.
pub fn to_chain_json(receipts: &[LatticeReceipt]) -> Result<String, CoreError> {
    serde_json::to_string_pretty(receipts).map_err(|e| CoreError::JsonSerialize(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{parse_chain_json, to_chain_json, LatticeReceipt, LATTICE_RECEIPT_SCHEMA};
    use crate::error::CoreError;
    use crate::evidence::Evidence;
    use crate::ids::{BayId, LoomId, ReceiptId, SeatId};
    use crate::permission::PermissionClass;
    use crate::verdict::Verdict;

    fn build(id: &str) -> LatticeReceipt {
        LatticeReceipt::new(
            ReceiptId::new(id).unwrap(),
            "2026-07-06T04:44:00Z",
            "tester",
            "test.action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![Evidence::new("kind", "value")],
        )
        .unwrap()
    }

    #[test]
    fn new_sets_schema_constant_automatically() {
        let r = build("r-1");
        assert_eq!(r.schema, LATTICE_RECEIPT_SCHEMA);
    }

    #[test]
    fn new_leaves_hash_fields_unset() {
        let r = build("r-1");
        assert_eq!(r.hash_prev, None);
        assert_eq!(r.hash_self, None);
    }

    #[test]
    fn new_rejects_empty_actor() {
        let err = LatticeReceipt::new(
            ReceiptId::new("r-1").unwrap(),
            "2026-07-06T04:44:00Z",
            "",
            "action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![],
        )
        .expect_err("must fail");
        assert_eq!(err, CoreError::MissingField { field: "actor" });
    }

    #[test]
    fn new_rejects_blank_action() {
        let err = LatticeReceipt::new(
            ReceiptId::new("r-1").unwrap(),
            "2026-07-06T04:44:00Z",
            "actor",
            "   ",
            PermissionClass::Read,
            Verdict::Pass,
            vec![],
        )
        .expect_err("must fail");
        assert_eq!(err, CoreError::MissingField { field: "action" });
    }

    #[test]
    fn new_rejects_invalid_timestamp() {
        let err = LatticeReceipt::new(
            ReceiptId::new("r-1").unwrap(),
            "not-a-timestamp",
            "actor",
            "action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![],
        )
        .expect_err("must fail");
        assert!(matches!(err, CoreError::InvalidTimestamp(_)));
    }

    #[test]
    fn new_rejects_evidence_with_empty_kind() {
        let err = LatticeReceipt::new(
            ReceiptId::new("r-1").unwrap(),
            "2026-07-06T04:44:00Z",
            "actor",
            "action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![Evidence::new("", "value")],
        )
        .expect_err("must fail");
        assert_eq!(err, CoreError::InvalidEvidence { index: 0, field: "kind" });
    }

    #[test]
    fn new_rejects_evidence_with_empty_value_at_correct_index() {
        let err = LatticeReceipt::new(
            ReceiptId::new("r-1").unwrap(),
            "2026-07-06T04:44:00Z",
            "actor",
            "action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![Evidence::new("ok", "value"), Evidence::new("bad", "")],
        )
        .expect_err("must fail");
        assert_eq!(err, CoreError::InvalidEvidence { index: 1, field: "value" });
    }

    #[test]
    fn new_accepts_empty_evidence_array() {
        let r = LatticeReceipt::new(
            ReceiptId::new("r-1").unwrap(),
            "2026-07-06T04:44:00Z",
            "actor",
            "action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![],
        );
        assert!(r.is_ok());
    }

    #[test]
    fn with_bay_loom_seat_ids_are_set() {
        let r = build("r-1")
            .with_bay_id(BayId::new("bay-1").unwrap())
            .with_loom_id(LoomId::new("loom-1").unwrap())
            .with_seat_id(SeatId::new("seat-1").unwrap());
        assert_eq!(r.bay_id.unwrap().as_str(), "bay-1");
        assert_eq!(r.loom_id.unwrap().as_str(), "loom-1");
        assert_eq!(r.seat_id.unwrap().as_str(), "seat-1");
    }

    #[test]
    fn with_links_sets_links() {
        let r = build("r-1").with_links(vec!["receipt-0".to_string()]);
        assert_eq!(r.links, vec!["receipt-0".to_string()]);
    }

    #[test]
    fn validate_rejects_tampered_schema_constant() {
        let mut r = build("r-1");
        r.schema = "fable.receipt.v1".to_string();
        let err = r.validate().expect_err("must fail");
        assert_eq!(
            err,
            CoreError::SchemaMismatch {
                expected: LATTICE_RECEIPT_SCHEMA,
                actual: "fable.receipt.v1".to_string()
            }
        );
    }

    #[test]
    fn validate_passes_for_well_formed_receipt() {
        assert!(build("r-1").validate().is_ok());
    }

    #[test]
    fn canonical_bytes_exclude_hash_self_field() {
        let mut r = build("r-1");
        r.hash_self = Some("deadbeef".repeat(8));
        let bytes = r.canonical_bytes_for_hash().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("hash_self"));
    }

    #[test]
    fn canonical_bytes_are_order_independent_of_struct_declaration() {
        // serde_json's default Map is a BTreeMap, so keys serialize
        // alphabetically regardless of struct field order; assert the
        // first key in the canonical bytes is alphabetically first among
        // present fields ("action" precedes "actor" precedes "evidence").
        let r = build("r-1");
        let bytes = r.canonical_bytes_for_hash().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let action_pos = text.find("\"action\"").unwrap();
        let schema_pos = text.find("\"schema\"").unwrap();
        assert!(action_pos < schema_pos, "keys must serialize alphabetically");
    }

    #[test]
    fn compute_hash_self_is_deterministic() {
        let r = build("r-1");
        assert_eq!(r.compute_hash_self().unwrap(), r.compute_hash_self().unwrap());
    }

    #[test]
    fn compute_hash_self_changes_if_any_field_changes() {
        let r1 = build("r-1");
        let mut r2 = build("r-1");
        r2.actor = "different-actor".to_string();
        assert_ne!(r1.compute_hash_self().unwrap(), r2.compute_hash_self().unwrap());
    }

    #[test]
    fn compute_hash_self_is_independent_of_hash_prev_placeholder() {
        // hash_self is computed with hash_self cleared but hash_prev
        // intact; changing hash_prev therefore DOES change the resulting
        // hash_self (hash_prev is a committed input, not excluded).
        let mut r1 = build("r-1");
        let mut r2 = build("r-1");
        r1.hash_prev = Some("a".repeat(64));
        r2.hash_prev = Some("b".repeat(64));
        assert_ne!(r1.compute_hash_self().unwrap(), r2.compute_hash_self().unwrap());
    }

    #[test]
    fn to_json_then_from_json_roundtrips() {
        let r = build("r-1").with_bay_id(BayId::new("bay-1").unwrap());
        let json = r.to_json().unwrap();
        let back = LatticeReceipt::from_json(&json).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn from_json_rejects_malformed_json() {
        let err = LatticeReceipt::from_json("{not valid json").expect_err("must fail");
        assert!(matches!(err, CoreError::JsonParse(_)));
    }

    #[test]
    fn from_json_rejects_wrong_schema_constant() {
        let json = r#"{"schema":"other.v1","id":"r-1","ts":"2026-07-06T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[]}"#;
        let err = LatticeReceipt::from_json(json).expect_err("must fail");
        assert!(matches!(err, CoreError::SchemaMismatch { .. }));
    }

    #[test]
    fn from_json_rejects_unknown_permission_class() {
        let json = r#"{"schema":"lattice.receipt.v1","id":"r-1","ts":"2026-07-06T00:00:00Z","actor":"a","action":"b","permission_class":"not_a_class","verdict":"pass","evidence":[]}"#;
        assert!(LatticeReceipt::from_json(json).is_err());
    }

    #[test]
    fn links_and_optional_fields_omitted_when_default() {
        let r = build("r-1");
        let json = r.to_json().unwrap();
        assert!(!json.contains("\"links\""));
        assert!(!json.contains("\"hash_prev\""));
        assert!(!json.contains("\"hash_self\""));
        assert!(!json.contains("\"bay_id\""));
        assert!(!json.contains("\"compacted\""));
    }

    #[test]
    fn compacted_true_is_serialized_explicitly() {
        let mut r = build("r-1");
        r.compacted = true;
        let json = r.to_json().unwrap();
        assert!(json.contains("\"compacted\":true") || json.contains("\"compacted\": true"));
    }

    #[test]
    fn parse_chain_json_roundtrips_array() {
        let receipts = vec![build("r-1"), build("r-2")];
        let json = to_chain_json(&receipts).unwrap();
        let back = parse_chain_json(&json).unwrap();
        assert_eq!(back, receipts);
    }

    #[test]
    fn parse_chain_json_rejects_malformed_array() {
        assert!(parse_chain_json("not json").is_err());
    }

    #[test]
    fn parse_chain_json_rejects_entry_failing_validation() {
        let mut bad = build("r-1");
        bad.schema = "wrong".to_string();
        let json = format!("[{}]", bad.to_json().unwrap());
        assert!(parse_chain_json(&json).is_err());
    }

    #[test]
    fn extension_schema_declares_lattice_receipt_v1_and_matches_enums() {
        // Compile-time embedded (no runtime IO — ll-core stays IO-free),
        // this is a lightweight schema/Rust drift guard for the R-8 vendored
        // extension schema (schemas/lattice-receipt.schema.json).
        let raw = include_str!("../../../schemas/lattice-receipt.schema.json");
        let value: serde_json::Value = serde_json::from_str(raw).expect("schema is valid JSON");
        assert_eq!(value["title"], "lattice.receipt.v1");
        let required = value["required"]
            .as_array()
            .expect("required is an array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default())
            .collect::<Vec<_>>();
        for field in ["schema", "id", "ts", "actor", "action", "permission_class", "verdict", "evidence"] {
            assert!(required.contains(&field), "schema must require '{field}'");
        }
        let permission_values = value["properties"]["permission_class"]["enum"]
            .as_array()
            .expect("permission_class enum is an array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        for variant in [
            PermissionClass::Read,
            PermissionClass::LocalWrite,
            PermissionClass::ProcessControl,
            PermissionClass::ExternalWrite,
            PermissionClass::Armed,
            PermissionClass::EvolutionApply,
        ] {
            assert!(
                permission_values.contains(&variant.as_str().to_string()),
                "schema permission_class enum missing '{}': drift between Rust and schemas/lattice-receipt.schema.json",
                variant.as_str()
            );
        }
    }
}
