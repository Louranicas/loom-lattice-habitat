//! `LoomContract` v1 (T2.1) — the `ll-loom` Loom Engine's contract type.
//!
//! ## Provenance / extension rationale
//!
//! This module's wire shape extends the read-only vendored source
//! `/home/louranicas/claude-code-workspace/schemas/loom_contract.schema.json`
//! (`schema: "habitat.loom_contract.v1"`, `schema_version: "1.0.0"`) with
//! three fields the Loom Engine's P2 scope needs and the wider habitat
//! schema does not carry:
//!
//! - [`LoomContract::genome_hash`] — binds a contract to a specific genome
//!   content-hash (T2.2 genomes binding).
//! - [`LoomContract::envelope`] — the loom's own [`LoomEnvelope`] ceiling,
//!   structurally mirroring `ll_cli::bay::PermissionEnvelope`'s three-value
//!   `Read < LocalWrite < ProcessControl` ordering (same variant names, same
//!   declaration order, same wire strings) so a future bay seat-math pass
//!   can compare a loom's envelope against the bay seat it is bound into
//!   (`loom <= bay`) without `ll-loom` depending on `ll-cli` (the wrong
//!   direction for this crate's position in the dependency DAG).
//! - [`LoomContract::tools`] — the closed allow-list of tool identifiers
//!   this loom may invoke.
//!
//! The vendored source's `proof_strength_minimum` field is carried over
//! renamed to [`LoomContract::proof_floor`] (same five wire values); its
//! `capability_floor` and `mutable_surfaces` fields, and its `loom_id`/
//! `loom_type`/`campaign`/`owner` identity fields (folded here into
//! [`LoomIdentity`]), are preserved unchanged. Fields belonging to a
//! different corpus surface — `routing_depth`/`mission_tree_budget`/
//! `receipt_path`/`runbook_on_failure`/`memory_closure`/`leases_required`,
//! which describe the Loom Kernel/TIERWRIGHT mission-tree apparatus — sit
//! outside `ll-loom`'s P2 boundary (`specs/ARCHITECTURE_CRATES.md` §1-2:
//! "contracts, genomes binding, lifecycle FSM, stacks, scoring ledger, Loom
//! Test lint"; boundary "no pane/terminal code, no provider SDKs") and are
//! intentionally not part of this scoped extension.
//!
//! `schema_version` is bumped to [`LOOM_CONTRACT_SCHEMA_VERSION`] (`"1.1.0"`)
//! to record this additive, backward-compatible extension; the `schema` name
//! itself is unchanged (`"habitat.loom_contract.v1"`) because every field the
//! source schema requires that also falls in `ll-loom`'s scope is preserved.
//! See `schemas/loom-contract.schema.json` for the vendored wire-level
//! schema (a standalone document, not a `$ref`/`allOf` composition over the
//! read-only source — the same "standalone extension document" pattern
//! `ll-core`'s `lattice.receipt.v1` uses over the vendored `fable.receipt.v1`
//! base).
//!
//! ## Canonical serialization / content-hash stability
//!
//! [`LoomContract::content_hash`] MUST be stable across a
//! serialize→deserialize→serialize round trip. This module never hashes a
//! `serde_json::Value` built by direct struct passthrough (whose key order
//! would follow struct *declaration* order and could drift under an
//! innocuous future field reorder); instead [`LoomContract::to_canonical_json`]
//! routes through `serde_json::to_value` first, which forces `serde_json`'s
//! default `BTreeMap`-backed object representation — true alphabetical key
//! order — before re-serializing to bytes. This is the same two-step
//! struct→`Value`→bytes technique `ll_core::LatticeReceipt::canonical_bytes_for_hash`
//! uses for its own `hash_self`.

use std::collections::HashSet;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use ll_core::LoomId;

/// The vendored, extended `LoomContract` v1 JSON Schema
/// (`schemas/loom-contract.schema.json`), embedded at compile time so
/// `ll-loom` never needs runtime filesystem access to consult its own
/// contract schema (mirroring `ll-core`'s IO-free boundary law: the one
/// embedded file reference in this crate, like `ll-core`'s schema-drift
/// test, resolves via `include_str!` at **compile** time, not runtime IO).
pub const LOOM_CONTRACT_SCHEMA: &str = include_str!("../../../schemas/loom-contract.schema.json");

/// This crate's `LoomContract` `schema_version` wire constant.
///
/// Bumped from the read-only vendored source's `"1.0.0"` to `"1.1.0"` to
/// record the additive `genome_hash`/`envelope`/`tools` extension described
/// in the module docs.
pub const LOOM_CONTRACT_SCHEMA_VERSION: &str = "1.1.0";

/// The `schema` wire constant every `LoomContract` v1 instance carries.
/// Unchanged from the read-only vendored source (the extension is additive,
/// not a breaking rename).
const SCHEMA_NAME: &str = "habitat.loom_contract.v1";

/// The single error type returned by every fallible `LoomContract` operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContractError {
    /// The contract JSON failed to parse.
    #[error("failed to parse contract JSON: {0}")]
    JsonParse(String),
    /// The contract's `schema` constant did not match the expected value.
    #[error("contract schema must be '{expected}', got '{actual}'")]
    SchemaMismatch {
        /// The expected schema constant.
        expected: &'static str,
        /// The schema value actually found.
        actual: String,
    },
    /// The contract's `schema_version` constant did not match the expected
    /// value.
    #[error("contract schema_version must be '{expected}', got '{actual}'")]
    SchemaVersionMismatch {
        /// The expected schema-version constant.
        expected: &'static str,
        /// The schema-version value actually found.
        actual: String,
    },
    /// A required contract field was missing, blank, or whitespace-only.
    #[error("contract field '{field}' is required but missing or blank")]
    MissingField {
        /// The name of the missing/blank field.
        field: &'static str,
    },
    /// `identity.loom_id` failed `ll-core`'s shared lattice-identifier
    /// charset validation.
    #[error("identity.loom_id is invalid: {0}")]
    InvalidLoomId(String),
    /// `genome_hash` was not a 64-character lowercase hex string.
    #[error("genome_hash '{0}' must be a 64-character lowercase hex sha256 digest")]
    InvalidGenomeHash(String),
    /// An entry in `mutable_surfaces` or `tools` was blank or contained a
    /// `..` path-traversal segment.
    #[error("{field}[{index}] '{value}' is invalid: {reason}")]
    InvalidListEntry {
        /// The field the offending entry belongs to (`"mutable_surfaces"`
        /// or `"tools"`).
        field: &'static str,
        /// The offending entry's index within the list.
        index: usize,
        /// The offending entry's raw value.
        value: String,
        /// A short human-readable reason the entry was rejected.
        reason: &'static str,
    },
    /// `mutable_surfaces` or `tools` contained the same entry more than
    /// once.
    #[error("{field} contains duplicate entry '{value}'")]
    DuplicateListEntry {
        /// The field the duplicate belongs to.
        field: &'static str,
        /// The duplicated value.
        value: String,
    },
    /// A raw string did not match any known wire value for the named
    /// single-value enum field (`loom_type`/`capability_floor`/
    /// `proof_floor`/`envelope`) — returned by each enum's `parse` method.
    #[error("'{value}' is not a recognized {field} value")]
    InvalidEnumValue {
        /// The enum field this value was parsed for.
        field: &'static str,
        /// The unrecognized raw string.
        value: String,
    },
    /// [`LoomContract::to_canonical_json`] failed to serialize this
    /// contract (see that method's docs for why this is surfaced loudly
    /// rather than silently collapsed onto a shared `"null"` preimage).
    #[error("failed to serialize contract to canonical JSON: {0}")]
    Serialization(String),
}

/// The loom-topology shape a contract's loom instantiates, mirroring the
/// read-only vendored source schema's `loom_type` enum exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoomType {
    /// No loom topology at all (a bare single action, no scoring/lifecycle).
    NoLoom,
    /// A single proof-of-work step with no branching.
    SingleProof,
    /// A fixed sequence of stages, each gating the next.
    SequentialStage,
    /// Multiple builders working in parallel toward one result.
    ParallelBuild,
    /// Multiple competing designs, judged before any is built.
    StackedDesign,
    /// Multiple competing production builds, judged after being built.
    StackedProduction,
    /// A loom whose own stages are themselves looms.
    LoomOfLooms,
}

impl LoomType {
    /// Returns the canonical wire string for this loom type.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoLoom => "no_loom",
            Self::SingleProof => "single_proof",
            Self::SequentialStage => "sequential_stage",
            Self::ParallelBuild => "parallel_build",
            Self::StackedDesign => "stacked_design",
            Self::StackedProduction => "stacked_production",
            Self::LoomOfLooms => "loom_of_looms",
        }
    }

    /// Parses a loom type from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidEnumValue`] (field `"loom_type"`) if
    /// `s` is not one of the seven canonical wire strings.
    pub fn parse(s: &str) -> Result<Self, ContractError> {
        match s {
            "no_loom" => Ok(Self::NoLoom),
            "single_proof" => Ok(Self::SingleProof),
            "sequential_stage" => Ok(Self::SequentialStage),
            "parallel_build" => Ok(Self::ParallelBuild),
            "stacked_design" => Ok(Self::StackedDesign),
            "stacked_production" => Ok(Self::StackedProduction),
            "loom_of_looms" => Ok(Self::LoomOfLooms),
            other => Err(ContractError::InvalidEnumValue {
                field: "loom_type",
                value: other.to_string(),
            }),
        }
    }
}

impl fmt::Display for LoomType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The capability tier a loom is bound to, mirroring the read-only vendored
/// source schema's `capability_floor` enum exactly. Ascending order:
/// [`Self::T0`] < [`Self::T1`] < [`Self::T1Cross`] < [`Self::T2`] <
/// [`Self::T3`] < [`Self::T4`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub enum CapabilityFloor {
    /// Tier 0: no autonomous capability (fully supervised).
    #[serde(rename = "t0")]
    T0,
    /// Tier 1: single-family autonomous capability.
    #[serde(rename = "t1")]
    T1,
    /// Tier 1, cross-family: single-tier capability judged across agent
    /// families.
    #[serde(rename = "t1_cross")]
    T1Cross,
    /// Tier 2: broader autonomous capability.
    #[serde(rename = "t2")]
    T2,
    /// Tier 3: wide autonomous capability, still bounded.
    #[serde(rename = "t3")]
    T3,
    /// Tier 4: the widest capability tier the lattice recognizes.
    #[serde(rename = "t4")]
    T4,
}

impl CapabilityFloor {
    /// Returns the canonical wire string for this capability floor.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::T0 => "t0",
            Self::T1 => "t1",
            Self::T1Cross => "t1_cross",
            Self::T2 => "t2",
            Self::T3 => "t3",
            Self::T4 => "t4",
        }
    }

    /// Parses a capability floor from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidEnumValue`] (field `"capability_floor"`)
    /// if `s` is not one of the six canonical wire strings.
    pub fn parse(s: &str) -> Result<Self, ContractError> {
        match s {
            "t0" => Ok(Self::T0),
            "t1" => Ok(Self::T1),
            "t1_cross" => Ok(Self::T1Cross),
            "t2" => Ok(Self::T2),
            "t3" => Ok(Self::T3),
            "t4" => Ok(Self::T4),
            other => Err(ContractError::InvalidEnumValue {
                field: "capability_floor",
                value: other.to_string(),
            }),
        }
    }
}

impl fmt::Display for CapabilityFloor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The proof-strength tier a loom's verification must clear, renamed from
/// the read-only vendored source schema's `proof_strength_minimum` field
/// (same five wire values). Ascending order: [`Self::P0Weak`] <
/// [`Self::P1Local`] < [`Self::P2Behavioral`] < [`Self::P3Adversarial`] <
/// [`Self::P4Chain`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub enum ProofFloor {
    /// Weakest tier: a bare claim with no independent evidence.
    #[serde(rename = "p0_weak")]
    P0Weak,
    /// A local, non-adversarial check (e.g. the author's own test run).
    #[serde(rename = "p1_local")]
    P1Local,
    /// A behavioral proof (the artifact was exercised, not just inspected).
    #[serde(rename = "p2_behavioral")]
    P2Behavioral,
    /// An adversarial proof (an independent judge tried to break it).
    #[serde(rename = "p3_adversarial")]
    P3Adversarial,
    /// The strongest tier: a full hash-chained receipt trail.
    #[serde(rename = "p4_chain")]
    P4Chain,
}

impl ProofFloor {
    /// Returns the canonical wire string for this proof floor.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P0Weak => "p0_weak",
            Self::P1Local => "p1_local",
            Self::P2Behavioral => "p2_behavioral",
            Self::P3Adversarial => "p3_adversarial",
            Self::P4Chain => "p4_chain",
        }
    }

    /// Parses a proof floor from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidEnumValue`] (field `"proof_floor"`) if
    /// `s` is not one of the five canonical wire strings.
    pub fn parse(s: &str) -> Result<Self, ContractError> {
        match s {
            "p0_weak" => Ok(Self::P0Weak),
            "p1_local" => Ok(Self::P1Local),
            "p2_behavioral" => Ok(Self::P2Behavioral),
            "p3_adversarial" => Ok(Self::P3Adversarial),
            "p4_chain" => Ok(Self::P4Chain),
            other => Err(ContractError::InvalidEnumValue {
                field: "proof_floor",
                value: other.to_string(),
            }),
        }
    }
}

impl fmt::Display for ProofFloor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The maximum mutation class this loom's own surface may exercise.
///
/// New in this extension (the read-only vendored source has no per-loom
/// envelope field). Structurally mirrors `ll_cli::bay::PermissionEnvelope`
/// exactly — same three variant names, same declaration order, same wire
/// strings — so a future bay seat-math pass can compare a loom's envelope
/// against the bay seat it is bound into (`loom <= bay`) by comparing
/// [`Ord`] positions, without `ll-loom` depending on `ll-cli`. Ascending
/// order: [`Self::Read`] < [`Self::LocalWrite`] < [`Self::ProcessControl`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LoomEnvelope {
    /// Read-only: this loom may observe lattice state but never mutate it.
    Read,
    /// Local writes only (e.g. repo edits) — no process control.
    LocalWrite,
    /// Full process control within this loom's own permission bound.
    ProcessControl,
}

impl LoomEnvelope {
    /// Returns the canonical wire string for this envelope.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::LocalWrite => "local_write",
            Self::ProcessControl => "process_control",
        }
    }

    /// Parses an envelope from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidEnumValue`] (field `"envelope"`) if
    /// `s` is not one of the three canonical wire strings.
    pub fn parse(s: &str) -> Result<Self, ContractError> {
        match s {
            "read" => Ok(Self::Read),
            "local_write" => Ok(Self::LocalWrite),
            "process_control" => Ok(Self::ProcessControl),
            other => Err(ContractError::InvalidEnumValue {
                field: "envelope",
                value: other.to_string(),
            }),
        }
    }
}

impl fmt::Display for LoomEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The identity block of a `LoomContract` — who this loom is, what campaign
/// it belongs to, and who owns it. Folds the read-only vendored source
/// schema's flat `loom_id`/`loom_type`/`campaign`/`owner` fields into one
/// sub-object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomIdentity {
    /// This loom's unique identifier. Validated against `ll-core`'s shared
    /// lattice-identifier charset rule by [`LoomContract::validate`] (kept
    /// as a plain `String` here, not `ll_core::LoomId`, so this type stays
    /// `schemars`-derivable without requiring a `JsonSchema` impl on
    /// `ll-core`'s typed IDs).
    pub loom_id: String,
    /// This loom's topology shape.
    pub loom_type: LoomType,
    /// The campaign this loom belongs to.
    pub campaign: String,
    /// Who/what owns this loom.
    pub owner: String,
}

impl LoomIdentity {
    /// Builds a new `LoomIdentity`. Does not itself validate `loom_id`'s
    /// charset or `campaign`/`owner` non-blankness — construct it via a
    /// [`LoomContract::new`] call (or call [`LoomContract::validate`]
    /// afterwards) to check those.
    #[must_use]
    pub fn new(
        loom_id: impl Into<String>,
        loom_type: LoomType,
        campaign: impl Into<String>,
        owner: impl Into<String>,
    ) -> Self {
        Self {
            loom_id: loom_id.into(),
            loom_type,
            campaign: campaign.into(),
            owner: owner.into(),
        }
    }
}

/// A `LoomContract` v1 instance — the binding agreement a loom operates
/// under: its identity, the genome it is bound to, the capability/proof
/// floors it must clear, the permission envelope it may exercise, and the
/// closed surfaces (files, tools) it is allowed to touch.
///
/// See the module docs for the full extension rationale over the read-only
/// vendored source schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoomContract {
    /// Always [`SCHEMA_NAME`] (`"habitat.loom_contract.v1"`); enforced by
    /// [`Self::validate`].
    pub schema: String,
    /// Always [`LOOM_CONTRACT_SCHEMA_VERSION`]; enforced by [`Self::validate`].
    pub schema_version: String,
    /// This specific contract instance's own free-form version string
    /// (distinct from `schema_version`, which versions the schema shape
    /// itself).
    pub contract_version: String,
    /// The loom's identity block.
    pub identity: LoomIdentity,
    /// Lowercase hex-encoded SHA-256 digest of the genome this contract
    /// binds to (T2.2 genomes binding).
    pub genome_hash: String,
    /// The capability tier this loom is bound to.
    pub capability_floor: CapabilityFloor,
    /// The proof-strength tier this loom's verification must clear.
    pub proof_floor: ProofFloor,
    /// This loom's own permission-envelope ceiling.
    pub envelope: LoomEnvelope,
    /// Non-empty-entry, duplicate-free, path-traversal-free (`..` forbidden)
    /// whitelist of file-glob patterns this loom may write to. May be an
    /// empty list (a read-only loom).
    #[serde(default)]
    pub mutable_surfaces: Vec<String>,
    /// Non-empty-entry, duplicate-free closed allow-list of tool
    /// identifiers this loom may invoke. May be an empty list.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Optional free-form annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl LoomContract {
    /// Builds a new, validated `LoomContract` with an empty `tools` list and
    /// no `notes` (attach either via [`Self::with_tools`]/[`Self::with_notes`]).
    /// `schema`/`schema_version` are set automatically.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if `contract_version` is blank,
    /// `identity.campaign`/`identity.owner` are blank, `identity.loom_id`
    /// fails `ll-core`'s lattice-identifier charset rule, `genome_hash` is
    /// not a 64-character lowercase hex string, or any `mutable_surfaces`
    /// entry is blank, contains a `..` path-traversal segment, or
    /// duplicates another entry.
    pub fn new(
        contract_version: impl Into<String>,
        identity: LoomIdentity,
        genome_hash: impl Into<String>,
        capability_floor: CapabilityFloor,
        proof_floor: ProofFloor,
        envelope: LoomEnvelope,
        mutable_surfaces: Vec<String>,
    ) -> Result<Self, ContractError> {
        let contract = Self {
            schema: SCHEMA_NAME.to_string(),
            schema_version: LOOM_CONTRACT_SCHEMA_VERSION.to_string(),
            contract_version: contract_version.into(),
            identity,
            genome_hash: genome_hash.into(),
            capability_floor,
            proof_floor,
            envelope,
            mutable_surfaces,
            tools: Vec::new(),
            notes: None,
        };
        contract.validate()?;
        Ok(contract)
    }

    /// Attaches the tool allow-list, returning `self` for chaining. Does not
    /// itself re-validate — call [`Self::validate`] afterwards if the
    /// contract's validity must be reconfirmed.
    #[must_use]
    pub fn with_tools(mut self, tools: Vec<String>) -> Self {
        self.tools = tools;
        self
    }

    /// Attaches a free-form annotation, returning `self` for chaining.
    #[must_use]
    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }

    /// Validates this contract's fields against the `LoomContract` v1 rules.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::SchemaMismatch`]/[`ContractError::SchemaVersionMismatch`]
    /// if `schema`/`schema_version` are not the expected constants,
    /// [`ContractError::MissingField`] if `contract_version`/
    /// `identity.campaign`/`identity.owner` are blank,
    /// [`ContractError::InvalidLoomId`] if `identity.loom_id` fails
    /// `ll-core`'s charset rule, [`ContractError::InvalidGenomeHash`] if
    /// `genome_hash` is not a 64-character lowercase hex string, or
    /// [`ContractError::InvalidListEntry`]/[`ContractError::DuplicateListEntry`]
    /// if any `mutable_surfaces`/`tools` entry is blank, contains a `..`
    /// path-traversal segment, or duplicates another entry.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema != SCHEMA_NAME {
            return Err(ContractError::SchemaMismatch {
                expected: SCHEMA_NAME,
                actual: self.schema.clone(),
            });
        }
        if self.schema_version != LOOM_CONTRACT_SCHEMA_VERSION {
            return Err(ContractError::SchemaVersionMismatch {
                expected: LOOM_CONTRACT_SCHEMA_VERSION,
                actual: self.schema_version.clone(),
            });
        }
        if self.contract_version.trim().is_empty() {
            return Err(ContractError::MissingField {
                field: "contract_version",
            });
        }
        LoomId::new(self.identity.loom_id.as_str())
            .map_err(|e| ContractError::InvalidLoomId(e.to_string()))?;
        if self.identity.campaign.trim().is_empty() {
            return Err(ContractError::MissingField { field: "campaign" });
        }
        if self.identity.owner.trim().is_empty() {
            return Err(ContractError::MissingField { field: "owner" });
        }
        validate_genome_hash(&self.genome_hash)?;
        validate_string_list(&self.mutable_surfaces, "mutable_surfaces")?;
        validate_string_list(&self.tools, "tools")?;
        Ok(())
    }

    /// Returns `true` if [`Self::validate`] would return `Ok(())`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }

    /// Parses a contract from JSON and validates it.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::JsonParse`] if `json` is not a well-formed
    /// `LoomContract` v1 document, or a [`Self::validate`] error if it
    /// parses but fails validation.
    pub fn from_json(json: &str) -> Result<Self, ContractError> {
        let contract: Self =
            serde_json::from_str(json).map_err(|e| ContractError::JsonParse(e.to_string()))?;
        contract.validate()?;
        Ok(contract)
    }

    /// Serializes this contract to its canonical JSON form: compact (no
    /// insignificant whitespace) and with object keys in alphabetical
    /// order. Two contracts with identical field values always produce
    /// byte-identical canonical JSON regardless of struct declaration order
    /// or the key order of any JSON text they were originally parsed from —
    /// see the module docs for why this is the form [`Self::content_hash`]
    /// hashes.
    ///
    /// Array element order (`mutable_surfaces`/`tools`) is preserved, not
    /// sorted: those fields are ordered sequences, not unordered sets, so
    /// reordering their elements is a real content change, not
    /// insignificant whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Serialization`] if serializing `self` to a
    /// [`serde_json::Value`] or back to a string fails. Every field on this
    /// type today (`String`/enum/`Vec<String>`/`Option<String>` — no maps
    /// with non-string keys, no `NaN`/`Infinity` floats) always serializes
    /// successfully, so this is not a reachable path for any value this
    /// module can currently construct — but a future field addition that
    /// DID introduce a fallible shape must surface as a loud, distinct
    /// error here, never silently collapse two structurally different
    /// contracts onto the same `"null"` preimage (and therefore the same
    /// [`Self::content_hash`] — a receipt-evidence-contamination hazard a
    /// bare `unwrap_or`/`unwrap_or_else` fallback would reintroduce).
    pub fn to_canonical_json(&self) -> Result<String, ContractError> {
        // Two-step conversion (struct -> Value -> string), not a direct
        // `serde_json::to_string(self)`: a derived `Serialize` impl writes
        // struct fields in DECLARATION order, but `serde_json::Value`'s
        // `Map` is a `BTreeMap` by default (this workspace never enables
        // `serde_json`'s `preserve_order` feature for any crate sharing this
        // dependency), so routing through `to_value` first forces true
        // alphabetical key order.
        let value = serde_json::to_value(self)
            .map_err(|err| ContractError::Serialization(err.to_string()))?;
        serde_json::to_string(&value).map_err(|err| ContractError::Serialization(err.to_string()))
    }

    /// Computes this contract's content hash: the lowercase hex-encoded
    /// SHA-256 digest of [`Self::to_canonical_json`]'s UTF-8 bytes. Stable
    /// across a serialize→deserialize→serialize round trip (see the module
    /// docs) and independent of the source JSON's key order.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Serialization`] if [`Self::to_canonical_json`]
    /// fails (see its own docs for why this is not reachable today but is
    /// still propagated rather than papered over).
    pub fn content_hash(&self) -> Result<String, ContractError> {
        let canonical = self.to_canonical_json()?;
        let digest = Sha256::digest(canonical.as_bytes());
        Ok(hex::encode(digest))
    }
}

/// Validates that `hash` is a 64-character lowercase hex string.
fn validate_genome_hash(hash: &str) -> Result<(), ContractError> {
    let is_valid_hex_digest = hash.len() == 64
        && hash
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
    if is_valid_hex_digest {
        Ok(())
    } else {
        Err(ContractError::InvalidGenomeHash(hash.to_string()))
    }
}

/// Validates a `mutable_surfaces`/`tools`-shaped list: every entry
/// non-blank, no `..` path-traversal segment, no duplicates.
fn validate_string_list(items: &[String], field: &'static str) -> Result<(), ContractError> {
    let mut seen: HashSet<&str> = HashSet::new();
    for (index, item) in items.iter().enumerate() {
        if item.trim().is_empty() {
            return Err(ContractError::InvalidListEntry {
                field,
                index,
                value: item.clone(),
                reason: "must not be blank",
            });
        }
        if item.contains("..") {
            return Err(ContractError::InvalidListEntry {
                field,
                index,
                value: item.clone(),
                reason: "must not contain '..' (path traversal)",
            });
        }
        if !seen.insert(item.as_str()) {
            return Err(ContractError::DuplicateListEntry {
                field,
                value: item.clone(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CapabilityFloor, ContractError, LoomContract, LoomEnvelope, LoomIdentity, LoomType,
        ProofFloor, LOOM_CONTRACT_SCHEMA, LOOM_CONTRACT_SCHEMA_VERSION, SCHEMA_NAME,
    };

    fn valid_identity() -> LoomIdentity {
        LoomIdentity::new(
            "loom-042",
            LoomType::SequentialStage,
            "ll-genesis",
            "claude-agent-orchestrator",
        )
    }

    fn valid_contract() -> LoomContract {
        LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P2Behavioral,
            LoomEnvelope::LocalWrite,
            vec!["crates/ll-loom/src/**".to_string()],
        )
        .expect("valid contract")
    }

    // ---- LoomType ----------------------------------------------------

    const ALL_LOOM_TYPES: [LoomType; 7] = [
        LoomType::NoLoom,
        LoomType::SingleProof,
        LoomType::SequentialStage,
        LoomType::ParallelBuild,
        LoomType::StackedDesign,
        LoomType::StackedProduction,
        LoomType::LoomOfLooms,
    ];

    #[test]
    fn loom_type_as_str_matches_vendored_schema_enum_strings() {
        let expected = [
            "no_loom",
            "single_proof",
            "sequential_stage",
            "parallel_build",
            "stacked_design",
            "stacked_production",
            "loom_of_looms",
        ];
        for (variant, expected_str) in ALL_LOOM_TYPES.iter().zip(expected) {
            assert_eq!(variant.as_str(), expected_str);
        }
    }

    #[test]
    fn loom_type_parse_roundtrips_every_variant() {
        for variant in ALL_LOOM_TYPES {
            assert_eq!(LoomType::parse(variant.as_str()).expect("valid"), variant);
        }
    }

    #[test]
    fn loom_type_parse_rejects_unknown_string() {
        let err = LoomType::parse("not_a_type").expect_err("must fail");
        assert_eq!(
            err,
            ContractError::InvalidEnumValue {
                field: "loom_type",
                value: "not_a_type".to_string(),
            }
        );
    }

    #[test]
    fn loom_type_parse_is_case_sensitive() {
        assert!(LoomType::parse("NoLoom").is_err());
    }

    #[test]
    fn loom_type_serde_json_roundtrips_every_variant() {
        for variant in ALL_LOOM_TYPES {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: LoomType = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn loom_type_serde_json_uses_snake_case_wire_string_for_multi_word_variant() {
        let json = serde_json::to_string(&LoomType::LoomOfLooms).expect("serialize");
        assert_eq!(json, "\"loom_of_looms\"");
    }

    #[test]
    fn loom_type_display_matches_as_str() {
        assert_eq!(format!("{}", LoomType::ParallelBuild), "parallel_build");
    }

    #[test]
    fn loom_type_variants_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for variant in ALL_LOOM_TYPES {
            assert!(seen.insert(variant), "duplicate variant");
        }
        assert_eq!(seen.len(), 7);
    }

    // ---- CapabilityFloor ----------------------------------------------

    const ALL_CAPABILITY_FLOORS: [CapabilityFloor; 6] = [
        CapabilityFloor::T0,
        CapabilityFloor::T1,
        CapabilityFloor::T1Cross,
        CapabilityFloor::T2,
        CapabilityFloor::T3,
        CapabilityFloor::T4,
    ];

    #[test]
    fn capability_floor_as_str_matches_vendored_schema_enum_strings() {
        let expected = ["t0", "t1", "t1_cross", "t2", "t3", "t4"];
        for (variant, expected_str) in ALL_CAPABILITY_FLOORS.iter().zip(expected) {
            assert_eq!(variant.as_str(), expected_str);
        }
    }

    #[test]
    fn capability_floor_parse_roundtrips_every_variant() {
        for variant in ALL_CAPABILITY_FLOORS {
            assert_eq!(
                CapabilityFloor::parse(variant.as_str()).expect("valid"),
                variant
            );
        }
    }

    #[test]
    fn capability_floor_parse_rejects_unknown_string() {
        let err = CapabilityFloor::parse("t5").expect_err("must fail");
        assert_eq!(
            err,
            ContractError::InvalidEnumValue {
                field: "capability_floor",
                value: "t5".to_string(),
            }
        );
    }

    #[test]
    fn capability_floor_parse_is_case_sensitive() {
        assert!(CapabilityFloor::parse("T0").is_err());
    }

    #[test]
    fn capability_floor_serde_json_roundtrips_every_variant() {
        for variant in ALL_CAPABILITY_FLOORS {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: CapabilityFloor = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn capability_floor_serde_json_uses_underscore_wire_string_for_t1_cross() {
        let json = serde_json::to_string(&CapabilityFloor::T1Cross).expect("serialize");
        assert_eq!(json, "\"t1_cross\"");
    }

    #[test]
    fn capability_floor_ordering_is_ascending() {
        assert!(CapabilityFloor::T0 < CapabilityFloor::T1);
        assert!(CapabilityFloor::T1 < CapabilityFloor::T1Cross);
        assert!(CapabilityFloor::T1Cross < CapabilityFloor::T2);
        assert!(CapabilityFloor::T2 < CapabilityFloor::T3);
        assert!(CapabilityFloor::T3 < CapabilityFloor::T4);
    }

    #[test]
    fn capability_floor_display_matches_as_str() {
        assert_eq!(format!("{}", CapabilityFloor::T4), "t4");
    }

    #[test]
    fn capability_floor_variants_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for variant in ALL_CAPABILITY_FLOORS {
            assert!(seen.insert(variant), "duplicate variant");
        }
        assert_eq!(seen.len(), 6);
    }

    // ---- ProofFloor -----------------------------------------------------

    const ALL_PROOF_FLOORS: [ProofFloor; 5] = [
        ProofFloor::P0Weak,
        ProofFloor::P1Local,
        ProofFloor::P2Behavioral,
        ProofFloor::P3Adversarial,
        ProofFloor::P4Chain,
    ];

    #[test]
    fn proof_floor_as_str_matches_vendored_schema_enum_strings() {
        let expected = [
            "p0_weak",
            "p1_local",
            "p2_behavioral",
            "p3_adversarial",
            "p4_chain",
        ];
        for (variant, expected_str) in ALL_PROOF_FLOORS.iter().zip(expected) {
            assert_eq!(variant.as_str(), expected_str);
        }
    }

    #[test]
    fn proof_floor_parse_roundtrips_every_variant() {
        for variant in ALL_PROOF_FLOORS {
            assert_eq!(ProofFloor::parse(variant.as_str()).expect("valid"), variant);
        }
    }

    #[test]
    fn proof_floor_parse_rejects_unknown_string() {
        let err = ProofFloor::parse("p5_ultra").expect_err("must fail");
        assert_eq!(
            err,
            ContractError::InvalidEnumValue {
                field: "proof_floor",
                value: "p5_ultra".to_string(),
            }
        );
    }

    #[test]
    fn proof_floor_serde_json_roundtrips_every_variant() {
        for variant in ALL_PROOF_FLOORS {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: ProofFloor = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn proof_floor_ordering_is_ascending() {
        assert!(ProofFloor::P0Weak < ProofFloor::P1Local);
        assert!(ProofFloor::P1Local < ProofFloor::P2Behavioral);
        assert!(ProofFloor::P2Behavioral < ProofFloor::P3Adversarial);
        assert!(ProofFloor::P3Adversarial < ProofFloor::P4Chain);
    }

    #[test]
    fn proof_floor_display_matches_as_str() {
        assert_eq!(format!("{}", ProofFloor::P3Adversarial), "p3_adversarial");
    }

    #[test]
    fn proof_floor_variants_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for variant in ALL_PROOF_FLOORS {
            assert!(seen.insert(variant), "duplicate variant");
        }
        assert_eq!(seen.len(), 5);
    }

    // ---- LoomEnvelope ----------------------------------------------------

    const ALL_ENVELOPES: [LoomEnvelope; 3] = [
        LoomEnvelope::Read,
        LoomEnvelope::LocalWrite,
        LoomEnvelope::ProcessControl,
    ];

    #[test]
    fn envelope_as_str_matches_bay_permission_envelope_wire_strings() {
        let expected = ["read", "local_write", "process_control"];
        for (variant, expected_str) in ALL_ENVELOPES.iter().zip(expected) {
            assert_eq!(variant.as_str(), expected_str);
        }
    }

    #[test]
    fn envelope_parse_roundtrips_every_variant() {
        for variant in ALL_ENVELOPES {
            assert_eq!(
                LoomEnvelope::parse(variant.as_str()).expect("valid"),
                variant
            );
        }
    }

    #[test]
    fn envelope_parse_rejects_unknown_string() {
        let err = LoomEnvelope::parse("external_write").expect_err("must fail");
        assert_eq!(
            err,
            ContractError::InvalidEnumValue {
                field: "envelope",
                value: "external_write".to_string(),
            }
        );
    }

    #[test]
    fn invalid_enum_value_error_message_names_field_and_value() {
        let err = LoomType::parse("bogus").expect_err("must fail");
        assert_eq!(
            err.to_string(),
            "'bogus' is not a recognized loom_type value"
        );
    }

    #[test]
    fn envelope_serde_json_roundtrips_every_variant() {
        for variant in ALL_ENVELOPES {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: LoomEnvelope = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn envelope_ordering_mirrors_ll_cli_bay_permission_envelope() {
        // Read < LocalWrite < ProcessControl, matching ll_cli::bay::PermissionEnvelope
        // exactly (so a future seat-math pass can compare loom <= bay by Ord).
        assert!(LoomEnvelope::Read < LoomEnvelope::LocalWrite);
        assert!(LoomEnvelope::LocalWrite < LoomEnvelope::ProcessControl);
        assert!(LoomEnvelope::Read < LoomEnvelope::ProcessControl);
    }

    #[test]
    fn envelope_display_matches_as_str() {
        assert_eq!(
            format!("{}", LoomEnvelope::ProcessControl),
            "process_control"
        );
    }

    // ---- LoomIdentity ------------------------------------------------

    #[test]
    fn identity_new_sets_all_fields() {
        let id = valid_identity();
        assert_eq!(id.loom_id, "loom-042");
        assert_eq!(id.loom_type, LoomType::SequentialStage);
        assert_eq!(id.campaign, "ll-genesis");
        assert_eq!(id.owner, "claude-agent-orchestrator");
    }

    #[test]
    fn identity_json_roundtrips() {
        let id = valid_identity();
        let json = serde_json::to_string(&id).expect("serialize");
        let back: LoomIdentity = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, id);
    }

    // ---- LoomContract::new / validate ---------------------------------

    #[test]
    fn new_builds_valid_contract_with_schema_constants_set() {
        let c = valid_contract();
        assert_eq!(c.schema, SCHEMA_NAME);
        assert_eq!(c.schema_version, LOOM_CONTRACT_SCHEMA_VERSION);
        assert!(c.is_valid());
    }

    #[test]
    fn new_leaves_tools_empty_and_notes_unset() {
        let c = valid_contract();
        assert!(c.tools.is_empty());
        assert_eq!(c.notes, None);
    }

    #[test]
    fn new_rejects_blank_contract_version() {
        let err = LoomContract::new(
            "   ",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ContractError::MissingField {
                field: "contract_version"
            }
        );
    }

    #[test]
    fn new_rejects_blank_campaign() {
        let identity = LoomIdentity::new("loom-1", LoomType::NoLoom, "", "owner");
        let err = LoomContract::new(
            "0.1.0",
            identity,
            "a".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert_eq!(err, ContractError::MissingField { field: "campaign" });
    }

    #[test]
    fn new_rejects_blank_owner() {
        let identity = LoomIdentity::new("loom-1", LoomType::NoLoom, "campaign", "   ");
        let err = LoomContract::new(
            "0.1.0",
            identity,
            "a".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert_eq!(err, ContractError::MissingField { field: "owner" });
    }

    #[test]
    fn new_rejects_empty_loom_id() {
        let identity = LoomIdentity::new("", LoomType::NoLoom, "campaign", "owner");
        let err = LoomContract::new(
            "0.1.0",
            identity,
            "a".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert!(matches!(err, ContractError::InvalidLoomId(_)));
    }

    #[test]
    fn new_rejects_loom_id_with_internal_space() {
        let identity = LoomIdentity::new("loom one", LoomType::NoLoom, "campaign", "owner");
        let err = LoomContract::new(
            "0.1.0",
            identity,
            "a".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert!(matches!(err, ContractError::InvalidLoomId(_)));
    }

    #[test]
    fn new_accepts_hierarchical_colon_loom_id() {
        let identity = LoomIdentity::new("loom:genesis:042", LoomType::NoLoom, "campaign", "owner");
        let c = LoomContract::new(
            "0.1.0",
            identity,
            "a".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect("valid");
        assert_eq!(c.identity.loom_id, "loom:genesis:042");
    }

    #[test]
    fn new_rejects_genome_hash_too_short() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(63),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert!(matches!(err, ContractError::InvalidGenomeHash(_)));
    }

    #[test]
    fn new_rejects_genome_hash_too_long() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(65),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert!(matches!(err, ContractError::InvalidGenomeHash(_)));
    }

    #[test]
    fn new_rejects_uppercase_genome_hash() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "A".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert!(matches!(err, ContractError::InvalidGenomeHash(_)));
    }

    #[test]
    fn new_rejects_non_hex_genome_hash() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "z".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect_err("must fail");
        assert!(matches!(err, ContractError::InvalidGenomeHash(_)));
    }

    #[test]
    fn new_accepts_all_zero_and_all_f_genome_hash_boundaries() {
        assert!(LoomContract::new(
            "0.1.0",
            valid_identity(),
            "0".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .is_ok());
        assert!(LoomContract::new(
            "0.1.0",
            valid_identity(),
            "f".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .is_ok());
    }

    #[test]
    fn new_allows_empty_mutable_surfaces_list() {
        let c = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T0,
            ProofFloor::P0Weak,
            LoomEnvelope::Read,
            vec![],
        )
        .expect("empty mutable_surfaces is a valid read-only loom");
        assert!(c.mutable_surfaces.is_empty());
    }

    #[test]
    fn new_rejects_blank_mutable_surface_entry() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P1Local,
            LoomEnvelope::LocalWrite,
            vec!["   ".to_string()],
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ContractError::InvalidListEntry {
                field: "mutable_surfaces",
                index: 0,
                value: "   ".to_string(),
                reason: "must not be blank",
            }
        );
    }

    #[test]
    fn new_rejects_path_traversal_mutable_surface() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P1Local,
            LoomEnvelope::LocalWrite,
            vec!["../../etc/passwd".to_string()],
        )
        .expect_err("must fail");
        assert!(matches!(
            err,
            ContractError::InvalidListEntry {
                field: "mutable_surfaces",
                reason: "must not contain '..' (path traversal)",
                ..
            }
        ));
    }

    #[test]
    fn new_rejects_duplicate_mutable_surface_entry() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P1Local,
            LoomEnvelope::LocalWrite,
            vec!["src/lib.rs".to_string(), "src/lib.rs".to_string()],
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ContractError::DuplicateListEntry {
                field: "mutable_surfaces",
                value: "src/lib.rs".to_string(),
            }
        );
    }

    #[test]
    fn new_reports_correct_index_for_second_invalid_mutable_surface() {
        let err = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P1Local,
            LoomEnvelope::LocalWrite,
            vec!["src/lib.rs".to_string(), String::new()],
        )
        .expect_err("must fail");
        assert_eq!(
            err,
            ContractError::InvalidListEntry {
                field: "mutable_surfaces",
                index: 1,
                value: String::new(),
                reason: "must not be blank",
            }
        );
    }

    // ---- with_tools / with_notes ---------------------------------------

    #[test]
    fn with_tools_sets_tools_list() {
        let c = valid_contract().with_tools(vec!["Read".to_string(), "Edit".to_string()]);
        assert_eq!(c.tools, vec!["Read".to_string(), "Edit".to_string()]);
    }

    #[test]
    fn with_tools_then_validate_rejects_blank_tool() {
        let c = valid_contract().with_tools(vec!["   ".to_string()]);
        let err = c.validate().expect_err("must fail");
        assert!(matches!(
            err,
            ContractError::InvalidListEntry { field: "tools", .. }
        ));
    }

    #[test]
    fn with_tools_then_validate_rejects_duplicate_tool() {
        let c = valid_contract().with_tools(vec!["Bash".to_string(), "Bash".to_string()]);
        let err = c.validate().expect_err("must fail");
        assert_eq!(
            err,
            ContractError::DuplicateListEntry {
                field: "tools",
                value: "Bash".to_string(),
            }
        );
    }

    #[test]
    fn with_notes_sets_notes() {
        let c = valid_contract().with_notes("built by T2.1 forge fiber");
        assert_eq!(c.notes, Some("built by T2.1 forge fiber".to_string()));
    }

    #[test]
    fn notes_omitted_from_json_when_none() {
        let json = valid_contract().to_canonical_json().expect("serializes");
        assert!(!json.contains("\"notes\""));
    }

    #[test]
    fn notes_present_in_json_when_some() {
        let json = valid_contract()
            .with_notes("annotated")
            .to_canonical_json()
            .expect("serializes");
        assert!(json.contains("\"notes\":\"annotated\""));
    }

    // ---- validate() on tampered instances --------------------------------

    #[test]
    fn validate_passes_for_well_formed_contract() {
        assert!(valid_contract().validate().is_ok());
    }

    #[test]
    fn validate_rejects_tampered_schema_constant() {
        let mut c = valid_contract();
        c.schema = "some.other.schema.v1".to_string();
        let err = c.validate().expect_err("must fail");
        assert_eq!(
            err,
            ContractError::SchemaMismatch {
                expected: SCHEMA_NAME,
                actual: "some.other.schema.v1".to_string(),
            }
        );
    }

    #[test]
    fn validate_rejects_tampered_schema_version() {
        let mut c = valid_contract();
        c.schema_version = "0.9.0".to_string();
        let err = c.validate().expect_err("must fail");
        assert_eq!(
            err,
            ContractError::SchemaVersionMismatch {
                expected: LOOM_CONTRACT_SCHEMA_VERSION,
                actual: "0.9.0".to_string(),
            }
        );
    }

    #[test]
    fn is_valid_reflects_validate_outcome() {
        let mut c = valid_contract();
        assert!(c.is_valid());
        c.genome_hash = "not-a-hash".to_string();
        assert!(!c.is_valid());
    }

    // ---- from_json ------------------------------------------------------

    #[test]
    fn from_json_roundtrips_via_to_canonical_json() {
        let c = valid_contract();
        let json = c.to_canonical_json().expect("serializes");
        let back = LoomContract::from_json(&json).expect("valid json roundtrips");
        assert_eq!(back, c);
    }

    #[test]
    fn from_json_rejects_malformed_json() {
        let err = LoomContract::from_json("{not valid json").expect_err("must fail");
        assert!(matches!(err, ContractError::JsonParse(_)));
    }

    #[test]
    fn from_json_rejects_wrong_schema_constant() {
        let mut c = valid_contract();
        c.schema = "wrong".to_string();
        let json = serde_json::to_string(&c).expect("serialize");
        let err = LoomContract::from_json(&json).expect_err("must fail");
        assert!(matches!(err, ContractError::SchemaMismatch { .. }));
    }

    #[test]
    fn from_json_rejects_unknown_capability_floor_enum_value() {
        let json = valid_fixture_json().replace("\"t1\"", "\"t9\"");
        assert!(LoomContract::from_json(&json).is_err());
    }

    #[test]
    fn from_json_rejects_unknown_envelope_enum_value() {
        let json = valid_fixture_json().replace("\"local_write\"", "\"external_write\"");
        assert!(LoomContract::from_json(&json).is_err());
    }

    #[test]
    fn from_json_rejects_missing_genome_hash_key() {
        let json = valid_fixture_json();
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        value.as_object_mut().expect("object").remove("genome_hash");
        let broken = serde_json::to_string(&value).expect("serialize");
        assert!(LoomContract::from_json(&broken).is_err());
    }

    #[test]
    fn from_json_rejects_missing_identity_object() {
        let json = valid_fixture_json();
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        value.as_object_mut().expect("object").remove("identity");
        let broken = serde_json::to_string(&value).expect("serialize");
        assert!(LoomContract::from_json(&broken).is_err());
    }

    #[test]
    fn from_json_rejects_bad_loom_type_inside_identity() {
        let json = valid_fixture_json().replace("\"sequential_stage\"", "\"quantum_loom\"");
        assert!(LoomContract::from_json(&json).is_err());
    }

    // ---- canonical JSON / content-hash properties -----------------------

    #[test]
    fn canonical_json_has_alphabetically_ordered_top_level_keys() {
        let json = valid_contract().to_canonical_json().expect("serializes");
        // Top-level keys in alphabetical order: capability_floor, contract_version,
        // envelope, genome_hash, identity, mutable_surfaces, proof_floor,
        // schema, schema_version, tools.
        let capability_pos = json.find("\"capability_floor\"").expect("present");
        let identity_pos = json.find("\"identity\"").expect("present");
        let schema_pos = json.find("\"schema\"").expect("present");
        let tools_pos = json.find("\"tools\"").expect("present");
        assert!(
            capability_pos < identity_pos,
            "keys must serialize alphabetically"
        );
        assert!(
            identity_pos < schema_pos,
            "keys must serialize alphabetically"
        );
        assert!(schema_pos < tools_pos, "keys must serialize alphabetically");
    }

    #[test]
    fn canonical_json_has_no_insignificant_whitespace() {
        let json = valid_contract().to_canonical_json().expect("serializes");
        assert!(
            !json.contains(", "),
            "canonical JSON must not have a space after commas"
        );
        assert!(
            !json.contains(": "),
            "canonical JSON must not have a space after colons"
        );
        assert!(
            !json.contains('\n'),
            "canonical JSON must be compact, no newlines"
        );
    }

    #[test]
    fn mutable_surfaces_and_tools_serialize_as_present_empty_arrays() {
        let json = valid_contract().to_canonical_json().expect("serializes");
        // valid_contract() has one mutable_surfaces entry and no tools; the
        // empty tools array key must still be PRESENT (not omitted), since
        // it is a required field per the vendored schema.
        assert!(json.contains("\"tools\":[]"));
    }

    #[test]
    fn content_hash_is_deterministic() {
        let c = valid_contract();
        assert_eq!(
            c.content_hash().expect("hashes"),
            c.content_hash().expect("hashes")
        );
    }

    #[test]
    fn content_hash_is_64_lowercase_hex_chars() {
        let hash = valid_contract().content_hash().expect("hashes");
        assert_eq!(hash.len(), 64);
        assert!(hash
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
    }

    #[test]
    fn content_hash_differs_when_owner_changes() {
        let a = valid_contract();
        let mut b = valid_contract();
        b.identity.owner = "someone-else".to_string();
        assert_ne!(
            a.content_hash().expect("hashes"),
            b.content_hash().expect("hashes")
        );
    }

    #[test]
    fn content_hash_differs_when_capability_floor_changes() {
        let a = valid_contract();
        let mut b = valid_contract();
        b.capability_floor = CapabilityFloor::T4;
        assert_ne!(
            a.content_hash().expect("hashes"),
            b.content_hash().expect("hashes")
        );
    }

    #[test]
    fn content_hash_is_stable_across_serialize_deserialize_serialize_roundtrip() {
        // The core T2.1 acceptance requirement: hash must survive a full
        // round trip, not just remain the same in-memory instance.
        let original = valid_contract();
        let hash_before = original.content_hash().expect("hashes");

        let json_1 = original.to_canonical_json().expect("serializes");
        let parsed = LoomContract::from_json(&json_1).expect("roundtrips");
        let hash_after_one_hop = parsed.content_hash().expect("hashes");

        let json_2 = parsed.to_canonical_json().expect("serializes");
        let reparsed = LoomContract::from_json(&json_2).expect("roundtrips again");
        let hash_after_two_hops = reparsed.content_hash().expect("hashes");

        assert_eq!(hash_before, hash_after_one_hop);
        assert_eq!(hash_after_one_hop, hash_after_two_hops);
        assert_eq!(
            json_1, json_2,
            "canonical JSON itself must also be byte-stable across the round trip"
        );
    }

    #[test]
    fn content_hash_is_independent_of_source_json_key_order() {
        // Hand-written JSON with keys in a deliberately non-alphabetical,
        // non-declaration order must still hash identically to the same
        // logical contract built via the constructor.
        let reordered = format!(
            r#"{{"tools":[],"schema_version":"{schema_version}","identity":{{"owner":"claude-agent-orchestrator","loom_type":"sequential_stage","campaign":"ll-genesis","loom_id":"loom-042"}},"genome_hash":"{hash}","schema":"{schema}","envelope":"local_write","proof_floor":"p2_behavioral","capability_floor":"t1","contract_version":"0.1.0","mutable_surfaces":["crates/ll-loom/src/**"]}}"#,
            schema_version = LOOM_CONTRACT_SCHEMA_VERSION,
            hash = "a".repeat(64),
            schema = SCHEMA_NAME,
        );
        let from_reordered = LoomContract::from_json(&reordered).expect("valid despite reordering");
        assert_eq!(
            from_reordered.content_hash().expect("hashes"),
            valid_contract().content_hash().expect("hashes")
        );
    }

    #[test]
    fn content_hash_is_sensitive_to_mutable_surfaces_element_order() {
        let a = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P1Local,
            LoomEnvelope::LocalWrite,
            vec!["a.rs".to_string(), "b.rs".to_string()],
        )
        .expect("valid");
        let b = LoomContract::new(
            "0.1.0",
            valid_identity(),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P1Local,
            LoomEnvelope::LocalWrite,
            vec!["b.rs".to_string(), "a.rs".to_string()],
        )
        .expect("valid");
        assert_ne!(
            a.content_hash().expect("hashes"),
            b.content_hash().expect("hashes"),
            "array element order is real content, not insignificant"
        );
    }

    #[test]
    fn two_structurally_equal_contracts_have_equal_hash() {
        assert_eq!(
            valid_contract().content_hash().expect("hashes"),
            valid_contract().content_hash().expect("hashes")
        );
    }

    #[test]
    fn two_different_contracts_have_different_hash() {
        let a = valid_contract();
        let b = valid_contract().with_notes("a distinguishing note");
        assert_ne!(
            a.content_hash().expect("hashes"),
            b.content_hash().expect("hashes")
        );
    }

    #[test]
    fn to_canonical_json_and_content_hash_return_result_not_a_bare_string() {
        // HIGH-2 regression guard: both methods must return `Result<_,
        // ContractError>` so a future fallible-serialize regression
        // surfaces as a loud, distinct error instead of silently collapsing
        // onto a shared `"null"` preimage (which would make two
        // structurally different contracts share one `content_hash` --
        // receipt-evidence contamination). This test would fail to
        // *compile* against the old infallible-`String` signature (a bare
        // `String` cannot be bound to a `Result<String, ContractError>`
        // local), so it pins the API shape, not just one runtime value.
        let c = valid_contract();
        let json_result: Result<String, ContractError> = c.to_canonical_json();
        assert!(json_result.is_ok());
        let hash_result: Result<String, ContractError> = c.content_hash();
        assert!(hash_result.is_ok());
    }

    #[test]
    fn contract_error_serialization_variant_displays_the_inner_reason() {
        let err = ContractError::Serialization("boom".to_string());
        assert_eq!(
            err.to_string(),
            "failed to serialize contract to canonical JSON: boom"
        );
    }

    #[test]
    fn equality_is_structural() {
        assert_eq!(valid_contract(), valid_contract());
        assert_ne!(valid_contract(), valid_contract().with_notes("different"));
    }

    // ---- vendored schema drift guards + schemars smoke test --------------

    fn valid_fixture_json() -> String {
        valid_contract().to_canonical_json().expect("serializes")
    }

    #[test]
    fn valid_fixture_parses_and_validates() {
        assert!(LoomContract::from_json(&valid_fixture_json()).is_ok());
    }

    #[test]
    fn loom_contract_schema_constant_is_embedded_and_well_formed_json() {
        assert!(!LOOM_CONTRACT_SCHEMA.is_empty());
        let value: serde_json::Value =
            serde_json::from_str(LOOM_CONTRACT_SCHEMA).expect("vendored schema is valid JSON");
        assert_eq!(value["properties"]["schema_version"]["const"], "1.1.0");
    }

    #[test]
    fn vendored_schema_declares_required_top_level_fields_matching_rust() {
        let value: serde_json::Value =
            serde_json::from_str(LOOM_CONTRACT_SCHEMA).expect("valid JSON");
        let required = value["required"]
            .as_array()
            .expect("required is an array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default())
            .collect::<Vec<_>>();
        for field in [
            "schema",
            "schema_version",
            "contract_version",
            "identity",
            "genome_hash",
            "capability_floor",
            "proof_floor",
            "envelope",
            "mutable_surfaces",
            "tools",
        ] {
            assert!(
                required.contains(&field),
                "vendored schema must require '{field}'"
            );
        }
    }

    #[test]
    fn vendored_schema_capability_floor_enum_matches_rust_variants() {
        let value: serde_json::Value =
            serde_json::from_str(LOOM_CONTRACT_SCHEMA).expect("valid JSON");
        let values = value["properties"]["capability_floor"]["enum"]
            .as_array()
            .expect("enum array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        for variant in ALL_CAPABILITY_FLOORS {
            assert!(
                values.contains(&variant.as_str().to_string()),
                "vendored schema capability_floor enum missing '{}'",
                variant.as_str()
            );
        }
    }

    #[test]
    fn vendored_schema_proof_floor_enum_matches_rust_variants() {
        let value: serde_json::Value =
            serde_json::from_str(LOOM_CONTRACT_SCHEMA).expect("valid JSON");
        let values = value["properties"]["proof_floor"]["enum"]
            .as_array()
            .expect("enum array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        for variant in ALL_PROOF_FLOORS {
            assert!(
                values.contains(&variant.as_str().to_string()),
                "vendored schema proof_floor enum missing '{}'",
                variant.as_str()
            );
        }
    }

    #[test]
    fn vendored_schema_envelope_enum_matches_rust_variants() {
        let value: serde_json::Value =
            serde_json::from_str(LOOM_CONTRACT_SCHEMA).expect("valid JSON");
        let values = value["properties"]["envelope"]["enum"]
            .as_array()
            .expect("enum array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        for variant in ALL_ENVELOPES {
            assert!(
                values.contains(&variant.as_str().to_string()),
                "vendored schema envelope enum missing '{}'",
                variant.as_str()
            );
        }
    }

    #[test]
    fn vendored_schema_loom_type_enum_matches_rust_variants() {
        let value: serde_json::Value =
            serde_json::from_str(LOOM_CONTRACT_SCHEMA).expect("valid JSON");
        let values = value["properties"]["identity"]["properties"]["loom_type"]["enum"]
            .as_array()
            .expect("enum array")
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>();
        for variant in ALL_LOOM_TYPES {
            assert!(
                values.contains(&variant.as_str().to_string()),
                "vendored schema loom_type enum missing '{}'",
                variant.as_str()
            );
        }
    }

    #[test]
    fn schemars_schema_for_loom_contract_contains_expected_top_level_properties() {
        let schema = schemars::schema_for!(LoomContract);
        let value = serde_json::to_value(&schema).expect("schema serializes");
        let properties = value
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .expect("schema has properties");
        for key in [
            "schema",
            "schema_version",
            "contract_version",
            "identity",
            "genome_hash",
            "capability_floor",
            "proof_floor",
            "envelope",
            "mutable_surfaces",
            "tools",
        ] {
            assert!(
                properties.contains_key(key),
                "schemars schema missing property `{key}`"
            );
        }
    }

    #[test]
    fn schemars_schema_for_loom_identity_contains_expected_properties() {
        let schema = schemars::schema_for!(LoomIdentity);
        let value = serde_json::to_value(&schema).expect("schema serializes");
        let properties = value
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .expect("schema has properties");
        for key in ["loom_id", "loom_type", "campaign", "owner"] {
            assert!(
                properties.contains_key(key),
                "schemars schema missing property `{key}`"
            );
        }
    }
}
