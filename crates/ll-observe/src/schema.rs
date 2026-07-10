//! `lattice.observe.v1` — the versioned observation record schema.
//!
//! SPEC anchors: `OBS-VER-001..003` (explicit version, unknown-major fail-closed,
//! additive minors), `OBS-DATA-001/002/008` (allowlisted typed scalars, bounded
//! maps, structural serialization only), `OBS-LOG-001/002` (one JSON object per
//! line; schema/wall/monotonic/level/phase/component/operation/outcome fields).
//!
//! Everything here is bounded **at construction**: a [`BoundedString`] longer
//! than [`MAX_TEXT_LEN`] or carrying control characters cannot exist, and a
//! [`ObservationRecord`] cannot hold more than [`MAX_FIELDS`] fields. Rendering
//! is always through serde ([`ObservationRecord::to_jsonl_line`]) so escaping is
//! structural, never string concatenation (`OBS-DATA-008`).

use serde::{Deserialize, Serialize};

/// The exact schema identifier every record and observer response carries.
pub const SCHEMA_NAME: &str = "lattice.observe.v1";

/// The major version this crate understands. Unknown majors fail closed.
pub const SCHEMA_MAJOR: u32 = 1;

/// Maximum characters in any bounded text field (Wave-0 ADR decision 4).
pub const MAX_TEXT_LEN: usize = 256;

/// Maximum key/value fields a single record may carry (Wave-0 ADR decision 4).
pub const MAX_FIELDS: usize = 16;

/// Typed schema failures. Every variant is a refusal, never a silent fix-up.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    /// The schema string is not `lattice.observe.v<major>`.
    #[error("schema string {0:?} is not a lattice.observe schema")]
    NotObserveSchema(String),
    /// The major version is not supported; fail closed (`OBS-VER-002`).
    #[error("unsupported observe schema major version {found} (supported: {supported})")]
    UnsupportedMajor {
        /// The major version found in the input.
        found: u32,
        /// The major version this crate supports.
        supported: u32,
    },
    /// Text exceeded [`MAX_TEXT_LEN`].
    #[error("text of {len} chars exceeds the {MAX_TEXT_LEN}-char bound")]
    TextTooLong {
        /// The offending length in characters.
        len: usize,
    },
    /// Text contained a control character (log-line integrity; injection).
    #[error("text contains a control character at byte {at}")]
    ControlCharacter {
        /// Byte offset of the first control character.
        at: usize,
    },
    /// Text was empty where a non-empty identifier is required.
    #[error("empty text where a non-empty value is required")]
    Empty,
    /// A record would exceed [`MAX_FIELDS`].
    #[error("record already carries the maximum of {MAX_FIELDS} fields")]
    TooManyFields,
    /// Serialization failed (should be unreachable for well-formed records).
    #[error("serialization failed: {0}")]
    Serialize(String),
}

/// Parses and accepts a schema string, failing closed on unknown majors.
///
/// Accepts exactly `lattice.observe.v<major>`; returns the major version when
/// it equals [`SCHEMA_MAJOR`] (`OBS-VER-001`/`002`).
///
/// # Errors
///
/// Returns [`SchemaError::NotObserveSchema`] for a foreign/malformed string and [`SchemaError::UnsupportedMajor`] for a known-family, unsupported major version.
pub fn accept_schema(schema: &str) -> Result<u32, SchemaError> {
    let Some(version_part) = schema.strip_prefix("lattice.observe.v") else {
        return Err(SchemaError::NotObserveSchema(schema.to_string()));
    };
    let Ok(major) = version_part.parse::<u32>() else {
        return Err(SchemaError::NotObserveSchema(schema.to_string()));
    };
    if major != SCHEMA_MAJOR {
        return Err(SchemaError::UnsupportedMajor { found: major, supported: SCHEMA_MAJOR });
    }
    Ok(major)
}

/// A UTF-8 string bounded to [`MAX_TEXT_LEN`] characters with no control
/// characters, enforced at construction — and at **deserialization**: serde
/// routes through [`TryFrom<String>`], so a hostile JSONL line carrying
/// over-length or control-character text cannot materialize as a
/// `BoundedString` (`OBS-SEC-004`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BoundedString(String);

impl TryFrom<String> for BoundedString {
    type Error = SchemaError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<BoundedString> for String {
    fn from(s: BoundedString) -> Self {
        s.0
    }
}

impl BoundedString {
    /// Builds a bounded string, refusing over-length or control-character text.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::Empty`], [`SchemaError::TextTooLong`], or [`SchemaError::ControlCharacter`] when the text violates the bounds.
    pub fn new(text: &str) -> Result<Self, SchemaError> {
        if text.is_empty() {
            return Err(SchemaError::Empty);
        }
        let len = text.chars().count();
        if len > MAX_TEXT_LEN {
            return Err(SchemaError::TextTooLong { len });
        }
        if let Some(at) = text.bytes().position(|b| b.is_ascii_control()) {
            return Err(SchemaError::ControlCharacter { at });
        }
        Ok(Self(text.to_string()))
    }

    /// The inner text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A correlation identifier for structured logs and spans.
///
/// Deliberately a distinct type from [`crate::privacy::LabelValue`]: IDs may
/// appear in logs/spans but can never become metric labels (`OBS-DATA-005`) —
/// the aggregator's label parameters simply do not accept this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CorrelationId(BoundedString);

impl CorrelationId {
    /// Builds a correlation ID under the same bounds as any text.
    ///
    /// # Errors
    ///
    /// Propagates the [`BoundedString`] bounds ([`SchemaError::Empty`]/[`SchemaError::TextTooLong`]/[`SchemaError::ControlCharacter`]).
    pub fn new(id: &str) -> Result<Self, SchemaError> {
        Ok(Self(BoundedString::new(id)?))
    }

    /// The inner text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Log level. High-frequency success logging is expected to be sampled by the
/// producer (`OBS-LOG-003`); the level vocabulary itself stays closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Diagnostic detail, sampled.
    Debug,
    /// Normal operational narrative.
    Info,
    /// Degradation or nearing a bound.
    Warn,
    /// Failure or refusal.
    Error,
}

/// The build phase a signal originates from (closed vocabulary — safe as a
/// metric label dimension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// P0 scaffold surfaces.
    P0,
    /// P1 glass/topic/probe surfaces.
    P1,
    /// P2 daemon/API/loom surfaces.
    P2,
    /// P3 wait/readback/agent surfaces.
    P3,
    /// P4 comms surfaces.
    P4,
    /// P5 ops surfaces.
    P5,
    /// P6 navigation surfaces.
    P6,
    /// P7 memory/router surfaces.
    P7,
    /// P8 hardening/snapshot/seal surfaces.
    P8,
    /// The observation substrate itself (self-health).
    Substrate,
}

/// Operation outcome (closed vocabulary — safe as a metric label dimension).
///
/// `Unknown`/`Degraded` exist so a missing signal is never rendered healthy
/// (`OBS-MET-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The operation succeeded.
    Ok,
    /// The operation was refused by policy (not an error).
    Refused,
    /// The operation failed.
    Error,
    /// The operation hit a deadline.
    Timeout,
    /// The signal source is degraded; treat conservatively.
    Degraded,
    /// The state could not be determined; never render as healthy.
    Unknown,
}

/// An allowlisted typed scalar (`OBS-DATA-002`). No nested structures, no raw
/// payloads — text goes through [`BoundedString`]'s bounds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationField {
    /// Unsigned integer value.
    U64(u64),
    /// Signed integer value.
    I64(i64),
    /// Floating point value.
    F64(f64),
    /// Boolean value.
    Bool(bool),
    /// Bounded text value.
    Text(BoundedString),
    /// A duration in nanoseconds, from a monotonic clock (`OBS-TRACE-001`).
    DurationNanos(u64),
}

/// One observation record: the unit that flows tap → bus → aggregator and (in
/// Wave 5) renders as one JSONL line (`OBS-LOG-001`/`002`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObservationRecord {
    /// Always [`SCHEMA_NAME`] (`OBS-VER-001`).
    pub schema: String,
    /// Wall-clock milliseconds since the Unix epoch (caller-supplied).
    pub wall_time_ms: u64,
    /// Monotonic nanoseconds since hub boot (`OBS-TRACE-001`).
    pub monotonic_nanos: u64,
    /// Log level.
    pub level: Level,
    /// Originating build phase.
    pub phase: Phase,
    /// Component name (bounded; appears in logs, never as a metric label).
    pub component: BoundedString,
    /// Operation name (bounded).
    pub operation: BoundedString,
    /// Operation outcome.
    pub outcome: Outcome,
    /// Bounded machine-readable reason code (`OBS-LOG-004`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<BoundedString>,
    /// Optional safe correlation ID (`OBS-LOG-004`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation: Option<CorrelationId>,
    /// Additional allowlisted fields, ≤ [`MAX_FIELDS`].
    pub fields: Vec<(BoundedString, ObservationField)>,
}

impl ObservationRecord {
    /// Renders the record as exactly one JSON object with no interior newline
    /// (`OBS-LOG-001`): bounded strings refuse control characters at
    /// construction and serde escapes structurally (`OBS-DATA-008`).
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::Serialize`] if serde fails (unreachable for records built through [`RecordBuilder`]).
    pub fn to_jsonl_line(&self) -> Result<String, SchemaError> {
        serde_json::to_string(self).map_err(|e| SchemaError::Serialize(e.to_string()))
    }
}

/// Builder enforcing the record bounds as fields are added.
#[derive(Debug, Clone)]
pub struct RecordBuilder {
    record: ObservationRecord,
}

impl RecordBuilder {
    /// Starts a record with the mandatory dimensions.
    ///
    /// # Errors
    ///
    /// Returns a [`SchemaError`] bound violation when `component` or `operation` is empty, over-length, or carries control characters.
    pub fn new(
        wall_time_ms: u64,
        monotonic_nanos: u64,
        level: Level,
        phase: Phase,
        component: &str,
        operation: &str,
        outcome: Outcome,
    ) -> Result<Self, SchemaError> {
        Ok(Self {
            record: ObservationRecord {
                schema: SCHEMA_NAME.to_string(),
                wall_time_ms,
                monotonic_nanos,
                level,
                phase,
                component: BoundedString::new(component)?,
                operation: BoundedString::new(operation)?,
                outcome,
                reason_code: None,
                correlation: None,
                fields: Vec::new(),
            },
        })
    }

    /// Sets a bounded machine-readable reason code.
    ///
    /// # Errors
    ///
    /// Returns a [`SchemaError`] bound violation for an invalid reason code.
    pub fn reason(mut self, code: &str) -> Result<Self, SchemaError> {
        self.record.reason_code = Some(BoundedString::new(code)?);
        Ok(self)
    }

    /// Sets a safe correlation ID.
    #[must_use]
    pub fn correlation(mut self, id: CorrelationId) -> Self {
        self.record.correlation = Some(id);
        self
    }

    /// Adds one allowlisted field, refusing past [`MAX_FIELDS`].
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError::TooManyFields`] past [`MAX_FIELDS`] and a bound violation for an invalid key.
    pub fn field(mut self, key: &str, value: ObservationField) -> Result<Self, SchemaError> {
        if self.record.fields.len() >= MAX_FIELDS {
            return Err(SchemaError::TooManyFields);
        }
        self.record.fields.push((BoundedString::new(key)?, value));
        Ok(self)
    }

    /// Finalizes the record.
    #[must_use]
    pub fn build(self) -> ObservationRecord {
        self.record
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> RecordBuilder {
        RecordBuilder::new(1_000, 42, Level::Info, Phase::P2, "daemon", "api.dispatch", Outcome::Ok)
            .unwrap()
    }

    // ── accept_schema: version law ─────────────────────────────────────────
    #[test]
    fn accepts_exact_v1() {
        assert_eq!(accept_schema("lattice.observe.v1").unwrap(), 1);
    }
    #[test]
    fn schema_name_constant_is_accepted() {
        assert_eq!(accept_schema(SCHEMA_NAME).unwrap(), SCHEMA_MAJOR);
    }
    #[test]
    fn rejects_unknown_major_v2_fail_closed() {
        assert_eq!(
            accept_schema("lattice.observe.v2"),
            Err(SchemaError::UnsupportedMajor { found: 2, supported: 1 })
        );
    }
    #[test]
    fn rejects_major_zero() {
        assert!(matches!(
            accept_schema("lattice.observe.v0"),
            Err(SchemaError::UnsupportedMajor { found: 0, .. })
        ));
    }
    #[test]
    fn rejects_huge_major() {
        assert!(matches!(
            accept_schema("lattice.observe.v4294967295"),
            Err(SchemaError::UnsupportedMajor { .. })
        ));
    }
    #[test]
    fn rejects_wrong_family() {
        assert!(matches!(
            accept_schema("lattice.receipt.v1"),
            Err(SchemaError::NotObserveSchema(_))
        ));
    }
    #[test]
    fn rejects_empty_schema() {
        assert!(matches!(accept_schema(""), Err(SchemaError::NotObserveSchema(_))));
    }
    #[test]
    fn rejects_missing_version_digits() {
        assert!(matches!(accept_schema("lattice.observe.v"), Err(SchemaError::NotObserveSchema(_))));
    }
    #[test]
    fn rejects_non_numeric_version() {
        assert!(matches!(
            accept_schema("lattice.observe.vX"),
            Err(SchemaError::NotObserveSchema(_))
        ));
    }
    #[test]
    fn rejects_trailing_garbage_version() {
        assert!(matches!(
            accept_schema("lattice.observe.v1.5"),
            Err(SchemaError::NotObserveSchema(_))
        ));
    }
    #[test]
    fn rejects_case_variant() {
        assert!(matches!(
            accept_schema("Lattice.Observe.V1"),
            Err(SchemaError::NotObserveSchema(_))
        ));
    }
    #[test]
    fn rejects_whitespace_padding() {
        assert!(matches!(
            accept_schema(" lattice.observe.v1"),
            Err(SchemaError::NotObserveSchema(_))
        ));
    }
    #[test]
    fn rejects_negative_looking_version() {
        assert!(matches!(
            accept_schema("lattice.observe.v-1"),
            Err(SchemaError::NotObserveSchema(_))
        ));
    }

    // ── BoundedString bounds ───────────────────────────────────────────────
    #[test]
    fn bounded_string_accepts_normal_text() {
        assert_eq!(BoundedString::new("api.dispatch").unwrap().as_str(), "api.dispatch");
    }
    #[test]
    fn bounded_string_accepts_exactly_max() {
        let s = "a".repeat(MAX_TEXT_LEN);
        assert!(BoundedString::new(&s).is_ok());
    }
    #[test]
    fn bounded_string_refuses_max_plus_one() {
        let s = "a".repeat(MAX_TEXT_LEN + 1);
        assert_eq!(
            BoundedString::new(&s),
            Err(SchemaError::TextTooLong { len: MAX_TEXT_LEN + 1 })
        );
    }
    #[test]
    fn bounded_string_counts_chars_not_bytes() {
        // 256 multibyte chars is exactly at the bound even though byte length exceeds it.
        let s = "é".repeat(MAX_TEXT_LEN);
        assert!(BoundedString::new(&s).is_ok());
    }
    #[test]
    fn bounded_string_refuses_empty() {
        assert_eq!(BoundedString::new(""), Err(SchemaError::Empty));
    }
    #[test]
    fn bounded_string_refuses_newline() {
        assert!(matches!(
            BoundedString::new("line1\nline2"),
            Err(SchemaError::ControlCharacter { at: 5 })
        ));
    }
    #[test]
    fn bounded_string_refuses_carriage_return() {
        assert!(matches!(BoundedString::new("a\rb"), Err(SchemaError::ControlCharacter { .. })));
    }
    #[test]
    fn bounded_string_refuses_escape_byte() {
        assert!(matches!(
            BoundedString::new("red\u{1b}[31m"),
            Err(SchemaError::ControlCharacter { .. })
        ));
    }
    #[test]
    fn bounded_string_refuses_tab() {
        assert!(matches!(BoundedString::new("a\tb"), Err(SchemaError::ControlCharacter { .. })));
    }
    #[test]
    fn bounded_string_refuses_nul() {
        assert!(matches!(BoundedString::new("a\0b"), Err(SchemaError::ControlCharacter { .. })));
    }
    #[test]
    fn bounded_string_allows_unicode_text() {
        assert!(BoundedString::new("拠点 · κόμβος · nœud").is_ok());
    }
    #[test]
    fn bounded_string_ordering_is_stable() {
        let a = BoundedString::new("a").unwrap();
        let b = BoundedString::new("b").unwrap();
        assert!(a < b);
    }

    // ── CorrelationId ──────────────────────────────────────────────────────
    #[test]
    fn correlation_id_roundtrips() {
        assert_eq!(CorrelationId::new("req-42").unwrap().as_str(), "req-42");
    }
    #[test]
    fn correlation_id_inherits_bounds() {
        assert!(CorrelationId::new(&"x".repeat(MAX_TEXT_LEN + 1)).is_err());
        assert!(CorrelationId::new("a\nb").is_err());
        assert!(CorrelationId::new("").is_err());
    }

    // ── RecordBuilder bounds ───────────────────────────────────────────────
    #[test]
    fn builder_produces_schema_v1_record() {
        let r = draft().build();
        assert_eq!(r.schema, SCHEMA_NAME);
        assert_eq!(accept_schema(&r.schema).unwrap(), 1);
    }
    #[test]
    fn builder_carries_mandatory_dimensions() {
        let r = draft().build();
        assert_eq!(r.wall_time_ms, 1_000);
        assert_eq!(r.monotonic_nanos, 42);
        assert_eq!(r.level, Level::Info);
        assert_eq!(r.phase, Phase::P2);
        assert_eq!(r.component.as_str(), "daemon");
        assert_eq!(r.operation.as_str(), "api.dispatch");
        assert_eq!(r.outcome, Outcome::Ok);
    }
    #[test]
    fn builder_refuses_bad_component() {
        assert!(RecordBuilder::new(0, 0, Level::Info, Phase::P1, "", "op", Outcome::Ok).is_err());
    }
    #[test]
    fn builder_refuses_bad_operation() {
        assert!(
            RecordBuilder::new(0, 0, Level::Info, Phase::P1, "c", "a\nb", Outcome::Ok).is_err()
        );
    }
    #[test]
    fn builder_accepts_up_to_max_fields() {
        let mut b = draft();
        for i in 0..MAX_FIELDS {
            b = b.field(&format!("k{i}"), ObservationField::U64(i as u64)).unwrap();
        }
        assert_eq!(b.build().fields.len(), MAX_FIELDS);
    }
    #[test]
    fn builder_refuses_field_seventeen() {
        let mut b = draft();
        for i in 0..MAX_FIELDS {
            b = b.field(&format!("k{i}"), ObservationField::Bool(true)).unwrap();
        }
        assert_eq!(
            b.field("overflow", ObservationField::Bool(true)).unwrap_err(),
            SchemaError::TooManyFields
        );
    }
    #[test]
    fn builder_refuses_unbounded_field_key() {
        assert!(draft().field(&"k".repeat(MAX_TEXT_LEN + 1), ObservationField::U64(1)).is_err());
    }
    #[test]
    fn builder_reason_is_bounded() {
        assert!(draft().reason(&"r".repeat(MAX_TEXT_LEN + 1)).is_err());
        let r = draft().reason("frame_too_large").unwrap().build();
        assert_eq!(r.reason_code.unwrap().as_str(), "frame_too_large");
    }
    #[test]
    fn builder_correlation_is_attached() {
        let r = draft().correlation(CorrelationId::new("req-9").unwrap()).build();
        assert_eq!(r.correlation.unwrap().as_str(), "req-9");
    }

    // ── JSONL rendering (OBS-LOG-001, OBS-DATA-008) ────────────────────────
    #[test]
    fn jsonl_line_has_no_interior_newline() {
        let line = draft()
            .field("bytes", ObservationField::U64(512))
            .unwrap()
            .build()
            .to_jsonl_line()
            .unwrap();
        assert!(!line.contains('\n'));
    }
    #[test]
    fn jsonl_line_is_one_complete_json_object() {
        let line = draft().build().to_jsonl_line().unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["schema"], SCHEMA_NAME);
        assert_eq!(v["level"], "info");
        assert_eq!(v["phase"], "p2");
        assert_eq!(v["outcome"], "ok");
    }
    #[test]
    fn jsonl_escapes_quotes_structurally() {
        let line = draft()
            .field("note", ObservationField::Text(BoundedString::new("say \"hi\"").unwrap()))
            .unwrap()
            .build()
            .to_jsonl_line()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["fields"][0][1]["text"], "say \"hi\"");
    }
    #[test]
    fn jsonl_omits_absent_optionals() {
        let line = draft().build().to_jsonl_line().unwrap();
        assert!(!line.contains("reason_code"));
        assert!(!line.contains("correlation"));
    }
    #[test]
    fn record_roundtrips_through_serde() {
        let r = draft()
            .reason("ok")
            .unwrap()
            .correlation(CorrelationId::new("c-1").unwrap())
            .field("n", ObservationField::I64(-3))
            .unwrap()
            .build();
        let line = r.to_jsonl_line().unwrap();
        let back: ObservationRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(back, r);
    }
    #[test]
    fn deserialized_foreign_major_is_detectable() {
        // A hostile/foreign record claiming v2 parses as data but accept_schema refuses it.
        let mut r = draft().build();
        r.schema = "lattice.observe.v2".to_string();
        let line = serde_json::to_string(&r).unwrap();
        let back: ObservationRecord = serde_json::from_str(&line).unwrap();
        assert!(accept_schema(&back.schema).is_err());
    }

    // ── field scalar variants ──────────────────────────────────────────────
    #[test]
    fn all_scalar_variants_serialize() {
        let r = draft()
            .field("u", ObservationField::U64(u64::MAX))
            .unwrap()
            .field("i", ObservationField::I64(i64::MIN))
            .unwrap()
            .field("f", ObservationField::F64(0.5))
            .unwrap()
            .field("b", ObservationField::Bool(false))
            .unwrap()
            .field("t", ObservationField::Text(BoundedString::new("x").unwrap()))
            .unwrap()
            .field("d", ObservationField::DurationNanos(1_500))
            .unwrap()
            .build();
        let line = r.to_jsonl_line().unwrap();
        let back: ObservationRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(back.fields.len(), 6);
    }
    #[test]
    fn duration_field_is_nanos_u64() {
        let line = draft()
            .field("d", ObservationField::DurationNanos(42))
            .unwrap()
            .build()
            .to_jsonl_line()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["fields"][0][1]["duration_nanos"], 42);
    }

    // ── closed vocabularies ────────────────────────────────────────────────
    #[test]
    fn levels_serialize_snake_case() {
        for (l, s) in [
            (Level::Debug, "\"debug\""),
            (Level::Info, "\"info\""),
            (Level::Warn, "\"warn\""),
            (Level::Error, "\"error\""),
        ] {
            assert_eq!(serde_json::to_string(&l).unwrap(), s);
        }
    }
    #[test]
    fn phases_cover_p0_through_substrate() {
        let all = [
            Phase::P0,
            Phase::P1,
            Phase::P2,
            Phase::P3,
            Phase::P4,
            Phase::P5,
            Phase::P6,
            Phase::P7,
            Phase::P8,
            Phase::Substrate,
        ];
        let mut rendered: Vec<String> =
            all.iter().map(|p| serde_json::to_string(p).unwrap()).collect();
        rendered.dedup();
        assert_eq!(rendered.len(), 10, "every phase renders distinctly");
        assert_eq!(rendered[9], "\"substrate\"");
    }
    #[test]
    fn outcomes_include_unknown_and_degraded() {
        assert_eq!(serde_json::to_string(&Outcome::Unknown).unwrap(), "\"unknown\"");
        assert_eq!(serde_json::to_string(&Outcome::Degraded).unwrap(), "\"degraded\"");
    }
    #[test]
    fn unknown_level_string_refuses_to_deserialize() {
        assert!(serde_json::from_str::<Level>("\"fatal\"").is_err());
    }
    #[test]
    fn unknown_outcome_string_refuses_to_deserialize() {
        assert!(serde_json::from_str::<Outcome>("\"green\"").is_err());
    }
    #[test]
    fn unknown_phase_string_refuses_to_deserialize() {
        assert!(serde_json::from_str::<Phase>("\"p9\"").is_err());
    }
    #[test]
    fn bounded_string_refuses_to_deserialize_control_chars() {
        // Deserialization routes through TryFrom<String>: hostile text cannot
        // materialize as a BoundedString at all (OBS-SEC-004).
        assert!(serde_json::from_str::<BoundedString>("\"a\\nb\"").is_err());
    }
    #[test]
    fn bounded_string_refuses_to_deserialize_over_length() {
        let long = format!("\"{}\"", "x".repeat(MAX_TEXT_LEN + 1));
        assert!(serde_json::from_str::<BoundedString>(&long).is_err());
    }
    #[test]
    fn bounded_string_refuses_to_deserialize_empty() {
        assert!(serde_json::from_str::<BoundedString>("\"\"").is_err());
    }
    #[test]
    fn hostile_record_line_with_control_chars_fails_deserialization_entirely() {
        // A forged JSONL line whose component embeds an ANSI escape byte (via
        // the JSON \u001b escape, decoding to a REAL control character) must
        // fail at the record level via TryFrom validation, not silently
        // produce a valid record.
        let line = "{\"schema\":\"lattice.observe.v1\",\"wall_time_ms\":0,\"monotonic_nanos\":0,\"level\":\"info\",\"phase\":\"p1\",\"component\":\"a\\u001b[31m\",\"operation\":\"op\",\"outcome\":\"ok\",\"fields\":[]}";
        assert!(serde_json::from_str::<ObservationRecord>(line).is_err());
    }
}
