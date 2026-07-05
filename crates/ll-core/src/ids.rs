//! Typed identifiers for `lattice.receipt.v1` and the wider lattice: `BayId`,
//! `LoomId`, `SeatId`, `ReceiptId`. Each wraps a validated `String` so an
//! identifier's provenance (which kind of thing it names) is checked once,
//! at construction, rather than re-validated ad hoc at every call site.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Maximum byte length of any typed lattice identifier.
pub(crate) const MAX_ID_LEN: usize = 128;

/// Validates the shared lattice-identifier charset rule: 1-128 bytes,
/// starting with an ASCII alphanumeric character, containing only ASCII
/// alphanumerics plus `-`, `_`, `.`, `:` (colon supports hierarchical slugs
/// such as `"bay:command"`).
pub(crate) fn validate_id(kind: &'static str, raw: &str) -> Result<String, CoreError> {
    if raw.is_empty() {
        return Err(CoreError::EmptyId { kind });
    }
    if raw.len() > MAX_ID_LEN {
        return Err(CoreError::IdTooLong {
            kind,
            value: raw.to_string(),
            len: raw.len(),
            max: MAX_ID_LEN,
        });
    }
    let starts_alnum = raw.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    if !starts_alnum {
        return Err(CoreError::InvalidIdStart {
            kind,
            value: raw.to_string(),
        });
    }
    if let Some((pos, ch)) = raw
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')))
    {
        return Err(CoreError::InvalidIdChar {
            kind,
            value: raw.to_string(),
            ch,
            pos,
        });
    }
    Ok(raw.to_string())
}

/// A typed identifier for a Loom Bay (`bay_id`), e.g. `"bay:command"`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BayId(String);

impl BayId {
    /// Builds a new `BayId`, validating the lattice identifier charset.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `raw` is empty, exceeds the maximum
    /// identifier length, starts with a non-alphanumeric character, or
    /// contains a character outside the allowed identifier charset.
    pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
        let raw = raw.into();
        validate_id("bay_id", &raw).map(Self)
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BayId {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<BayId> for String {
    fn from(value: BayId) -> Self {
        value.0
    }
}

impl fmt::Display for BayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A typed identifier for a Loom (`loom_id`), e.g. `"loom-042"`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LoomId(String);

impl LoomId {
    /// Builds a new `LoomId`, validating the lattice identifier charset.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `raw` is empty, exceeds the maximum
    /// identifier length, starts with a non-alphanumeric character, or
    /// contains a character outside the allowed identifier charset.
    pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
        let raw = raw.into();
        validate_id("loom_id", &raw).map(Self)
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for LoomId {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<LoomId> for String {
    fn from(value: LoomId) -> Self {
        value.0
    }
}

impl fmt::Display for LoomId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A typed identifier for a lattice seat (`seat_id`), e.g. `"seat-1"`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SeatId(String);

impl SeatId {
    /// Builds a new `SeatId`, validating the lattice identifier charset.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `raw` is empty, exceeds the maximum
    /// identifier length, starts with a non-alphanumeric character, or
    /// contains a character outside the allowed identifier charset.
    pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
        let raw = raw.into();
        validate_id("seat_id", &raw).map(Self)
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SeatId {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SeatId> for String {
    fn from(value: SeatId) -> Self {
        value.0
    }
}

impl fmt::Display for SeatId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A typed identifier for a receipt (`id`), e.g. `"receipt-0001"`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReceiptId(String);

impl ReceiptId {
    /// Builds a new `ReceiptId`, validating the lattice identifier charset.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `raw` is empty, exceeds the maximum
    /// identifier length, starts with a non-alphanumeric character, or
    /// contains a character outside the allowed identifier charset.
    pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
        let raw = raw.into();
        validate_id("receipt_id", &raw).map(Self)
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReceiptId {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ReceiptId> for String {
    fn from(value: ReceiptId) -> Self {
        value.0
    }
}

impl fmt::Display for ReceiptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{BayId, LoomId, ReceiptId, SeatId};
    use crate::error::CoreError;

    #[test]
    fn bay_id_accepts_simple_slug() {
        let id = BayId::new("bay-command").expect("valid id");
        assert_eq!(id.as_str(), "bay-command");
    }

    #[test]
    fn bay_id_accepts_hierarchical_colon_slug() {
        let id = BayId::new("bay:command:dev").expect("valid id");
        assert_eq!(id.as_str(), "bay:command:dev");
    }

    #[test]
    fn bay_id_rejects_empty() {
        let err = BayId::new("").expect_err("empty id must fail");
        assert_eq!(err, CoreError::EmptyId { kind: "bay_id" });
    }

    #[test]
    fn bay_id_rejects_too_long() {
        let raw = "a".repeat(129);
        let err = BayId::new(raw.clone()).expect_err("129-byte id must fail");
        assert_eq!(
            err,
            CoreError::IdTooLong {
                kind: "bay_id",
                value: raw,
                len: 129,
                max: 128
            }
        );
    }

    #[test]
    fn bay_id_accepts_max_length() {
        let raw = "a".repeat(128);
        assert!(BayId::new(raw).is_ok());
    }

    #[test]
    fn bay_id_rejects_leading_hyphen() {
        let err = BayId::new("-bay").expect_err("must start alnum");
        assert_eq!(
            err,
            CoreError::InvalidIdStart {
                kind: "bay_id",
                value: "-bay".to_string()
            }
        );
    }

    #[test]
    fn bay_id_rejects_whitespace() {
        let err = BayId::new("bay command").expect_err("space is disallowed");
        assert_eq!(
            err,
            CoreError::InvalidIdChar {
                kind: "bay_id",
                value: "bay command".to_string(),
                ch: ' ',
                pos: 3
            }
        );
    }

    #[test]
    fn bay_id_rejects_slash() {
        let err = BayId::new("bay/dev").expect_err("slash is disallowed");
        assert_eq!(
            err,
            CoreError::InvalidIdChar {
                kind: "bay_id",
                value: "bay/dev".to_string(),
                ch: '/',
                pos: 3
            }
        );
    }

    #[test]
    fn bay_id_json_roundtrip() {
        let id = BayId::new("bay-command").expect("valid id");
        let json = serde_json::to_string(&id).expect("serialize");
        assert_eq!(json, "\"bay-command\"");
        let back: BayId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, id);
    }

    #[test]
    fn bay_id_json_rejects_invalid_on_deserialize() {
        let result: Result<BayId, _> = serde_json::from_str("\"\"");
        assert!(result.is_err());
    }

    #[test]
    fn bay_id_display_matches_as_str() {
        let id = BayId::new("bay-command").expect("valid id");
        assert_eq!(format!("{id}"), id.as_str());
    }

    #[test]
    fn bay_id_ordering_is_lexicographic() {
        let a = BayId::new("bay-a").expect("valid");
        let b = BayId::new("bay-b").expect("valid");
        assert!(a < b);
    }

    #[test]
    fn loom_id_accepts_and_reports_its_own_kind_on_error() {
        let err = LoomId::new("").expect_err("empty id must fail");
        assert_eq!(err, CoreError::EmptyId { kind: "loom_id" });
        assert!(LoomId::new("loom-042").is_ok());
    }

    #[test]
    fn loom_id_rejects_bad_char_with_own_kind() {
        let err = LoomId::new("loom!042").expect_err("bang disallowed");
        assert_eq!(
            err,
            CoreError::InvalidIdChar {
                kind: "loom_id",
                value: "loom!042".to_string(),
                ch: '!',
                pos: 4
            }
        );
    }

    #[test]
    fn seat_id_accepts_and_reports_its_own_kind_on_error() {
        let err = SeatId::new("").expect_err("empty id must fail");
        assert_eq!(err, CoreError::EmptyId { kind: "seat_id" });
        assert!(SeatId::new("seat-1").is_ok());
    }

    #[test]
    fn seat_id_distinct_type_from_bay_id() {
        // Compile-time property: this test exists to keep the two newtypes
        // from silently unifying (e.g. via an incautious future refactor to
        // a single generic `LatticeId<K>` that erases the distinction).
        let seat = SeatId::new("seat-1").expect("valid");
        let bay = BayId::new("seat-1").expect("valid");
        assert_eq!(seat.as_str(), bay.as_str());
    }

    #[test]
    fn receipt_id_accepts_and_reports_its_own_kind_on_error() {
        let err = ReceiptId::new("").expect_err("empty id must fail");
        assert_eq!(err, CoreError::EmptyId { kind: "receipt_id" });
        assert!(ReceiptId::new("receipt-0001").is_ok());
    }

    #[test]
    fn receipt_id_rejects_dot_leading_but_accepts_dot_internal() {
        let err = ReceiptId::new(".receipt").expect_err("must start alnum");
        assert_eq!(
            err,
            CoreError::InvalidIdStart {
                kind: "receipt_id",
                value: ".receipt".to_string()
            }
        );
        assert!(ReceiptId::new("receipt.0001").is_ok());
    }

    #[test]
    fn ids_are_hashable_for_set_membership() {
        use std::collections::HashSet;
        let mut set: HashSet<ReceiptId> = HashSet::new();
        set.insert(ReceiptId::new("r-1").expect("valid"));
        set.insert(ReceiptId::new("r-1").expect("valid"));
        set.insert(ReceiptId::new("r-2").expect("valid"));
        assert_eq!(set.len(), 2);
    }
}
