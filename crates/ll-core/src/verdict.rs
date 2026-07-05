//! `verdict` values for `lattice.receipt.v1`, mirroring the vendored
//! `fable.receipt.v1` base schema's `verdict` enum exactly.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// The outcome a receipt records for its receipted action.
///
/// Values mirror `schemas/fable-receipt.schema.json`'s `verdict` enum
/// (`pass`, `fail`, `partial`, `skipped`, `blocked`) exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The receipted action fully succeeded.
    Pass,
    /// The receipted action failed.
    Fail,
    /// The receipted action partially succeeded.
    Partial,
    /// The receipted action was intentionally skipped.
    Skipped,
    /// The receipted action was blocked before it could run.
    Blocked,
}

impl Verdict {
    /// Returns the canonical wire string for this verdict.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Partial => "partial",
            Self::Skipped => "skipped",
            Self::Blocked => "blocked",
        }
    }

    /// Parses a verdict from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidVerdict`] if `s` is not one of the five
    /// canonical wire strings.
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        match s {
            "pass" => Ok(Self::Pass),
            "fail" => Ok(Self::Fail),
            "partial" => Ok(Self::Partial),
            "skipped" => Ok(Self::Skipped),
            "blocked" => Ok(Self::Blocked),
            other => Err(CoreError::InvalidVerdict(other.to_string())),
        }
    }

    /// Returns `true` if this verdict represents a green (fully successful)
    /// outcome. Only [`Verdict::Pass`] is green — the habitat's
    /// "no-green-without-receipt" law treats `partial` as non-green.
    #[must_use]
    pub fn is_green(self) -> bool {
        matches!(self, Self::Pass)
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::Verdict;

    const ALL: [Verdict; 5] = [
        Verdict::Pass,
        Verdict::Fail,
        Verdict::Partial,
        Verdict::Skipped,
        Verdict::Blocked,
    ];

    #[test]
    fn as_str_matches_fable_schema_enum_strings() {
        let expected = ["pass", "fail", "partial", "skipped", "blocked"];
        for (variant, expected_str) in ALL.iter().zip(expected) {
            assert_eq!(variant.as_str(), expected_str);
        }
    }

    #[test]
    fn parse_roundtrips_every_variant() {
        for variant in ALL {
            assert_eq!(Verdict::parse(variant.as_str()).expect("valid"), variant);
        }
    }

    #[test]
    fn parse_rejects_unknown_string() {
        let err = Verdict::parse("maybe").expect_err("must fail");
        assert_eq!(err, crate::error::CoreError::InvalidVerdict("maybe".to_string()));
    }

    #[test]
    fn parse_is_case_sensitive() {
        assert!(Verdict::parse("Pass").is_err());
    }

    #[test]
    fn serde_json_uses_snake_case_wire_strings() {
        let json = serde_json::to_string(&Verdict::Skipped).expect("serialize");
        assert_eq!(json, "\"skipped\"");
    }

    #[test]
    fn serde_json_roundtrips_every_variant() {
        for variant in ALL {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: Verdict = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn only_pass_is_green() {
        assert!(Verdict::Pass.is_green());
        assert!(!Verdict::Fail.is_green());
        assert!(!Verdict::Partial.is_green());
        assert!(!Verdict::Skipped.is_green());
        assert!(!Verdict::Blocked.is_green());
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", Verdict::Blocked), "blocked");
    }

    #[test]
    fn variants_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for variant in ALL {
            assert!(seen.insert(variant), "duplicate variant in ALL");
        }
        assert_eq!(seen.len(), 5);
    }
}
