//! [`MissingFieldFinding`] — the typed record [`crate::parse::parse_runbook_toml`]
//! and [`crate::indexer::index_dir`] emit when a runbook TOML document is
//! missing a field the fixed 8-field schema requires (`authority` ·
//! `boundary` · `preconditions` · `steps` · `verification` · `receipt` ·
//! `rollback` · `abort`), or when a conditionally-required field (e.g. a
//! non-idempotent step's `marker`) is absent.
//!
//! A finding is emitted for a field whose key is entirely absent from the
//! document *or* whose string value is blank/whitespace-only — `ll-runbook`
//! treats a blank declared value as no better than an absent one, mirroring
//! `ll-core`'s own `actor`/`action` blank-is-missing rule.

use serde::Serialize;

/// One missing (or blank) required field, found while parsing a runbook
/// TOML document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MissingFieldFinding {
    /// The document this finding came from (a file path, or a caller-chosen
    /// label for an inline fixture).
    pub source: String,
    /// The schema section the missing field belongs to (e.g. `"authority"`,
    /// `"steps[2]"`, `"root"`).
    pub section: String,
    /// The missing (or blank) field's name (e.g. `"who"`, `"action"`).
    pub field: &'static str,
}

impl MissingFieldFinding {
    /// Builds a new finding.
    #[must_use]
    pub fn new(source: impl Into<String>, section: impl Into<String>, field: &'static str) -> Self {
        Self {
            source: source.into(),
            section: section.into(),
            field,
        }
    }
}

impl std::fmt::Display for MissingFieldFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: missing required field '{}' in section '{}'",
            self.source, self.field, self.section
        )
    }
}

#[cfg(test)]
mod tests {
    use super::MissingFieldFinding;

    #[test]
    fn new_populates_all_fields() {
        let finding = MissingFieldFinding::new("stack-recover.toml", "authority", "who");
        assert_eq!(finding.source, "stack-recover.toml");
        assert_eq!(finding.section, "authority");
        assert_eq!(finding.field, "who");
    }

    #[test]
    fn display_names_source_field_and_section() {
        let finding = MissingFieldFinding::new("f.toml", "boundary", "scope");
        let text = finding.to_string();
        assert!(text.contains("f.toml"));
        assert!(text.contains("scope"));
        assert!(text.contains("boundary"));
    }

    #[test]
    fn equality_is_structural() {
        let a = MissingFieldFinding::new("f.toml", "authority", "who");
        let b = MissingFieldFinding::new("f.toml", "authority", "who");
        assert_eq!(a, b);
        let c = MissingFieldFinding::new("f.toml", "authority", "role");
        assert_ne!(a, c);
    }

    #[test]
    fn accepts_owned_and_borrowed_source_and_section() {
        let owned = MissingFieldFinding::new(String::from("f.toml"), String::from("root"), "id");
        let borrowed = MissingFieldFinding::new("f.toml", "root", "id");
        assert_eq!(owned, borrowed);
    }

    #[test]
    fn serializes_to_json_with_expected_keys() {
        let finding = MissingFieldFinding::new("f.toml", "steps[0]", "description");
        let json = serde_json::to_string(&finding).expect("serializes");
        assert!(json.contains("\"source\":\"f.toml\""));
        assert!(json.contains("\"section\":\"steps[0]\""));
        assert!(json.contains("\"field\":\"description\""));
    }
}
