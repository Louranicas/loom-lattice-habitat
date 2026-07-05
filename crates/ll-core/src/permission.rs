//! `permission_class` values for `lattice.receipt.v1`, mirroring the vendored
//! `fable.receipt.v1` base schema's `permission_class` enum exactly.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// The permission class a receipted action belongs to.
///
/// Values mirror `schemas/fable-receipt.schema.json`'s `permission_class`
/// enum (`read`, `local_write`, `process_control`, `external_write`,
/// `armed`, `evolution_apply`) exactly — `lattice.receipt.v1` does not
/// extend this enum, only the envelope around it (`bay_id`/`loom_id`/
/// `seat_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionClass {
    /// Read-only access; auto-approved, never mutates state.
    Read,
    /// A local, reversible write (e.g. a workspace file, a local DB row).
    LocalWrite,
    /// Starting, stopping, or signaling a process.
    ProcessControl,
    /// A write that crosses the lattice boundary (network, remote service).
    ExternalWrite,
    /// An action gated behind an explicit `factory.authorize.*`-style arming
    /// key.
    Armed,
    /// An armed-apply step of the evolution loop (`GATE-LL-10`, post-MVP).
    EvolutionApply,
}

impl PermissionClass {
    /// Returns the canonical wire string for this permission class.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::LocalWrite => "local_write",
            Self::ProcessControl => "process_control",
            Self::ExternalWrite => "external_write",
            Self::Armed => "armed",
            Self::EvolutionApply => "evolution_apply",
        }
    }

    /// Parses a permission class from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidPermissionClass`] if `s` is not one of the
    /// six canonical wire strings.
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        match s {
            "read" => Ok(Self::Read),
            "local_write" => Ok(Self::LocalWrite),
            "process_control" => Ok(Self::ProcessControl),
            "external_write" => Ok(Self::ExternalWrite),
            "armed" => Ok(Self::Armed),
            "evolution_apply" => Ok(Self::EvolutionApply),
            other => Err(CoreError::InvalidPermissionClass(other.to_string())),
        }
    }

    /// Returns `true` if this permission class requires an arming key before
    /// the action it labels may execute (`Armed` or `EvolutionApply`).
    #[must_use]
    pub fn requires_arming(self) -> bool {
        matches!(self, Self::Armed | Self::EvolutionApply)
    }
}

impl std::fmt::Display for PermissionClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::PermissionClass;

    const ALL: [PermissionClass; 6] = [
        PermissionClass::Read,
        PermissionClass::LocalWrite,
        PermissionClass::ProcessControl,
        PermissionClass::ExternalWrite,
        PermissionClass::Armed,
        PermissionClass::EvolutionApply,
    ];

    #[test]
    fn as_str_matches_fable_schema_enum_strings() {
        let expected = [
            "read",
            "local_write",
            "process_control",
            "external_write",
            "armed",
            "evolution_apply",
        ];
        for (variant, expected_str) in ALL.iter().zip(expected) {
            assert_eq!(variant.as_str(), expected_str);
        }
    }

    #[test]
    fn parse_roundtrips_every_variant() {
        for variant in ALL {
            let parsed = PermissionClass::parse(variant.as_str()).expect("valid string parses");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn parse_rejects_unknown_string() {
        let err = PermissionClass::parse("not_a_class").expect_err("must fail");
        assert_eq!(
            err,
            crate::error::CoreError::InvalidPermissionClass("not_a_class".to_string())
        );
    }

    #[test]
    fn parse_is_case_sensitive() {
        assert!(PermissionClass::parse("Read").is_err());
    }

    #[test]
    fn serde_json_uses_snake_case_wire_strings() {
        let json = serde_json::to_string(&PermissionClass::LocalWrite).expect("serialize");
        assert_eq!(json, "\"local_write\"");
        let json = serde_json::to_string(&PermissionClass::EvolutionApply).expect("serialize");
        assert_eq!(json, "\"evolution_apply\"");
    }

    #[test]
    fn serde_json_roundtrips_every_variant() {
        for variant in ALL {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: PermissionClass = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn serde_json_rejects_unknown_variant() {
        let result: Result<PermissionClass, _> = serde_json::from_str("\"not_a_class\"");
        assert!(result.is_err());
    }

    #[test]
    fn requires_arming_is_true_only_for_armed_and_evolution_apply() {
        assert!(!PermissionClass::Read.requires_arming());
        assert!(!PermissionClass::LocalWrite.requires_arming());
        assert!(!PermissionClass::ProcessControl.requires_arming());
        assert!(!PermissionClass::ExternalWrite.requires_arming());
        assert!(PermissionClass::Armed.requires_arming());
        assert!(PermissionClass::EvolutionApply.requires_arming());
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", PermissionClass::ProcessControl), "process_control");
    }

    #[test]
    fn variants_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for variant in ALL {
            assert!(seen.insert(variant), "duplicate variant in ALL");
        }
        assert_eq!(seen.len(), 6);
    }
}
