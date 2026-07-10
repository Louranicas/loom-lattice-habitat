//! The single error type returned by every fallible top-level `ll-fabric`
//! operation ([`crate::runner`], [`crate::store`]): a thin composition over
//! each module's own leaf error type, plus the one error this crate mints
//! itself — [`FabricError::ScannerDefect`], the typed, red (never a
//! warning) refusal an unpinned or drifted pattern earns by reaching a
//! [`crate::context::RunContext::Gate`] context.

use thiserror::Error;

use crate::inventory::InventoryError;
use crate::model::ModelError;
use crate::pattern::PatternError;
use crate::pins::PinError;

/// The single error type returned by every fallible top-level `ll-fabric`
/// operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FabricError {
    /// A malformed pattern name/body (propagated from [`crate::pattern`]).
    #[error(transparent)]
    Pattern(#[from] PatternError),
    /// A pattern-inventory filesystem/parse failure (propagated from
    /// [`crate::inventory`]).
    #[error(transparent)]
    Inventory(#[from] InventoryError),
    /// A pin-set filesystem/parse/format failure (propagated from
    /// [`crate::pins`]).
    #[error(transparent)]
    Pin(#[from] PinError),
    /// A model invocation failure (propagated from [`crate::model`]).
    #[error(transparent)]
    Model(#[from] ModelError),
    /// `name` is not present in the loaded pattern inventory.
    #[error("pattern '{0}' is not present in the loaded pattern inventory")]
    UnknownPattern(String),
    /// An unpinned or drifted pattern reached a
    /// [`crate::context::RunContext::Gate`] context — a scanner defect
    /// (typed, red), never a silent warning. The advisory-until-source-
    /// verified law: a pattern may run unpinned ONLY in a
    /// [`crate::context::RunContext::Advisory`] context.
    #[error(
        "SCANNER DEFECT: pattern '{pattern}' is {pin_state} and cannot run in a gate context \
         (advisory-until-source-verified law — pin it in pins.toml, or run it in an advisory context)"
    )]
    ScannerDefect {
        /// The offending pattern's name.
        pattern: String,
        /// The pattern's pin-state diagnostic (`"unpinned"` or
        /// `"drifted"` — never `"pinned"`, since a pinned pattern never
        /// reaches this variant).
        pin_state: String,
    },
    /// Minting or appending the provenance receipt failed at the `ll-core`
    /// layer.
    #[error(transparent)]
    Core(#[from] ll_core::CoreError),
}

#[cfg(test)]
mod tests {
    use super::FabricError;
    use crate::inventory::InventoryError;
    use crate::model::ModelError;
    use crate::pattern::PatternError;
    use crate::pins::PinError;

    #[test]
    fn pattern_error_converts_via_from() {
        let source = PatternError::EmptyName;
        let err: FabricError = source.clone().into();
        assert_eq!(err, FabricError::Pattern(source));
    }

    #[test]
    fn inventory_error_converts_via_from() {
        let source = InventoryError::ReadDir {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let err: FabricError = source.clone().into();
        assert_eq!(err, FabricError::Inventory(source));
    }

    #[test]
    fn pin_error_converts_via_from() {
        let source = PinError::Read {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let err: FabricError = source.clone().into();
        assert_eq!(err, FabricError::Pin(source));
    }

    #[test]
    fn model_error_converts_via_from() {
        let source = ModelError::Refused {
            model_id: "m".to_string(),
            pattern: "p".to_string(),
            reason: "r".to_string(),
        };
        let err: FabricError = source.clone().into();
        assert_eq!(err, FabricError::Model(source));
    }

    #[test]
    fn core_error_converts_via_from() {
        let source = ll_core::CoreError::EmptyChain;
        let err: FabricError = source.clone().into();
        assert_eq!(err, FabricError::Core(source));
    }

    #[test]
    fn scanner_defect_display_names_the_pattern_and_pin_state() {
        let err = FabricError::ScannerDefect {
            pattern: "summarize".to_string(),
            pin_state: "unpinned".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("summarize"));
        assert!(text.contains("unpinned"));
        assert!(text.contains("SCANNER DEFECT"));
    }

    #[test]
    fn unknown_pattern_display_names_the_pattern() {
        let err = FabricError::UnknownPattern("ghost".to_string());
        assert!(err.to_string().contains("ghost"));
    }

    #[test]
    fn distinct_variants_are_not_equal() {
        let a = FabricError::UnknownPattern("x".to_string());
        let b = FabricError::ScannerDefect {
            pattern: "x".to_string(),
            pin_state: "unpinned".to_string(),
        };
        assert_ne!(a, b);
    }
}
