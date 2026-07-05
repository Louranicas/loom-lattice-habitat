//! The render kit's single error type — every pure `state -> frame`
//! function that can refuse to render returns this.

use thiserror::Error;

/// Errors the render kit's pure functions can return.
///
/// Every variant here represents a **module bug**, never a degraded
/// runtime condition (degraded/stale data renders honestly via
/// [`crate::renderkit::staleness::Staleness`] and
/// [`crate::renderkit::spine::DaemonState`] instead of erroring).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RenderError {
    /// An active alarm referenced an id absent from the module's
    /// [`crate::contract::ModuleContract`] — the mandatory ISA-18.2 alarm
    /// table law (`DESIGN_P1.md` T1.2: "unregistered alarm FAILS a test").
    #[error("alarm id `{0}` is not registered in the module's ISA-18.2 alarm table")]
    UnregisteredAlarm(String),
    /// A module tried to render more actionable rows than the Universal
    /// Spine format's per-module budget allows.
    #[error(
        "module supplied {given} actionable rows, exceeding the {max}-row \
         Universal Spine budget"
    )]
    TooManyRows {
        /// How many rows the module actually supplied.
        given: usize,
        /// The maximum permitted row count.
        max: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::RenderError;

    #[test]
    fn unregistered_alarm_display_names_the_offending_id() {
        let err = RenderError::UnregisteredAlarm("ghost".to_string());
        assert!(format!("{err}").contains("ghost"));
    }

    #[test]
    fn too_many_rows_display_names_both_counts() {
        let err = RenderError::TooManyRows { given: 12, max: 9 };
        let text = format!("{err}");
        assert!(text.contains("12"));
        assert!(text.contains('9'));
    }

    #[test]
    fn variants_are_distinguishable_by_equality() {
        let a = RenderError::UnregisteredAlarm("x".to_string());
        let b = RenderError::UnregisteredAlarm("x".to_string());
        let c = RenderError::UnregisteredAlarm("y".to_string());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn too_many_rows_equality_compares_both_fields() {
        let a = RenderError::TooManyRows { given: 10, max: 9 };
        let b = RenderError::TooManyRows { given: 10, max: 9 };
        let c = RenderError::TooManyRows { given: 11, max: 9 };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn different_variants_are_not_equal() {
        let a = RenderError::UnregisteredAlarm("x".to_string());
        let b = RenderError::TooManyRows { given: 1, max: 9 };
        assert_ne!(a, b);
    }
}
