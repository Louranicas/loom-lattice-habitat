//! [`RunContext`] — where a fabric pattern run is happening: a `Gate`
//! context (an automated quality-gate/CI path) that MUST refuse an
//! unpinned/drifted pattern as a scanner defect, or an `Advisory` context (a
//! human-directed, exploratory run) that MAY run an unpinned pattern, but
//! only ever with its receipt's provenance honestly marked `"advisory"` —
//! never silently upgraded to look pinned.

use std::fmt;

/// Where a fabric pattern run originates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunContext {
    /// An automated gate/CI path. An unpinned or drifted pattern reaching
    /// this context is refused before any model call — a scanner defect
    /// ([`crate::error::FabricError::ScannerDefect`]), never a warning.
    Gate,
    /// A human-directed advisory/exploratory path. An unpinned pattern may
    /// run here, but its receipt is marked `provenance = "advisory"`.
    Advisory,
}

impl RunContext {
    /// Returns `true` only for [`RunContext::Gate`].
    #[must_use]
    pub fn is_gate(self) -> bool {
        matches!(self, Self::Gate)
    }

    /// Returns `true` only for [`RunContext::Advisory`].
    #[must_use]
    pub fn is_advisory(self) -> bool {
        matches!(self, Self::Advisory)
    }

    /// Returns the canonical wire string for this context.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Advisory => "advisory",
        }
    }
}

impl fmt::Display for RunContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::RunContext;

    #[test]
    fn gate_is_gate_and_not_advisory() {
        assert!(RunContext::Gate.is_gate());
        assert!(!RunContext::Gate.is_advisory());
    }

    #[test]
    fn advisory_is_advisory_and_not_gate() {
        assert!(RunContext::Advisory.is_advisory());
        assert!(!RunContext::Advisory.is_gate());
    }

    #[test]
    fn as_str_matches_canonical_wire_strings() {
        assert_eq!(RunContext::Gate.as_str(), "gate");
        assert_eq!(RunContext::Advisory.as_str(), "advisory");
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", RunContext::Gate), "gate");
        assert_eq!(format!("{}", RunContext::Advisory), "advisory");
    }

    #[test]
    fn is_copy_and_equality_holds_after_copy() {
        let a = RunContext::Gate;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn gate_and_advisory_are_distinct() {
        assert_ne!(RunContext::Gate, RunContext::Advisory);
    }

    #[test]
    fn is_hashable_for_set_membership() {
        use std::collections::HashSet;
        let mut set: HashSet<RunContext> = HashSet::new();
        set.insert(RunContext::Gate);
        set.insert(RunContext::Gate);
        set.insert(RunContext::Advisory);
        assert_eq!(set.len(), 2);
    }
}
