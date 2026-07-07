//! The `lcm` bridge's honesty law (S1009357 corpus gap, T4.3 acceptance:
//! "LCM bridge models honest rc=5, never a fake finalize").
//!
//! Every loom's LCM convergence loop in the corpus currently sits
//! `Created`/unfinalized — [`LcmConvergenceStatus`] gives this fact a typed
//! home so no caller can paper over it with a fabricated "finalized" claim:
//! [`LcmConvergenceStatus::is_finalized`] is the ONLY path to a `true`
//! finalized reading, and it is derived exclusively from the raw return
//! code (`rc == 0`), never inferred from anything else (a receipt existing,
//! a bridge answering `200`, a breaker being `Closed`, …).

/// A single observation of the `lcm` bridge's convergence-loop return code.
///
/// This type carries no notion of "probably finalized" — only the raw
/// return code and the two named readings derived from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LcmConvergenceStatus {
    rc: i32,
}

impl LcmConvergenceStatus {
    /// The return code an LCM loop reports once it has genuinely finalized.
    pub const FINALIZED_RC: i32 = 0;
    /// The corpus-wide honest non-finalized return code (S1009357): every
    /// loom's LCM loop currently sits `Created`/unfinalized and reports this
    /// code — it must never be mistaken for, or silently upgraded to, a
    /// finalize.
    pub const HONEST_UNFINALIZED_RC: i32 = 5;

    /// Builds an observation from a raw LCM return code.
    #[must_use]
    pub fn new(rc: i32) -> Self {
        Self { rc }
    }

    /// Returns the raw return code this observation carries.
    #[must_use]
    pub fn rc(self) -> i32 {
        self.rc
    }

    /// Returns `true` only if this loop has genuinely finalized
    /// (`rc == 0`) — the sole condition, never inferred from any other
    /// signal.
    #[must_use]
    pub fn is_finalized(self) -> bool {
        self.rc == Self::FINALIZED_RC
    }

    /// Returns `true` if this observation matches the corpus-wide honest
    /// non-finalized signal (`rc == 5`) — the expected reading for every
    /// loom's LCM loop as of S1009357.
    #[must_use]
    pub fn is_honest_unfinalized(self) -> bool {
        self.rc == Self::HONEST_UNFINALIZED_RC
    }

    /// Returns a short, human-readable label for this observation
    /// (`"finalized"`, `"honest_unfinalized"`, or `"unrecognized_rc"`) —
    /// suitable for a `ServiceHealthRow`-adjacent log line, never itself a
    /// silent substitute for [`Self::is_finalized`].
    #[must_use]
    pub fn label(self) -> &'static str {
        if self.is_finalized() {
            "finalized"
        } else if self.is_honest_unfinalized() {
            "honest_unfinalized"
        } else {
            "unrecognized_rc"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LcmConvergenceStatus;

    #[test]
    fn new_stores_the_given_rc() {
        assert_eq!(LcmConvergenceStatus::new(5).rc(), 5);
    }

    #[test]
    fn rc_zero_is_finalized() {
        assert!(LcmConvergenceStatus::new(0).is_finalized());
    }

    #[test]
    fn rc_five_is_not_finalized() {
        assert!(!LcmConvergenceStatus::new(5).is_finalized());
    }

    #[test]
    fn rc_five_is_the_honest_unfinalized_signal() {
        assert!(LcmConvergenceStatus::new(5).is_honest_unfinalized());
    }

    #[test]
    fn rc_zero_is_not_the_honest_unfinalized_signal() {
        assert!(!LcmConvergenceStatus::new(0).is_honest_unfinalized());
    }

    #[test]
    fn an_arbitrary_nonzero_non_five_rc_is_neither_finalized_nor_honest_unfinalized() {
        let status = LcmConvergenceStatus::new(42);
        assert!(!status.is_finalized());
        assert!(!status.is_honest_unfinalized());
    }

    #[test]
    fn finalized_and_honest_unfinalized_are_mutually_exclusive() {
        for rc in [0, 1, 2, 5, 7, -1, 999] {
            let status = LcmConvergenceStatus::new(rc);
            assert!(!(status.is_finalized() && status.is_honest_unfinalized()));
        }
    }

    #[test]
    fn label_reports_finalized_for_rc_zero() {
        assert_eq!(LcmConvergenceStatus::new(0).label(), "finalized");
    }

    #[test]
    fn label_reports_honest_unfinalized_for_rc_five() {
        assert_eq!(LcmConvergenceStatus::new(5).label(), "honest_unfinalized");
    }

    #[test]
    fn label_reports_unrecognized_rc_for_anything_else() {
        assert_eq!(LcmConvergenceStatus::new(3).label(), "unrecognized_rc");
        assert_eq!(LcmConvergenceStatus::new(-1).label(), "unrecognized_rc");
    }

    #[test]
    fn constants_match_the_documented_codes() {
        assert_eq!(LcmConvergenceStatus::FINALIZED_RC, 0);
        assert_eq!(LcmConvergenceStatus::HONEST_UNFINALIZED_RC, 5);
    }

    #[test]
    fn status_is_copy_clone_debug_eq_hash() {
        let a = LcmConvergenceStatus::new(5);
        let b = a;
        assert_eq!(a, b);
        assert!(!format!("{a:?}").is_empty());
        let mut set = std::collections::HashSet::new();
        set.insert(a);
        set.insert(b);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn negative_rc_values_are_never_finalized() {
        assert!(!LcmConvergenceStatus::new(-1).is_finalized());
        assert!(!LcmConvergenceStatus::new(-5).is_finalized());
    }
}
