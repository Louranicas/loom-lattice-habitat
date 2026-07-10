//! `ll_cli::clock` — P7/T7.1 (P7-4, the Clock seam:
//! `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2, `capsule_decay.rs:
//! 17-19`): the real wall-clock [`SystemClock`] at the CLI edge — the layer
//! allowed to read wall-clock time — following the same fallback discipline
//! [`crate::timeutil::now_rfc3339`] already established for this crate's
//! other wall-clock reads.
//!
//! ## Production wiring (P7 completion pass)
//!
//! `ll_loom::capsule_decay::Clock` is the trait this type exists to satisfy
//! (`evaluate_ttl`/`apply_ttl`/`decay_confidence`/`re_audit`'s injected time
//! source). `ll-loom` is now a **production** dependency of `ll-cli`
//! (promoted from `[dev-dependencies]` — see `Cargo.toml`'s own comment for
//! the disclosed, one-way rationale: `ll-cli` sits at the top of this
//! workspace's dependency DAG, so this edge closes no cycle), and the
//! `impl ll_loom::capsule_decay::Clock for SystemClock` below is real
//! production code, not test-only scaffolding: [`crate::cmd::metabolize`]
//! injects `Some(&SystemClock::new())` into `evaluate_ttl`/[`re_audit`] at
//! its one production call site (`lattice metabolize --re-audit`) — the
//! ONLY place in this crate that reads wall-clock time to decide capsule
//! authority. This module's own `#[cfg(test)]` block then drives real
//! `evaluate_ttl`/`apply_ttl`/`decay_confidence` calls against that same
//! impl — proving, with real compiled and executed code, that this type
//! genuinely satisfies that trait's contract end to end (not merely "looks
//! like it would").
//!
//! [`re_audit`]: ll_loom::capsule_decay::re_audit

use std::time::{SystemTime, UNIX_EPOCH};

/// The real wall-clock reader at the `ll-cli` edge (conductor A2: `ll-cli`
/// IS the wall-clock edge, mirroring [`crate::timeutil`]'s own precedent).
///
/// Carries no state at all — every [`Self::now_ms`] call reads
/// [`std::time::SystemTime::now`] fresh, so two `SystemClock` values are
/// always interchangeable (hence [`Copy`]/[`Default`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemClock;

impl SystemClock {
    /// Builds a new [`SystemClock`]. Equivalent to [`Self::default`] (this
    /// type carries no fields to initialize) — provided for call-site
    /// symmetry with every other constructor in this crate.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Returns the current wall-clock time in milliseconds since the Unix
    /// epoch — the shape `ll_loom::capsule_decay::Clock::now_ms` requires.
    ///
    /// Never panics: mirrors [`crate::timeutil::now_rfc3339`]'s own
    /// fallback discipline exactly. A `SystemTime` read that lands before
    /// the Unix epoch (a misconfigured clock) yields `0` rather than
    /// propagating a [`std::time::SystemTimeError`] a capsule-decay caller
    /// has no useful way to act on; a millisecond count that would overflow
    /// `u64` (over 584 million years past the epoch) saturates at
    /// [`u64::MAX`] rather than panicking on the `u128 -> u64` conversion —
    /// neither branch is reachable by any real wall-clock reading, but both
    /// are handled explicitly rather than left as a latent
    /// `unwrap`/`expect` panic path.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
    }
}

/// The production satisfaction of `ll_loom::capsule_decay::Clock`:
/// [`crate::cmd::metabolize`] is this impl's only production call site
/// (`lattice metabolize --re-audit` injects `Some(&SystemClock::new())`
/// into `evaluate_ttl`/`re_audit`) — no other noun in this crate reads
/// wall-clock time to decide capsule authority.
impl ll_loom::capsule_decay::Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        Self::now_ms(self)
    }
}

#[cfg(test)]
mod tests {
    use super::SystemClock;

    // ---- construction / equivalence ------------------------------------------

    #[test]
    fn new_and_default_are_equal() {
        assert_eq!(SystemClock::new(), SystemClock);
    }

    #[test]
    fn clone_of_a_system_clock_is_equal() {
        let a = SystemClock::new();
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn debug_format_does_not_panic() {
        assert!(format!("{:?}", SystemClock::new()).contains("SystemClock"));
    }

    #[test]
    fn is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SystemClock>();
    }

    #[test]
    fn is_copy() {
        fn assert_copy<T: Copy>() {}
        assert_copy::<SystemClock>();
    }

    // ---- now_ms(): real wall-clock behaviour ------------------------------------

    #[test]
    fn now_ms_is_never_stuck_at_the_epoch() {
        // A sanity bound distinguishing "the real wall clock" from an
        // accidentally-hardcoded epoch fallback: any real test environment's
        // clock reads well after 1970 (mirrors `timeutil::now_rfc3339`'s own
        // identical test).
        assert!(SystemClock::new().now_ms() > 1_700_000_000_000);
    }

    #[test]
    fn now_ms_reads_are_monotonically_non_decreasing_across_two_calls() {
        let clock = SystemClock::new();
        let first = clock.now_ms();
        let second = clock.now_ms();
        assert!(second >= first);
    }

    #[test]
    fn now_ms_reads_are_monotonically_non_decreasing_across_ten_calls() {
        let clock = SystemClock::new();
        let mut previous = clock.now_ms();
        for _ in 0..10 {
            let current = clock.now_ms();
            assert!(current >= previous);
            previous = current;
        }
    }

    #[test]
    fn two_distinct_clock_instances_read_the_same_wall_clock() {
        let a = SystemClock::new();
        let b = SystemClock;
        let reading_a = a.now_ms();
        let reading_b = b.now_ms();
        let delta = reading_b.abs_diff(reading_a);
        assert!(delta < 5_000, "two near-simultaneous reads must be close (delta={delta}ms)");
    }

    #[test]
    fn now_ms_is_stable_in_magnitude_across_repeated_calls_in_a_tight_loop() {
        let clock = SystemClock::new();
        let mut readings = Vec::with_capacity(50);
        for _ in 0..50 {
            readings.push(clock.now_ms());
        }
        let min = *readings.iter().min().expect("non-empty");
        let max = *readings.iter().max().expect("non-empty");
        assert!(max - min < 5_000, "50 back-to-back reads must stay within a tight window");
    }

    // ---- proving the ll_loom::capsule_decay::Clock contract, end to end --------
    //
    // The `impl ll_loom::capsule_decay::Clock for SystemClock` these tests
    // exercise is now the module's real, production impl (see the module
    // docs' "Production wiring" section) — these tests prove that
    // production impl actually satisfies the trait's contract end to end.

    fn capsule_admitted_ms_ago(ttl_ms: u64, admitted_ms_ago: u64) -> ll_memory::Capsule {
        let admitted_at_ms = SystemClock::new().now_ms().saturating_sub(admitted_ms_ago);
        ll_memory::Capsule::genesis(serde_json::json!({"fact": "test"}))
            .expect("valid")
            .with_ttl_ms(ttl_ms)
            .with_admitted_at_ms(admitted_at_ms)
    }

    #[test]
    fn system_clock_satisfies_the_ll_loom_clock_trait_object_safety() {
        let clock = SystemClock::new();
        let as_trait_object: &dyn ll_loom::capsule_decay::Clock = &clock;
        assert!(as_trait_object.now_ms() > 0);
    }

    /// THE NON-NEGOTIABLE TEST GUARD (disclosed decision 4): a capsule
    /// admitted far enough in the past, with a TTL shorter than that
    /// elapsed time, actually drops to `Advisory` when evaluated against
    /// the REAL [`SystemClock`] — genuine expiry, not a fake/mocked clock.
    /// Elapsed time here is fully deterministic (`admitted_at_ms` is
    /// computed as an offset from a real `now_ms()` read), even though the
    /// clock itself is the real one.
    #[test]
    fn system_clock_genuinely_expires_a_capsule_whose_ttl_has_elapsed() {
        let capsule = capsule_admitted_ms_ago(1_000, 60_000); // admitted 60s ago, ttl 1s
        let clock = SystemClock::new();
        let result = ll_loom::capsule_decay::evaluate_ttl(&capsule, Some(&clock));
        assert_eq!(result, ll_memory::capsule::CapsuleAuthority::Advisory);
    }

    #[test]
    fn system_clock_apply_ttl_actually_mutates_the_capsule_to_advisory() {
        let mut capsule = capsule_admitted_ms_ago(1_000, 60_000);
        let clock = SystemClock::new();
        ll_loom::capsule_decay::apply_ttl(&mut capsule, Some(&clock));
        assert_eq!(capsule.authority, ll_memory::capsule::CapsuleAuthority::Advisory);
    }

    #[test]
    fn system_clock_does_not_expire_a_freshly_admitted_capsule() {
        let capsule = capsule_admitted_ms_ago(3_600_000, 0); // admitted "now", 1h ttl
        let clock = SystemClock::new();
        let result = ll_loom::capsule_decay::evaluate_ttl(&capsule, Some(&clock));
        assert_eq!(result, ll_memory::capsule::CapsuleAuthority::Authoritative);
    }

    /// The other half of the non-negotiable guard: the SAME capsule (far in
    /// the past, tiny TTL) that [`system_clock_genuinely_expires_a_capsule_whose_ttl_has_elapsed`]
    /// proved expires with `Some(&clock)` must NEVER expire with `clock =
    /// None` — proving the real clock is load-bearing, not decorative.
    #[test]
    fn evaluate_ttl_with_none_clock_never_expires_the_same_capsule_that_expires_with_some() {
        let capsule = capsule_admitted_ms_ago(1_000, 60_000);
        let result = ll_loom::capsule_decay::evaluate_ttl(&capsule, None);
        assert_eq!(
            result,
            ll_memory::capsule::CapsuleAuthority::Authoritative,
            "the tick-clock scar: absent clock must NEVER expire, even for a capsule that \
             genuinely would expire under a real clock"
        );
    }

    #[test]
    fn apply_ttl_with_none_clock_leaves_the_same_capsule_authoritative() {
        let mut capsule = capsule_admitted_ms_ago(1_000, 60_000);
        ll_loom::capsule_decay::apply_ttl(&mut capsule, None);
        assert_eq!(capsule.authority, ll_memory::capsule::CapsuleAuthority::Authoritative);
    }

    #[test]
    fn system_clock_decays_confidence_for_a_capsule_whose_ttl_is_partly_elapsed() {
        let capsule = capsule_admitted_ms_ago(120_000, 60_000); // half the ttl elapsed
        let mut capsule = capsule;
        let clock = SystemClock::new();
        ll_loom::capsule_decay::decay_confidence(&mut capsule, Some(&clock));
        assert!(capsule.confidence < 1.0, "confidence must have decayed below full");
        assert!(capsule.confidence > 0.0, "but not fully to zero (only half the ttl elapsed)");
    }

    #[test]
    fn system_clock_decay_confidence_with_none_clock_is_a_no_op() {
        let mut capsule = capsule_admitted_ms_ago(1_000, 60_000);
        ll_loom::capsule_decay::decay_confidence(&mut capsule, None);
        assert!((capsule.confidence - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn system_clock_re_audit_still_requires_an_explicit_judge_even_after_real_expiry() {
        use ll_loom::capsule_decay::{apply_ttl, re_audit, ReAuditOutcome};
        use ll_loom::metabolize::MetabolizeDoor;

        let mut capsule = capsule_admitted_ms_ago(1_000, 60_000);
        let clock = SystemClock::new();
        apply_ttl(&mut capsule, Some(&clock));
        assert_eq!(capsule.authority, ll_memory::capsule::CapsuleAuthority::Advisory);

        let mut door = MetabolizeDoor::new();
        let judge = |_: &ll_memory::Capsule| true;
        let outcome = re_audit(&mut door, &capsule, &judge, "clock-test", "2026-07-08T00:00:00Z")
            .expect("re-audits");
        assert_eq!(outcome.outcome, ReAuditOutcome::Repassed);
    }
}
