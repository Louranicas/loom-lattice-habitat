//! Capsule TTL + confidence-decay + judged re-audit (T2.7, amends T2.4's
//! [`crate::metabolize`] door — R-14/NA-4/NA-9).
//!
//! ## The tick-clock scar (load-bearing law)
//!
//! Every TTL/decay evaluation in this module takes `Option<&dyn Clock>`
//! rather than assuming a clock exists, and **absent clock => fail-safe:
//! decay nothing, expire nothing**. This mirrors, deliberately, the
//! `injection.db causal_chain` incident this workspace already carries scar
//! tissue for (`reference_injection_causal_chain_tick_clock_bug.md`): a
//! per-Stop tick counter was once mistaken for a real-session clock, so a
//! staleness policy "resolved" active work using fabricated elapsed time.
//! The fix there — and the law here — is the same: **a missing or
//! synthetic time source must never be silently treated as elapsed real
//! time.** `ll-loom` stays IO-free (this crate's boundary law, matching
//! [`crate::metabolize::MetabolizeDoor::admit`]'s caller-supplied `actor`/`ts`
//! precedent): it never reads a wall clock itself. [`Clock`] is the seam a
//! real caller (the daemon/CLI layer, which does have wall-clock access)
//! plugs a real implementation into; this crate defines only the trait.
//!
//! ## Authority never silently changes to a WORSE state without a receipt,
//! and never silently changes to a BETTER one at all
//!
//! [`evaluate_ttl`]/[`apply_ttl`] may only ever demote a capsule
//! (`Authoritative` -> `Advisory`) — they never restore `Advisory` back to
//! `Authoritative`. Only a judged [`re_audit`] repass can do that, and every
//! repass or drop mints a receipt through the door
//! ([`crate::metabolize::MetabolizeDoor::mint_re_audit_receipt`]) — no
//! capsule-affecting decision in this module is ever a bare, unaccountable
//! state change. A capsule is **never deleted** when it loses authority
//! (see `ll_memory::capsule::CapsuleAuthority`'s docs) — it stays fully
//! readable at `Advisory`, just no longer trusted as ground truth.
//!
//! ## Genome upgrade trigger (R-14/NA-4)
//!
//! [`on_genome_upgrade`] does not itself re-audit anything — it identifies
//! which currently-`Authoritative` capsules a genome upgrade must flag for
//! re-audit (an `Advisory` capsule needs no flag; it is already
//! non-authoritative). The caller then drives [`re_audit`] per flagged
//! capsule with whatever judge the genome-upgrade path supplies.
//!
//! ## P7 boundary: `genome --reconcile-seed` stays ADVISORY-ONLY (P7-5, in a
//! type, not a comment)
//!
//! Per R-14/NA-9, the genome `audit --reconcile-seed` path is a human-door,
//! advisory-only surface at P7. [`reconcile_seed`] is that surface's ONLY
//! function in this module, and it returns [`AdvisoryFinding`] — a type
//! that is **structurally, not just documentarily**, incapable of promoting
//! anything: it carries no reference to a [`Capsule`], no reference to a
//! [`ll_memory::store::CapsuleStore`], no [`crate::metabolize::MetabolizeDoor`],
//! and exposes no method whatsoever that could mutate authority state (see
//! that type's own docs for the full argument). There is no other
//! seed-WRITE path anywhere in this module, and none should ever be added
//! here — re-promotion from `Advisory` back to `Authoritative` is reachable
//! ONLY through a judged [`re_audit`] repass. Any future `--reconcile-seed`
//! CLI verb renders [`AdvisoryFinding`]s as recommendations for a human to
//! read and separately, explicitly act on via `metabolize --re-audit` —
//! never by calling anything on the finding value itself (there is nothing
//! callable on it that could).

use ll_core::LatticeReceipt;
use ll_memory::capsule::{Capsule, CapsuleAuthority};

use crate::metabolize::{MetabolizeDoor, MetabolizeError};

/// A source of wall-clock milliseconds, injected by the caller.
///
/// `ll-loom` stays IO-free: it never reads the wall clock itself. Every
/// function in this module that can expire or decay a capsule takes
/// `Option<&dyn Clock>` — passing `None` is always a legitimate, fail-safe
/// choice (see the module docs' tick-clock scar section), never an error.
/// A real implementation (wrapping e.g. `std::time::SystemTime`) belongs in
/// the daemon/CLI layer that actually has wall-clock access, not here.
pub trait Clock {
    /// Returns the current wall-clock time in milliseconds since the Unix
    /// epoch (or any consistent, monotonically-nondecreasing origin the
    /// real implementation uses — this trait only compares two readings'
    /// deltas, never interprets the epoch itself).
    fn now_ms(&self) -> u64;
}

/// Computes the fraction of TTL confidence remaining (`1.0` = none elapsed,
/// `0.0` = fully elapsed or beyond), given `elapsed_ms <= ` any `u64` and
/// `ttl_ms > 0` (callers already special-case `ttl_ms == 0` and
/// `elapsed_ms >= ttl_ms` as an immediate `0.0` before this is reached, so
/// division by zero never occurs here).
#[allow(clippy::cast_precision_loss)]
// Millisecond TTL/elapsed durations realistically never approach 2^53 (over
// 285000 years) — the conversion below is lossless in every reachable case.
fn remaining_fraction(elapsed_ms: u64, ttl_ms: u64) -> f64 {
    1.0 - (elapsed_ms as f64 / ttl_ms as f64)
}

/// Evaluates whether `capsule`'s TTL has expired against `clock`, returning
/// the [`CapsuleAuthority`] it should carry as a result.
///
/// This is a **pure** read: it never mutates `capsule` (see [`apply_ttl`]
/// for the mutating counterpart). It can only ever return
/// [`CapsuleAuthority::Advisory`] (an expiry demotion) or `capsule`'s own
/// current, unchanged authority — it never upgrades a capsule back to
/// `Authoritative` on its own (only a judged [`re_audit`] repass may do
/// that), and it never invents an expiry when the inputs cannot support one
/// (absent clock, absent TTL, or absent/nonsensical admission time — all
/// fail-safe per the tick-clock scar).
#[must_use]
pub fn evaluate_ttl(capsule: &Capsule, clock: Option<&dyn Clock>) -> CapsuleAuthority {
    let Some(clock) = clock else {
        // TICK-CLOCK SCAR: absent clock => fail-safe, authority unchanged.
        return capsule.authority;
    };
    let (Some(ttl_ms), Some(admitted_at_ms)) = (capsule.ttl_ms, capsule.admitted_at_ms) else {
        // No TTL configured, or admission time unknown => nothing to expire.
        return capsule.authority;
    };
    let now_ms = clock.now_ms();
    if now_ms < admitted_at_ms {
        // The clock reads BEFORE this capsule's own recorded admission time
        // — a nonsensical negative-elapsed reading. Never expire on that;
        // fail-safe, matching the tick-clock scar's spirit exactly (a
        // confused time source must never manufacture staleness).
        return capsule.authority;
    }
    let elapsed_ms = now_ms - admitted_at_ms;
    if elapsed_ms >= ttl_ms {
        CapsuleAuthority::Advisory
    } else {
        capsule.authority
    }
}

/// Applies [`evaluate_ttl`]'s result directly onto `capsule.authority`
/// in place — the mutating counterpart to the pure [`evaluate_ttl`] read.
///
/// Calling this repeatedly (e.g. on every daemon tick) is always safe: it
/// is idempotent once a capsule has settled at `Advisory`, and a no-op
/// under every fail-safe condition [`evaluate_ttl`] documents.
pub fn apply_ttl(capsule: &mut Capsule, clock: Option<&dyn Clock>) {
    capsule.authority = evaluate_ttl(capsule, clock);
}

/// Decays `capsule.confidence` in place against `clock`, using a linear
/// TTL-fraction model: confidence falls from `1.0` at admission to `0.0` at
/// (or past) TTL expiry.
///
/// Fail-safe (per the tick-clock scar): does nothing if `clock` is `None`,
/// if `capsule.ttl_ms`/`capsule.admitted_at_ms` is `None`, or if `clock`
/// reads before the capsule's own admission time.
///
/// This is a **ratchet**, never a restore: the newly computed value is only
/// ever applied via [`f64::min`] against the capsule's current confidence,
/// so repeated calls (even with a clock that reads earlier than a previous
/// call, e.g. a misbehaving caller) can only ever hold or lower confidence,
/// never raise it. Because the formula recomputes deterministically from
/// `elapsed_ms`/`ttl_ms` each call (not multiplicatively compounded onto the
/// prior value), calling this twice at the same elapsed time is idempotent.
pub fn decay_confidence(capsule: &mut Capsule, clock: Option<&dyn Clock>) {
    let Some(clock) = clock else {
        return;
    };
    let (Some(ttl_ms), Some(admitted_at_ms)) = (capsule.ttl_ms, capsule.admitted_at_ms) else {
        return;
    };
    let now_ms = clock.now_ms();
    if now_ms < admitted_at_ms {
        return;
    }
    let elapsed_ms = now_ms - admitted_at_ms;
    let remaining = if ttl_ms == 0 || elapsed_ms >= ttl_ms {
        0.0
    } else {
        remaining_fraction(elapsed_ms, ttl_ms).clamp(0.0, 1.0)
    };
    capsule.confidence = capsule.confidence.min(remaining);
}

/// A judge consulted by [`re_audit`] to decide whether an already-admitted
/// capsule still deserves to re-pass at [`CapsuleAuthority::Authoritative`],
/// or must drop to [`CapsuleAuthority::Advisory`].
///
/// Mirrors this workspace's own judge-outside-the-loop precedent
/// (`ll_evolution::Judge`, a sibling crate's anti-self-grading pattern) at
/// the scope this module actually needs: a single yes/no verdict over one
/// capsule, with no proposer/self-grading concept to guard against here
/// (capsules are not proposals).
pub trait ReAuditJudge {
    /// Returns `true` if `capsule` re-passes judged review (stays/reverts to
    /// [`CapsuleAuthority::Authoritative`]), `false` if it must drop to
    /// [`CapsuleAuthority::Advisory`].
    fn judge(&self, capsule: &Capsule) -> bool;
}

impl<F> ReAuditJudge for F
where
    F: Fn(&Capsule) -> bool,
{
    fn judge(&self, capsule: &Capsule) -> bool {
        self(capsule)
    }
}

/// The outcome of a single [`re_audit`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReAuditOutcome {
    /// The judge re-passed the capsule: it remains (or is restored to)
    /// [`CapsuleAuthority::Authoritative`].
    Repassed,
    /// The judge did not re-pass the capsule: it drops to
    /// [`CapsuleAuthority::Advisory`] — never deleted.
    DroppedToAdvisory,
}

impl ReAuditOutcome {
    /// Returns the canonical wire string for this outcome (matches the
    /// `"outcome"` evidence value [`crate::metabolize::MetabolizeDoor::mint_re_audit_receipt`]
    /// mints onto the re-audit receipt).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Repassed => "repassed",
            Self::DroppedToAdvisory => "dropped_to_advisory",
        }
    }

    /// Returns `true` if this outcome is [`Self::Repassed`].
    #[must_use]
    pub fn is_repassed(self) -> bool {
        matches!(self, Self::Repassed)
    }
}

impl std::fmt::Display for ReAuditOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The receipted result of a single [`re_audit`] call: the judged
/// [`ReAuditOutcome`] together with the [`LatticeReceipt`] minted for it —
/// mirrors [`crate::metabolize::AdmitReceipt`]'s "outcome + receipt, bundled"
/// shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReAuditReceipt {
    /// The judged outcome.
    pub outcome: ReAuditOutcome,
    /// The re-audited capsule's `content_hash`, so a caller holding only
    /// this receipt can still identify which capsule it concerns.
    pub capsule_content_hash: String,
    /// The `"metabolize.re_audit"` receipt minted for this re-audit.
    pub receipt: LatticeReceipt,
}

/// Runs a judged re-audit of `capsule` through `door`: consults `judge`,
/// then mints a receipted [`ReAuditOutcome`] via
/// [`crate::metabolize::MetabolizeDoor::mint_re_audit_receipt`] — the T2.7
/// amendment to the T2.4 single door. Every capsule-affecting decision this
/// function can produce is receipted; there is no silent path.
///
/// This function does **not** mutate `capsule` itself — the judged decision
/// (repass or drop) is returned for the caller to apply (e.g. onto a
/// mutable capsule the caller separately holds, or as the input to a future
/// store-mutation API), exactly as [`evaluate_ttl`] is a pure read whose
/// mutating counterpart is the separate [`apply_ttl`] function.
///
/// `metabolize --re-audit` (the CLI verb this function backs) and
/// [`on_genome_upgrade`]'s per-flagged-capsule follow-up both drive this
/// function directly.
///
/// # Errors
///
/// Returns [`MetabolizeError::Receipt`] if `actor`/`ts` are blank/malformed
/// or minting the receipt otherwise fails. Never returns
/// [`MetabolizeError::Store`] (this function performs no store interaction).
pub fn re_audit(
    door: &mut MetabolizeDoor,
    capsule: &Capsule,
    judge: &impl ReAuditJudge,
    actor: impl Into<String>,
    ts: impl Into<String>,
) -> Result<ReAuditReceipt, MetabolizeError> {
    let repassed = judge.judge(capsule);
    let receipt = door.mint_re_audit_receipt(capsule, repassed, actor, ts)?;
    let outcome = if repassed {
        ReAuditOutcome::Repassed
    } else {
        ReAuditOutcome::DroppedToAdvisory
    };
    Ok(ReAuditReceipt {
        outcome,
        capsule_content_hash: capsule.content_hash.clone(),
        receipt,
    })
}

/// Identifies which capsules a genome upgrade must flag for re-audit
/// (R-14/NA-4): every currently [`CapsuleAuthority::Authoritative`] capsule
/// in `capsules`, by index, in ascending order. An `Advisory` capsule is
/// already non-authoritative and needs no re-flagging.
///
/// This function does not itself perform any re-audit — the caller drives
/// [`re_audit`] per returned index, with whatever judge the genome-upgrade
/// path supplies (e.g. "does this capsule still hold under the new genome
/// version's contract?").
#[must_use]
pub fn on_genome_upgrade(capsules: &[Capsule]) -> Vec<usize> {
    capsules
        .iter()
        .enumerate()
        .filter(|(_, c)| c.authority.is_authoritative())
        .map(|(index, _)| index)
        .collect()
}

/// One advisory finding produced by the `genome audit --reconcile-seed`
/// human-review pass (P7-5, R-14/NA-9): identifies one capsule this pass
/// recommends a human review, together with why, but carries NO capability
/// whatsoever to act on that recommendation itself.
///
/// # Why this type cannot promote a capsule
///
/// `AdvisoryFinding` holds only owned, inert data (a capsule index within
/// whatever slice [`reconcile_seed`] was given, that capsule's
/// `content_hash`, its current authority, and a human-readable reason) — no
/// reference to a [`Capsule`], no reference to a
/// [`ll_memory::store::CapsuleStore`], no [`crate::metabolize::MetabolizeDoor`],
/// and no method of any kind that mutates anything. There is structurally
/// nothing callable on a value of this type that could ever flip
/// [`CapsuleAuthority::Advisory`] back to [`CapsuleAuthority::Authoritative`]
/// — that remains reachable ONLY through [`re_audit`], which requires a
/// distinct [`ReAuditJudge`] and a [`crate::metabolize::MetabolizeDoor`] this
/// type never carries and never will (this module's own doc-law forbids
/// ever adding one here — see the module docs' "P7 boundary" section). A
/// future `--reconcile-seed` CLI verb renders this finding as a
/// recommendation for a human to read and act on by separately, explicitly
/// invoking `metabolize --re-audit` — never by calling anything on this
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryFinding {
    /// The index (within whatever slice of capsules [`reconcile_seed`] was
    /// given) of the capsule this finding concerns.
    pub capsule_index: usize,
    /// The concerned capsule's sealed `content_hash`, so a human reviewer
    /// can identify it unambiguously even across a re-sliced/reordered
    /// input.
    pub capsule_content_hash: String,
    /// The concerned capsule's authority at the time this finding was
    /// produced — informational only; [`reconcile_seed`] never changes it.
    pub authority: CapsuleAuthority,
    /// A human-readable reason this capsule was flagged for review.
    pub reason: String,
}

/// Runs the `genome audit --reconcile-seed` human-review pass (P7-5,
/// R-14/NA-9) over `capsules`: for every capsule currently at
/// [`CapsuleAuthority::Advisory`], returns an [`AdvisoryFinding`]
/// recommending a human review it, in ascending capsule-index order.
///
/// This function performs NO state change of any kind (it takes `&[Capsule]`,
/// not `&mut`, and calls neither [`apply_ttl`] nor [`re_audit`]) and returns
/// a type with no authority-write capability whatsoever — see
/// [`AdvisoryFinding`]'s own docs for why that is structurally, not just
/// documentarily, true. Re-promotion to `Authoritative` remains reachable
/// ONLY through a judged [`re_audit`] call, which this function neither
/// invokes nor could be mistaken for.
///
/// An already-`Authoritative` capsule needs no advisory review (it is not
/// demoted, so there is nothing to recommend re-auditing yet) and is never
/// flagged.
#[must_use]
pub fn reconcile_seed(capsules: &[Capsule]) -> Vec<AdvisoryFinding> {
    capsules
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.authority.is_authoritative())
        .map(|(index, c)| AdvisoryFinding {
            capsule_index: index,
            capsule_content_hash: c.content_hash.clone(),
            authority: c.authority,
            reason: format!(
                "capsule at index {index} is currently {} -- review via a judged re_audit to \
                 restore Authoritative; reconcile-seed itself never promotes anything",
                c.authority
            ),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ll_memory::capsule::{Capsule, CapsuleAuthority};
    use serde_json::json;

    use super::{
        apply_ttl, decay_confidence, evaluate_ttl, on_genome_upgrade, re_audit, reconcile_seed,
        AdvisoryFinding, Clock, ReAuditJudge, ReAuditOutcome,
    };
    use crate::metabolize::{MetabolizeDoor, MetabolizeError};

    const TS: &str = "2026-07-06T12:00:00Z";
    const ACTOR: &str = "capsule-decay-test";

    /// A fully controllable test clock — the only place this crate ever
    /// constructs a "real" [`Clock`] implementation (a genuine wall-clock
    /// reader belongs in the daemon/CLI layer, not here or in tests).
    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    fn capsule_with_ttl(ttl_ms: u64, admitted_at_ms: u64) -> Capsule {
        Capsule::genesis(json!({"a": 1}))
            .expect("valid")
            .with_ttl_ms(ttl_ms)
            .with_admitted_at_ms(admitted_at_ms)
    }

    // ==== evaluate_ttl: absent-clock / absent-input fail-safety ============

    #[test]
    fn evaluate_ttl_with_no_clock_leaves_authoritative_capsule_unchanged() {
        let c = capsule_with_ttl(1_000, 0);
        assert_eq!(evaluate_ttl(&c, None), CapsuleAuthority::Authoritative);
    }

    #[test]
    fn evaluate_ttl_with_no_clock_leaves_advisory_capsule_unchanged() {
        let c = capsule_with_ttl(1_000, 0).with_authority(CapsuleAuthority::Advisory);
        assert_eq!(evaluate_ttl(&c, None), CapsuleAuthority::Advisory);
    }

    #[test]
    fn evaluate_ttl_with_no_clock_never_expires_even_when_elapsed_would_be_huge() {
        // Even a capsule admitted "at time 0" with a tiny TTL must NOT
        // expire absent a real clock — the whole point of the fail-safe.
        let c = capsule_with_ttl(1, 0);
        assert_eq!(evaluate_ttl(&c, None), CapsuleAuthority::Authoritative);
    }

    #[test]
    fn evaluate_ttl_with_clock_but_no_ttl_configured_is_unchanged() {
        let c = Capsule::genesis(json!(1)).expect("valid"); // no ttl_ms
        let clock = FixedClock(1_000_000);
        assert_eq!(
            evaluate_ttl(&c, Some(&clock)),
            CapsuleAuthority::Authoritative
        );
    }

    #[test]
    fn evaluate_ttl_with_clock_but_no_admitted_at_is_unchanged() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_ttl_ms(1); // ttl set, but admitted_at_ms never set
        let clock = FixedClock(1_000_000);
        assert_eq!(
            evaluate_ttl(&c, Some(&clock)),
            CapsuleAuthority::Authoritative
        );
    }

    #[test]
    fn evaluate_ttl_with_clock_reading_before_admission_is_unchanged() {
        let c = capsule_with_ttl(1_000, 5_000);
        let clock = FixedClock(1_000); // now < admitted_at_ms
        assert_eq!(
            evaluate_ttl(&c, Some(&clock)),
            CapsuleAuthority::Authoritative
        );
    }

    // ==== evaluate_ttl: real expiry ==========================================

    #[test]
    fn evaluate_ttl_not_yet_expired_stays_authoritative() {
        let c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(5_000); // elapsed 5000 < ttl 10000
        assert_eq!(
            evaluate_ttl(&c, Some(&clock)),
            CapsuleAuthority::Authoritative
        );
    }

    #[test]
    fn evaluate_ttl_exactly_at_expiry_boundary_is_advisory() {
        let c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(10_000); // elapsed == ttl
        assert_eq!(evaluate_ttl(&c, Some(&clock)), CapsuleAuthority::Advisory);
    }

    #[test]
    fn evaluate_ttl_past_expiry_is_advisory() {
        let c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(50_000);
        assert_eq!(evaluate_ttl(&c, Some(&clock)), CapsuleAuthority::Advisory);
    }

    #[test]
    fn evaluate_ttl_one_millisecond_before_expiry_stays_authoritative() {
        let c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(9_999);
        assert_eq!(
            evaluate_ttl(&c, Some(&clock)),
            CapsuleAuthority::Authoritative
        );
    }

    #[test]
    fn evaluate_ttl_zero_ttl_expires_immediately() {
        let c = capsule_with_ttl(0, 0);
        let clock = FixedClock(0); // elapsed 0 >= ttl 0
        assert_eq!(evaluate_ttl(&c, Some(&clock)), CapsuleAuthority::Advisory);
    }

    #[test]
    fn evaluate_ttl_never_upgrades_an_already_advisory_capsule_that_has_not_expired() {
        // evaluate_ttl must never silently RESTORE authority — an Advisory
        // capsule stays Advisory even while technically "within TTL".
        let c = capsule_with_ttl(10_000, 0).with_authority(CapsuleAuthority::Advisory);
        let clock = FixedClock(1_000); // not expired by TTL
        assert_eq!(evaluate_ttl(&c, Some(&clock)), CapsuleAuthority::Advisory);
    }

    #[test]
    fn evaluate_ttl_does_not_mutate_the_capsule() {
        let c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(50_000);
        let _ = evaluate_ttl(&c, Some(&clock));
        assert_eq!(c.authority, CapsuleAuthority::Authoritative, "pure read");
    }

    #[test]
    fn evaluate_ttl_with_a_very_large_ttl_does_not_overflow() {
        let c = capsule_with_ttl(u64::MAX, 0);
        let clock = FixedClock(1_000_000);
        assert_eq!(
            evaluate_ttl(&c, Some(&clock)),
            CapsuleAuthority::Authoritative
        );
    }

    #[test]
    fn evaluate_ttl_with_admitted_at_equal_to_now_is_zero_elapsed_and_unexpired() {
        let c = capsule_with_ttl(100, 5_000);
        let clock = FixedClock(5_000);
        assert_eq!(
            evaluate_ttl(&c, Some(&clock)),
            CapsuleAuthority::Authoritative
        );
    }

    // ==== apply_ttl: mutating counterpart ====================================

    #[test]
    fn apply_ttl_demotes_an_expired_capsule_to_advisory() {
        let mut c = capsule_with_ttl(1_000, 0);
        let clock = FixedClock(5_000);
        apply_ttl(&mut c, Some(&clock));
        assert_eq!(c.authority, CapsuleAuthority::Advisory);
    }

    #[test]
    fn apply_ttl_leaves_an_unexpired_capsule_authoritative() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(1_000);
        apply_ttl(&mut c, Some(&clock));
        assert_eq!(c.authority, CapsuleAuthority::Authoritative);
    }

    #[test]
    fn apply_ttl_with_no_clock_is_a_no_op() {
        let mut c = capsule_with_ttl(1, 0);
        apply_ttl(&mut c, None);
        assert_eq!(c.authority, CapsuleAuthority::Authoritative);
    }

    #[test]
    fn apply_ttl_is_idempotent_once_demoted() {
        let mut c = capsule_with_ttl(1_000, 0);
        let clock = FixedClock(5_000);
        apply_ttl(&mut c, Some(&clock));
        apply_ttl(&mut c, Some(&clock));
        assert_eq!(c.authority, CapsuleAuthority::Advisory);
    }

    #[test]
    fn apply_ttl_never_deletes_the_capsule_it_only_changes_authority() {
        let mut c = capsule_with_ttl(1_000, 0);
        let content_before = c.content.clone();
        let hash_before = c.content_hash.clone();
        let clock = FixedClock(5_000);
        apply_ttl(&mut c, Some(&clock));
        assert_eq!(c.content, content_before);
        assert_eq!(c.content_hash, hash_before);
    }

    // ==== decay_confidence: fail-safety ======================================

    #[test]
    fn decay_confidence_with_no_clock_does_nothing() {
        let mut c = capsule_with_ttl(1_000, 0);
        decay_confidence(&mut c, None);
        assert!((c.confidence - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn decay_confidence_with_no_ttl_configured_does_nothing() {
        let mut c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_admitted_at_ms(0);
        let clock = FixedClock(1_000_000);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn decay_confidence_with_no_admitted_at_does_nothing() {
        let mut c = Capsule::genesis(json!(1)).expect("valid").with_ttl_ms(1);
        let clock = FixedClock(1_000_000);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn decay_confidence_with_clock_before_admission_does_nothing() {
        let mut c = capsule_with_ttl(1_000, 5_000);
        let clock = FixedClock(1_000);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 1.0).abs() < f64::EPSILON);
    }

    // ==== decay_confidence: real decay math ==================================

    #[test]
    fn decay_confidence_at_admission_time_stays_full() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(0);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn decay_confidence_at_halfway_elapsed_is_approximately_half() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(5_000);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 0.5).abs() < 1e-9);
    }

    #[test]
    fn decay_confidence_at_quarter_elapsed_is_approximately_three_quarters() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(2_500);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 0.75).abs() < 1e-9);
    }

    #[test]
    fn decay_confidence_at_full_ttl_elapsed_reaches_zero() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(10_000);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 0.0).abs() < 1e-9);
    }

    #[test]
    fn decay_confidence_past_ttl_stays_clamped_at_zero() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(999_999);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 0.0).abs() < 1e-9);
    }

    #[test]
    fn decay_confidence_never_goes_negative() {
        let mut c = capsule_with_ttl(1, 0);
        let clock = FixedClock(u64::MAX);
        decay_confidence(&mut c, Some(&clock));
        assert!(c.confidence >= 0.0);
    }

    #[test]
    fn decay_confidence_with_zero_ttl_goes_immediately_to_zero() {
        let mut c = capsule_with_ttl(0, 0);
        let clock = FixedClock(0);
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - 0.0).abs() < 1e-9);
    }

    #[test]
    fn decay_confidence_repeated_calls_at_same_elapsed_time_are_idempotent() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(3_000);
        decay_confidence(&mut c, Some(&clock));
        let after_first = c.confidence;
        decay_confidence(&mut c, Some(&clock));
        assert!((c.confidence - after_first).abs() < 1e-12);
    }

    #[test]
    fn decay_confidence_is_a_ratchet_never_increases_on_a_later_call_with_less_elapsed_time() {
        let mut c = capsule_with_ttl(10_000, 0);
        let late_clock = FixedClock(9_000);
        decay_confidence(&mut c, Some(&late_clock));
        let after_late = c.confidence;
        // A misbehaving/earlier clock reading must never raise confidence
        // back up, even though the "fresh" computation for this elapsed
        // time would be higher.
        let earlier_clock = FixedClock(1_000);
        decay_confidence(&mut c, Some(&earlier_clock));
        assert!(c.confidence <= after_late + 1e-12);
    }

    #[test]
    fn decay_confidence_monotonically_decreases_as_elapsed_time_grows() {
        let mut c = capsule_with_ttl(10_000, 0);
        let mut previous = c.confidence;
        for elapsed in [1_000_u64, 3_000, 6_000, 9_000, 10_000] {
            let clock = FixedClock(elapsed);
            decay_confidence(&mut c, Some(&clock));
            assert!(
                c.confidence <= previous + 1e-12,
                "confidence must never increase as elapsed time grows"
            );
            previous = c.confidence;
        }
        assert!((previous - 0.0).abs() < 1e-9);
    }

    #[test]
    fn decay_confidence_stays_within_zero_one_bounds_across_many_elapsed_values() {
        for elapsed in [0_u64, 1, 100, 4_999, 5_000, 5_001, 9_999, 10_000, 20_000] {
            let mut c = capsule_with_ttl(10_000, 0);
            let clock = FixedClock(elapsed);
            decay_confidence(&mut c, Some(&clock));
            assert!((0.0..=1.0).contains(&c.confidence));
        }
    }

    #[test]
    fn decay_confidence_does_not_change_authority() {
        let mut c = capsule_with_ttl(10_000, 0);
        let clock = FixedClock(10_000); // fully decayed, but authority is a
                                         // SEPARATE decision (evaluate_ttl's job).
        decay_confidence(&mut c, Some(&clock));
        assert_eq!(c.authority, CapsuleAuthority::Authoritative);
    }

    #[test]
    fn decay_confidence_does_not_change_content_or_hash() {
        let mut c = capsule_with_ttl(10_000, 0);
        let content_before = c.content.clone();
        let hash_before = c.content_hash.clone();
        let clock = FixedClock(5_000);
        decay_confidence(&mut c, Some(&clock));
        assert_eq!(c.content, content_before);
        assert_eq!(c.content_hash, hash_before);
    }

    // ==== ReAuditJudge: closures and custom impls ============================

    #[test]
    fn closure_judge_returning_true_is_usable_as_a_reaudit_judge() {
        let judge = |_: &Capsule| true;
        let c = Capsule::genesis(json!(1)).expect("valid");
        assert!(judge.judge(&c));
    }

    #[test]
    fn closure_judge_returning_false_is_usable_as_a_reaudit_judge() {
        let judge = |_: &Capsule| false;
        let c = Capsule::genesis(json!(1)).expect("valid");
        assert!(!judge.judge(&c));
    }

    struct AlwaysRepass;
    impl ReAuditJudge for AlwaysRepass {
        fn judge(&self, _capsule: &Capsule) -> bool {
            true
        }
    }

    struct ConfidenceThresholdJudge {
        min_confidence: f64,
    }
    impl ReAuditJudge for ConfidenceThresholdJudge {
        fn judge(&self, capsule: &Capsule) -> bool {
            capsule.confidence >= self.min_confidence
        }
    }

    #[test]
    fn custom_struct_judge_can_implement_reauditjudge() {
        let judge = AlwaysRepass;
        let c = Capsule::genesis(json!(1)).expect("valid");
        assert!(judge.judge(&c));
    }

    #[test]
    fn confidence_threshold_judge_repasses_high_confidence_capsule() {
        let judge = ConfidenceThresholdJudge {
            min_confidence: 0.5,
        };
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(0.9);
        assert!(judge.judge(&c));
    }

    #[test]
    fn confidence_threshold_judge_drops_low_confidence_capsule() {
        let judge = ConfidenceThresholdJudge {
            min_confidence: 0.5,
        };
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(0.1);
        assert!(!judge.judge(&c));
    }

    // ==== re_audit: outcomes + receipts ======================================

    #[test]
    fn re_audit_with_a_repassing_judge_returns_repassed_outcome() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.outcome, ReAuditOutcome::Repassed);
    }

    #[test]
    fn re_audit_with_a_dropping_judge_returns_dropped_to_advisory_outcome() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| false;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.outcome, ReAuditOutcome::DroppedToAdvisory);
    }

    #[test]
    fn re_audit_repassed_receipt_verdict_is_green() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert!(result.receipt.verdict.is_green());
    }

    #[test]
    fn re_audit_dropped_receipt_verdict_is_not_green() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| false;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert!(!result.receipt.verdict.is_green());
    }

    #[test]
    fn re_audit_receipt_action_is_metabolize_reaudit() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.receipt.action, "metabolize.re_audit");
    }

    #[test]
    fn re_audit_receipt_carries_the_capsules_content_hash() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!({"a": 1})).expect("valid");
        let judge = |_: &Capsule| true;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.capsule_content_hash, c.content_hash);
    }

    #[test]
    fn re_audit_receipt_evidence_contains_the_content_hash() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert!(result
            .receipt
            .evidence
            .iter()
            .any(|e| e.kind == "content_hash" && e.value == c.content_hash));
    }

    #[test]
    fn re_audit_receipt_evidence_names_the_outcome() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| false;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert!(result
            .receipt
            .evidence
            .iter()
            .any(|e| e.kind == "outcome" && e.value == "dropped_to_advisory"));
    }

    #[test]
    fn re_audit_increments_the_doors_re_audit_counter() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(door.re_audits_minted(), 1);
    }

    #[test]
    fn re_audit_does_not_increment_the_doors_admission_counter() {
        // Re-audit is a DISTINCT action from admission — the two counters
        // must stay independent, never conflated.
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(door.admissions_minted(), 0);
    }

    #[test]
    fn sequential_re_audits_mint_distinct_receipt_ids() {
        let mut door = MetabolizeDoor::new();
        let c1 = Capsule::genesis(json!(1)).expect("valid");
        let c2 = Capsule::genesis(json!(2)).expect("valid");
        let judge = |_: &Capsule| true;
        let r1 = re_audit(&mut door, &c1, &judge, ACTOR, TS).expect("re-audits 1");
        let r2 = re_audit(&mut door, &c2, &judge, ACTOR, TS).expect("re-audits 2");
        assert_ne!(r1.receipt.id, r2.receipt.id);
    }

    #[test]
    fn re_audit_does_not_mutate_the_capsule() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let authority_before = c.authority;
        let judge = |_: &Capsule| false; // would drop, but re_audit itself never mutates
        re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(c.authority, authority_before);
    }

    #[test]
    fn re_audit_rejects_blank_actor() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let err = re_audit(&mut door, &c, &judge, "", TS).expect_err("must fail");
        assert!(matches!(err, MetabolizeError::Receipt(_)));
    }

    #[test]
    fn re_audit_rejects_malformed_ts() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let err = re_audit(&mut door, &c, &judge, ACTOR, "not-a-timestamp").expect_err("must fail");
        assert!(matches!(err, MetabolizeError::Receipt(_)));
    }

    #[test]
    fn re_audit_rejected_receipt_does_not_advance_the_re_audit_counter() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let _ = re_audit(&mut door, &c, &judge, "", TS);
        assert_eq!(door.re_audits_minted(), 0);
    }

    #[test]
    fn re_audit_outcome_as_str_matches_expected_wire_strings() {
        assert_eq!(ReAuditOutcome::Repassed.as_str(), "repassed");
        assert_eq!(ReAuditOutcome::DroppedToAdvisory.as_str(), "dropped_to_advisory");
    }

    #[test]
    fn re_audit_outcome_display_matches_as_str() {
        assert_eq!(
            format!("{}", ReAuditOutcome::Repassed),
            ReAuditOutcome::Repassed.as_str()
        );
    }

    #[test]
    fn re_audit_outcome_is_repassed_true_only_for_repassed() {
        assert!(ReAuditOutcome::Repassed.is_repassed());
        assert!(!ReAuditOutcome::DroppedToAdvisory.is_repassed());
    }

    #[test]
    fn re_audit_outcome_variants_are_distinct() {
        assert_ne!(ReAuditOutcome::Repassed, ReAuditOutcome::DroppedToAdvisory);
    }

    #[test]
    fn re_audit_uses_owned_string_actor_and_ts_without_issue() {
        let mut door = MetabolizeDoor::new();
        let c = Capsule::genesis(json!(1)).expect("valid");
        let judge = |_: &Capsule| true;
        let actor = "owned-actor".to_string();
        let ts = TS.to_string();
        assert!(re_audit(&mut door, &c, &judge, actor, ts).is_ok());
    }

    #[test]
    fn multiple_re_audits_through_the_same_door_each_bump_the_counter() {
        let mut door = MetabolizeDoor::new();
        let judge = |_: &Capsule| true;
        for i in 0..5u32 {
            let c = Capsule::genesis(json!(i)).expect("valid");
            re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        }
        assert_eq!(door.re_audits_minted(), 5);
    }

    // ==== on_genome_upgrade ==================================================

    #[test]
    fn on_genome_upgrade_over_empty_slice_returns_empty_vec() {
        let capsules: Vec<Capsule> = Vec::new();
        assert!(on_genome_upgrade(&capsules).is_empty());
    }

    #[test]
    fn on_genome_upgrade_flags_all_authoritative_capsules() {
        let capsules = vec![
            Capsule::genesis(json!(1)).expect("valid"),
            Capsule::genesis(json!(2)).expect("valid"),
        ];
        assert_eq!(on_genome_upgrade(&capsules), vec![0, 1]);
    }

    #[test]
    fn on_genome_upgrade_flags_nothing_when_all_capsules_are_advisory() {
        let capsules = vec![
            Capsule::genesis(json!(1))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory),
            Capsule::genesis(json!(2))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory),
        ];
        assert!(on_genome_upgrade(&capsules).is_empty());
    }

    #[test]
    fn on_genome_upgrade_flags_only_the_authoritative_subset_in_a_mixed_set() {
        let capsules = vec![
            Capsule::genesis(json!(1)).expect("valid"), // authoritative, index 0
            Capsule::genesis(json!(2))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory), // index 1
            Capsule::genesis(json!(3)).expect("valid"), // authoritative, index 2
        ];
        assert_eq!(on_genome_upgrade(&capsules), vec![0, 2]);
    }

    #[test]
    fn on_genome_upgrade_single_authoritative_capsule_returns_index_zero() {
        let capsules = vec![Capsule::genesis(json!(1)).expect("valid")];
        assert_eq!(on_genome_upgrade(&capsules), vec![0]);
    }

    #[test]
    fn on_genome_upgrade_preserves_ascending_index_order() {
        let capsules: Vec<Capsule> = (0..6u32).map(|i| Capsule::genesis(json!(i)).expect("valid")).collect();
        let flagged = on_genome_upgrade(&capsules);
        let mut sorted = flagged.clone();
        sorted.sort_unstable();
        assert_eq!(flagged, sorted);
        assert_eq!(flagged, vec![0, 1, 2, 3, 4, 5]);
    }

    // ==== end-to-end: TTL expiry -> genome upgrade flags it -> re_audit drops it

    #[test]
    fn end_to_end_expired_capsule_stays_authoritative_field_until_apply_ttl_runs() {
        // apply_ttl is the ONLY thing that changes authority from expiry —
        // merely constructing/holding an expired capsule does nothing on
        // its own (no background magic).
        let c = capsule_with_ttl(1_000, 0);
        assert_eq!(c.authority, CapsuleAuthority::Authoritative);
    }

    #[test]
    fn end_to_end_expired_then_applied_capsule_is_flagged_advisory_and_excluded_from_next_upgrade_pass()
    {
        let mut c = capsule_with_ttl(1_000, 0);
        let clock = FixedClock(5_000);
        apply_ttl(&mut c, Some(&clock));
        assert_eq!(c.authority, CapsuleAuthority::Advisory);
        let capsules = vec![c];
        // Already advisory (via TTL expiry) — a genome upgrade pass has
        // nothing further to flag for THIS capsule.
        assert!(on_genome_upgrade(&capsules).is_empty());
    }

    #[test]
    fn end_to_end_genome_upgrade_flagged_capsule_can_be_re_audited_and_dropped() {
        let c = Capsule::genesis(json!({"claim": "stale"})).expect("valid");
        let capsules = vec![c.clone()];
        let flagged = on_genome_upgrade(&capsules);
        assert_eq!(flagged, vec![0]);

        let mut door = MetabolizeDoor::new();
        let judge = |candidate: &Capsule| candidate.content != json!({"claim": "stale"});
        let result = re_audit(&mut door, &capsules[flagged[0]], &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.outcome, ReAuditOutcome::DroppedToAdvisory);
    }

    #[test]
    fn end_to_end_genome_upgrade_flagged_capsule_can_be_re_audited_and_repassed() {
        let c = Capsule::genesis(json!({"claim": "still true"})).expect("valid");
        let capsules = vec![c];
        let flagged = on_genome_upgrade(&capsules);
        assert_eq!(flagged, vec![0]);

        let mut door = MetabolizeDoor::new();
        let judge = |candidate: &Capsule| candidate.content == json!({"claim": "still true"});
        let result = re_audit(&mut door, &capsules[flagged[0]], &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.outcome, ReAuditOutcome::Repassed);
    }

    // ==== P7-5: reconcile_seed / AdvisoryFinding =============================

    #[test]
    fn reconcile_seed_over_an_empty_slice_returns_no_findings() {
        let capsules: Vec<Capsule> = Vec::new();
        assert!(reconcile_seed(&capsules).is_empty());
    }

    #[test]
    fn reconcile_seed_flags_nothing_when_every_capsule_is_authoritative() {
        let capsules = vec![
            Capsule::genesis(json!(1)).expect("valid"),
            Capsule::genesis(json!(2)).expect("valid"),
        ];
        assert!(reconcile_seed(&capsules).is_empty());
    }

    #[test]
    fn reconcile_seed_flags_every_advisory_capsule() {
        let capsules = vec![
            Capsule::genesis(json!(1))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory),
            Capsule::genesis(json!(2))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory),
        ];
        let findings = reconcile_seed(&capsules);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].capsule_index, 0);
        assert_eq!(findings[1].capsule_index, 1);
    }

    #[test]
    fn reconcile_seed_flags_only_the_advisory_subset_in_a_mixed_set() {
        let capsules = vec![
            Capsule::genesis(json!(1)).expect("valid"), // authoritative, index 0
            Capsule::genesis(json!(2))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory), // index 1
            Capsule::genesis(json!(3)).expect("valid"), // authoritative, index 2
            Capsule::genesis(json!(4))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory), // index 3
        ];
        let findings = reconcile_seed(&capsules);
        let indices: Vec<usize> = findings.iter().map(|f| f.capsule_index).collect();
        assert_eq!(indices, vec![1, 3]);
    }

    #[test]
    fn reconcile_seed_findings_are_in_ascending_index_order() {
        let capsules: Vec<Capsule> = (0..6u32)
            .map(|i| {
                Capsule::genesis(json!(i))
                    .expect("valid")
                    .with_authority(CapsuleAuthority::Advisory)
            })
            .collect();
        let findings = reconcile_seed(&capsules);
        let indices: Vec<usize> = findings.iter().map(|f| f.capsule_index).collect();
        let mut sorted = indices.clone();
        sorted.sort_unstable();
        assert_eq!(indices, sorted);
        assert_eq!(indices, vec![0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn reconcile_seed_finding_carries_the_capsules_content_hash() {
        let capsule = Capsule::genesis(json!({"a": 1}))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        let content_hash = capsule.content_hash.clone();
        let findings = reconcile_seed(&[capsule]);
        assert_eq!(findings[0].capsule_content_hash, content_hash);
    }

    #[test]
    fn reconcile_seed_finding_carries_the_capsules_current_authority() {
        let capsule = Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        let findings = reconcile_seed(&[capsule]);
        assert_eq!(findings[0].authority, CapsuleAuthority::Advisory);
    }

    #[test]
    fn reconcile_seed_finding_reason_names_the_index_and_authority() {
        let capsule = Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        let findings = reconcile_seed(&[capsule]);
        assert!(findings[0].reason.contains('0'));
        assert!(findings[0].reason.contains("advisory"));
        assert!(findings[0].reason.contains("re_audit"));
    }

    #[test]
    fn reconcile_seed_never_mutates_the_input_capsules() {
        let capsule = Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        let capsules = vec![capsule.clone()];
        let _ = reconcile_seed(&capsules);
        assert_eq!(capsules[0], capsule, "reconcile_seed takes &[Capsule], not &mut -- it cannot mutate");
    }

    #[test]
    fn reconcile_seed_does_not_touch_the_metabolize_doors_counters() {
        // reconcile_seed has no door parameter at all -- this test pins that
        // absence structurally: a door built alongside it stays untouched.
        let door = MetabolizeDoor::new();
        let capsules = vec![Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory)];
        let _ = reconcile_seed(&capsules);
        assert_eq!(door.admissions_minted(), 0);
        assert_eq!(door.re_audits_minted(), 0);
    }

    #[test]
    fn advisory_finding_is_clonable_and_equality_comparable() {
        let capsule = Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        let findings = reconcile_seed(&[capsule]);
        let cloned = findings[0].clone();
        assert_eq!(cloned, findings[0]);
    }

    #[test]
    fn advisory_finding_debug_format_does_not_panic() {
        let capsule = Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        let findings = reconcile_seed(&[capsule]);
        assert!(format!("{:?}", findings[0]).contains("AdvisoryFinding"));
    }

    #[test]
    fn distinct_advisory_findings_over_different_capsules_are_not_equal() {
        let capsules = vec![
            Capsule::genesis(json!(1))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory),
            Capsule::genesis(json!(2))
                .expect("valid")
                .with_authority(CapsuleAuthority::Advisory),
        ];
        let findings = reconcile_seed(&capsules);
        assert_ne!(findings[0], findings[1]);
    }

    #[test]
    fn reconcile_seed_over_a_single_authoritative_capsule_returns_empty() {
        let capsules = vec![Capsule::genesis(json!(1)).expect("valid")];
        assert!(reconcile_seed(&capsules).is_empty());
    }

    #[test]
    fn reconcile_seed_over_a_single_advisory_capsule_returns_one_finding() {
        let capsules = vec![Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory)];
        let findings: Vec<AdvisoryFinding> = reconcile_seed(&capsules);
        assert_eq!(findings.len(), 1);
    }

    // ==== end-to-end: TTL expiry -> reconcile_seed flags it as advisory =====

    #[test]
    fn end_to_end_ttl_expired_capsule_is_flagged_by_reconcile_seed() {
        let mut c = capsule_with_ttl(1_000, 0);
        let clock = FixedClock(5_000);
        apply_ttl(&mut c, Some(&clock));
        assert_eq!(c.authority, CapsuleAuthority::Advisory);
        let findings = reconcile_seed(&[c]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].capsule_index, 0);
    }

    #[test]
    fn end_to_end_reconcile_seed_finding_can_be_followed_by_a_real_re_audit_that_repasses() {
        // Structurally proves the ONLY path back to Authoritative: a human
        // reads the AdvisoryFinding, then separately calls re_audit (never
        // anything reachable from the finding value itself).
        let mut c = capsule_with_ttl(1_000, 0);
        let clock = FixedClock(5_000);
        apply_ttl(&mut c, Some(&clock));
        let findings = reconcile_seed(&[c.clone()]);
        assert_eq!(findings.len(), 1);

        let mut door = MetabolizeDoor::new();
        let judge = |_: &Capsule| true;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.outcome, ReAuditOutcome::Repassed);
    }

    #[test]
    fn end_to_end_reconcile_seed_finding_can_be_followed_by_a_real_re_audit_that_drops() {
        let mut c = capsule_with_ttl(1_000, 0);
        let clock = FixedClock(5_000);
        apply_ttl(&mut c, Some(&clock));
        let findings = reconcile_seed(&[c.clone()]);
        assert_eq!(findings.len(), 1);

        let mut door = MetabolizeDoor::new();
        let judge = |_: &Capsule| false;
        let result = re_audit(&mut door, &c, &judge, ACTOR, TS).expect("re-audits");
        assert_eq!(result.outcome, ReAuditOutcome::DroppedToAdvisory);
    }
}
