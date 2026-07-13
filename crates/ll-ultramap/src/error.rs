//! The one crate error every fallible `ll-ultramap` operation returns.
//!
//! Fiber F2R (`DESIGN_ULTRAMAP_P0.md` §3): a single, narrow, typed
//! [`thiserror`](https://docs.rs/thiserror) enum — never a `Box<dyn
//! Error>`, never a per-module error family. Every other module in this
//! crate that can fail returns `Result<_, UltramapError>`. Two related
//! P0 laws this type encodes directly in its variant shapes:
//!
//! - **Versioned/Live split (D-TAXONOMY):** [`UltramapError::NotYetImplemented`]
//!   is the *only* outcome a P0 caller may ever observe from a `Live`
//!   surface resolution path — there is no P0 code path that stamps a
//!   `Live` anchor `Fresh` by accident, because the attempt itself is a
//!   typed error, not a partially-successful value.
//! - **Self-attestation is structurally forbidden (D-SELF/NA-4):**
//!   [`UltramapError::SelfAttestation`] is the refusal
//!   [`crate::edge::Edge::new`] (a later fiber) returns when a
//!   `SelfMap`-provenance edge attempts an attestation relation — the map
//!   may never testify to its own freshness.
//!
//! `fdio::FdIoError` (a later fiber's mechanism-only error, see
//! `DESIGN_ULTRAMAP_P0.md` §7) is deliberately **not** convertible into
//! this type via a blanket `From` impl — each extractor boundary maps it
//! into [`UltramapError::Io`] / [`UltramapError::UnsafeTarget`] via a
//! small, explicit `match`, exactly as `ll_memory::graph` maps its own
//! `FdIoError`, so `fdio` stays a pure mechanism with no policy opinion
//! about *this* crate's error shape.

use thiserror::Error;

/// The single error type every fallible `ll-ultramap` operation returns.
///
/// Deliberately narrow and typed rather than `Box<dyn std::error::Error>`:
/// every caller (extractor, `resolve.rs`, `ll-cli`'s `ultramap` command)
/// matches on a fixed, closed set of failure shapes instead of parsing an
/// opaque message string. No variant borrows; every payload is owned
/// (`String`), so the error can be cloned, compared, and threaded through
/// `Result` values that themselves need to be `Clone`/`PartialEq` for
/// tests without extra plumbing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UltramapError {
    /// A read (source file, dump, receipt, census) failed for a
    /// non-"missing" reason (permission denied, a plain file blocking a
    /// directory, a truncated read, ...). A *missing* surface is never
    /// this variant — extractors report a missing surface as an empty
    /// `Extraction`, honest rather than fabricated (`DESIGN_ULTRAMAP_P0.md`
    /// §9-§13).
    #[error("i/o error at '{path}': {reason}")]
    Io {
        /// The path (for display only) the failing operation concerned.
        path: String,
        /// A human-readable reason, rendered from the underlying
        /// `std::io::Error`/git stderr.
        reason: String,
    },
    /// A symlink was found where a plain file/directory was required —
    /// refused, never followed (the fd-relative `O_NOFOLLOW` guarantee
    /// `fdio.rs`, a later fiber, enforces mechanically).
    #[error("refusing to read '{path}': a symlink was found where a plain file/directory was required")]
    UnsafeTarget {
        /// The path (for display only) whose entry was refused.
        path: String,
    },
    /// A surface's source could not be parsed into its typed form (a
    /// malformed `just --dump` JSON, an invalid runbook TOML, an
    /// unparseable `docs/graph/graph.json`, a broken receipt chain, a
    /// `syn` parse failure over a `.rs` file, ...).
    #[error("failed to parse {surface} at '{path}': {reason}")]
    Parse {
        /// The surface being parsed (a short label, e.g. `"code"`,
        /// `"just"`, `"runbook"`, `"receipt"`, `"graph"`).
        surface: String,
        /// The path (for display only) whose content failed to parse.
        path: String,
        /// A human-readable reason the parse failed.
        reason: String,
    },
    /// A read-only git plumbing call (`rev-parse` / `diff --name-status` /
    /// `cat-file`) failed. `repo.rs` (fiber F2R, this same lease) is the
    /// **only** module that ever shells `git`, and it never runs a
    /// mutating subcommand — a non-zero exit here is always a genuine
    /// failure (a missing/unknown revision, a directory that is not a
    /// git repository, ...), never a policy refusal.
    #[error("git {op} failed: {reason}")]
    Git {
        /// The git subcommand attempted (e.g. `"rev-parse"`,
        /// `"diff --name-status"`).
        op: String,
        /// The captured stderr (trimmed), or another human-readable
        /// reason when the process could not even be spawned.
        reason: String,
    },
    /// Two extractions produced the same [`crate::AnchorId`] with a
    /// conflicting derivation at the same commit (a genuine determinism
    /// defect — [`crate::graph::FederatedGraph::build`], a later fiber,
    /// raises this rather than silently keeping either candidate).
    #[error("anchor id {id} appears twice with conflicting derivations at the same commit")]
    AnchorConflict {
        /// The conflicting [`crate::AnchorId`]'s hex display.
        id: String,
    },
    /// A census/Inferred edge attempted an attestation relation (U-09):
    /// structurally this should be unreachable ([`crate::edge::CensusEdge`]
    /// has no field or method that can express a [`crate::edge::Relation`]),
    /// but this variant exists as the typed refusal for any call site that
    /// nonetheless tries to bridge Inferred evidence into attestation
    /// logic.
    #[error("an inferred edge may never bear an attestation relation ('{relation}') — U-09")]
    InferredAttestation {
        /// The raw census relation string (e.g. `"calls"`) that was
        /// refused as an attestation.
        relation: String,
    },
    /// A `Self`-provenance edge attempted an attestation relation
    /// (D-SELF/NA-4: the map may never testify to its own freshness).
    /// [`crate::edge::Edge::new`], a later fiber, is the sole place this
    /// is raised.
    #[error("the map may never attest to itself (self-attestation forbidden — D-SELF/NA-4)")]
    SelfAttestation,
    /// A `Live` surface resolution was attempted at P0 (Versioned-only
    /// spike). Every P0 caller that reaches a `Live` branch — the
    /// `resolve_live` helper `resolve.rs` declares, a later fiber — gets
    /// exactly this typed refusal; it is the **only** way a P0 build can
    /// observe a `Live` outcome, so "no-token → `Unversioned`, never
    /// `Fresh`" can never be silently bypassed by a stub Live path that
    /// happens to return something else.
    #[error("live surface '{surface}' is not implemented at P0 (Versioned-only spike); lands at P-Live")]
    NotYetImplemented {
        /// The `Live` surface's wire label (see
        /// [`crate::anchor::Surface::wire`], a later fiber) that was
        /// requested.
        surface: String,
    },
    /// Serializing a resolve/audit result to JSON failed (should not
    /// happen for the closed, `serde`-derived types this crate produces;
    /// kept as a typed outcome rather than a panic so a pathological
    /// future payload degrades honestly).
    #[error("serialization failed: {reason}")]
    Serialize {
        /// A human-readable reason the serialization failed.
        reason: String,
    },
}

impl UltramapError {
    /// Returns `true` iff this is [`UltramapError::NotYetImplemented`] —
    /// the one outcome a P0 caller sees from a `Live` surface resolution
    /// path. Named to mirror `fdio::FdIoError::is_not_found`'s predicate
    /// style (a later fiber's mechanism error uses the same "narrow
    /// boolean question" shape for its own most load-bearing branch).
    #[must_use]
    pub fn is_not_yet_implemented(&self) -> bool {
        matches!(self, UltramapError::NotYetImplemented { .. })
    }

    /// Returns `true` iff this is [`UltramapError::SelfAttestation`] — the
    /// structural refusal the map may never attest to itself
    /// (D-SELF/NA-4).
    #[must_use]
    pub fn is_self_attestation(&self) -> bool {
        matches!(self, UltramapError::SelfAttestation)
    }

    /// A short, stable tag naming this error's variant (`"io"`,
    /// `"unsafe_target"`, `"parse"`, `"git"`, `"anchor_conflict"`,
    /// `"inferred_attestation"`, `"self_attestation"`,
    /// `"not_yet_implemented"`, `"serialize"`) — useful for a caller that
    /// wants to bucket failures (metrics, `--json` error envelopes)
    /// without formatting the full `Display` message. Exhaustively
    /// matched (no wildcard arm) so adding a tenth variant is a compile
    /// error here until this function is updated.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            UltramapError::Io { .. } => "io",
            UltramapError::UnsafeTarget { .. } => "unsafe_target",
            UltramapError::Parse { .. } => "parse",
            UltramapError::Git { .. } => "git",
            UltramapError::AnchorConflict { .. } => "anchor_conflict",
            UltramapError::InferredAttestation { .. } => "inferred_attestation",
            UltramapError::SelfAttestation => "self_attestation",
            UltramapError::NotYetImplemented { .. } => "not_yet_implemented",
            UltramapError::Serialize { .. } => "serialize",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::UltramapError;

    // ------------------------------------------------------------------
    // One canonical instance of every variant, used by the data-driven
    // tests below (`all_variants`). Keeping this list exhaustive-by-hand
    // (rather than deriving it) means a newly added variant is a silent
    // gap here, not a compile error — the tests below therefore always
    // pin the count with an explicit `assert_eq!(all_variants().len(), 9)`
    // so a forgotten addition is caught, not silently under-tested.
    // ------------------------------------------------------------------

    fn all_variants() -> Vec<UltramapError> {
        vec![
            UltramapError::Io {
                path: "a/b.rs".to_string(),
                reason: "permission denied".to_string(),
            },
            UltramapError::UnsafeTarget {
                path: "a/b.rs".to_string(),
            },
            UltramapError::Parse {
                surface: "code".to_string(),
                path: "a/b.rs".to_string(),
                reason: "unexpected token".to_string(),
            },
            UltramapError::Git {
                op: "rev-parse".to_string(),
                reason: "fatal: not a git repository".to_string(),
            },
            UltramapError::AnchorConflict {
                id: "deadbeef".to_string(),
            },
            UltramapError::InferredAttestation {
                relation: "calls".to_string(),
            },
            UltramapError::SelfAttestation,
            UltramapError::NotYetImplemented {
                surface: "live:memory:hms".to_string(),
            },
            UltramapError::Serialize {
                reason: "float NaN".to_string(),
            },
        ]
    }

    #[test]
    fn all_variants_covers_exactly_nine_shapes() {
        assert_eq!(all_variants().len(), 9, "update this fixture whenever a variant is added or removed");
    }

    // ---- Display: exact wording per DESIGN_ULTRAMAP_P0.md §3 ----------

    #[test]
    fn io_display_format() {
        let err = UltramapError::Io {
            path: "docs/x.md".to_string(),
            reason: "permission denied".to_string(),
        };
        assert_eq!(err.to_string(), "i/o error at 'docs/x.md': permission denied");
    }

    #[test]
    fn unsafe_target_display_format() {
        let err = UltramapError::UnsafeTarget {
            path: "docs/x.md".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "refusing to read 'docs/x.md': a symlink was found where a plain file/directory was required"
        );
    }

    #[test]
    fn parse_display_format() {
        let err = UltramapError::Parse {
            surface: "just".to_string(),
            path: "Justfile".to_string(),
            reason: "unexpected EOF".to_string(),
        };
        assert_eq!(err.to_string(), "failed to parse just at 'Justfile': unexpected EOF");
    }

    #[test]
    fn git_display_format() {
        let err = UltramapError::Git {
            op: "diff --name-status".to_string(),
            reason: "unknown revision".to_string(),
        };
        assert_eq!(err.to_string(), "git diff --name-status failed: unknown revision");
    }

    #[test]
    fn anchor_conflict_display_format() {
        let err = UltramapError::AnchorConflict {
            id: "abc123".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "anchor id abc123 appears twice with conflicting derivations at the same commit"
        );
    }

    #[test]
    fn inferred_attestation_display_format() {
        let err = UltramapError::InferredAttestation {
            relation: "calls".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "an inferred edge may never bear an attestation relation ('calls') — U-09"
        );
    }

    #[test]
    fn self_attestation_display_format() {
        let err = UltramapError::SelfAttestation;
        assert_eq!(err.to_string(), "the map may never attest to itself (self-attestation forbidden — D-SELF/NA-4)");
    }

    #[test]
    fn not_yet_implemented_display_format() {
        let err = UltramapError::NotYetImplemented {
            surface: "live:loom".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "live surface 'live:loom' is not implemented at P0 (Versioned-only spike); lands at P-Live"
        );
    }

    #[test]
    fn serialize_display_format() {
        let err = UltramapError::Serialize {
            reason: "depth limit exceeded".to_string(),
        };
        assert_eq!(err.to_string(), "serialization failed: depth limit exceeded");
    }

    // ---- Field content survives verbatim into the rendered message ----

    #[test]
    fn io_all_fields_survive_into_display() {
        let err = UltramapError::Io {
            path: "UNIQUE-PATH-1".to_string(),
            reason: "UNIQUE-REASON-1".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("UNIQUE-PATH-1"));
        assert!(text.contains("UNIQUE-REASON-1"));
    }

    #[test]
    fn parse_all_three_fields_survive_into_display() {
        let err = UltramapError::Parse {
            surface: "UNIQUE-SURFACE".to_string(),
            path: "UNIQUE-PATH".to_string(),
            reason: "UNIQUE-REASON".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("UNIQUE-SURFACE"));
        assert!(text.contains("UNIQUE-PATH"));
        assert!(text.contains("UNIQUE-REASON"));
    }

    #[test]
    fn git_op_and_reason_both_survive_into_display() {
        let err = UltramapError::Git {
            op: "UNIQUE-OP".to_string(),
            reason: "UNIQUE-REASON".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("UNIQUE-OP"));
        assert!(text.contains("UNIQUE-REASON"));
    }

    #[test]
    fn anchor_conflict_id_field_survives_into_display() {
        let err = UltramapError::AnchorConflict {
            id: "UNIQUE-ID-XYZ".to_string(),
        };
        assert!(err.to_string().contains("UNIQUE-ID-XYZ"));
    }

    #[test]
    fn inferred_attestation_relation_field_survives_into_display() {
        let err = UltramapError::InferredAttestation {
            relation: "UNIQUE-RELATION".to_string(),
        };
        assert!(err.to_string().contains("UNIQUE-RELATION"));
    }

    #[test]
    fn not_yet_implemented_surface_field_survives_into_display() {
        let err = UltramapError::NotYetImplemented {
            surface: "UNIQUE-SURFACE-LABEL".to_string(),
        };
        assert!(err.to_string().contains("UNIQUE-SURFACE-LABEL"));
    }

    // ---- PartialEq / Eq: reflexive, field-sensitive, variant-sensitive -

    #[test]
    fn io_equality_same_fields() {
        let a = UltramapError::Io {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::Io {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        assert_eq!(a, b);
    }

    #[test]
    fn io_inequality_different_path() {
        let a = UltramapError::Io {
            path: "p1".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::Io {
            path: "p2".to_string(),
            reason: "r".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn io_inequality_different_reason() {
        let a = UltramapError::Io {
            path: "p".to_string(),
            reason: "r1".to_string(),
        };
        let b = UltramapError::Io {
            path: "p".to_string(),
            reason: "r2".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn unsafe_target_equality() {
        let a = UltramapError::UnsafeTarget { path: "p".to_string() };
        let b = UltramapError::UnsafeTarget { path: "p".to_string() };
        assert_eq!(a, b);
    }

    #[test]
    fn unsafe_target_inequality_different_path() {
        let a = UltramapError::UnsafeTarget { path: "p1".to_string() };
        let b = UltramapError::UnsafeTarget { path: "p2".to_string() };
        assert_ne!(a, b);
    }

    #[test]
    fn parse_equality_same_fields() {
        let a = UltramapError::Parse {
            surface: "s".to_string(),
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn parse_inequality_different_surface() {
        let a = UltramapError::Parse {
            surface: "code".to_string(),
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::Parse {
            surface: "just".to_string(),
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn parse_inequality_different_path() {
        let a = UltramapError::Parse {
            surface: "s".to_string(),
            path: "p1".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::Parse {
            surface: "s".to_string(),
            path: "p2".to_string(),
            reason: "r".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn parse_inequality_different_reason() {
        let a = UltramapError::Parse {
            surface: "s".to_string(),
            path: "p".to_string(),
            reason: "r1".to_string(),
        };
        let b = UltramapError::Parse {
            surface: "s".to_string(),
            path: "p".to_string(),
            reason: "r2".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn git_equality_same_fields() {
        let a = UltramapError::Git {
            op: "rev-parse".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::Git {
            op: "rev-parse".to_string(),
            reason: "r".to_string(),
        };
        assert_eq!(a, b);
    }

    #[test]
    fn git_inequality_different_op() {
        let a = UltramapError::Git {
            op: "rev-parse".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::Git {
            op: "diff".to_string(),
            reason: "r".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn git_inequality_different_reason() {
        let a = UltramapError::Git {
            op: "rev-parse".to_string(),
            reason: "r1".to_string(),
        };
        let b = UltramapError::Git {
            op: "rev-parse".to_string(),
            reason: "r2".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn anchor_conflict_equality() {
        let a = UltramapError::AnchorConflict { id: "x".to_string() };
        let b = UltramapError::AnchorConflict { id: "x".to_string() };
        assert_eq!(a, b);
    }

    #[test]
    fn anchor_conflict_inequality() {
        let a = UltramapError::AnchorConflict { id: "x".to_string() };
        let b = UltramapError::AnchorConflict { id: "y".to_string() };
        assert_ne!(a, b);
    }

    #[test]
    fn inferred_attestation_equality() {
        let a = UltramapError::InferredAttestation {
            relation: "calls".to_string(),
        };
        let b = UltramapError::InferredAttestation {
            relation: "calls".to_string(),
        };
        assert_eq!(a, b);
    }

    #[test]
    fn inferred_attestation_inequality() {
        let a = UltramapError::InferredAttestation {
            relation: "calls".to_string(),
        };
        let b = UltramapError::InferredAttestation {
            relation: "imports".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn self_attestation_is_a_singleton_value() {
        // A unit variant carries no fields: any two constructions compare
        // equal (this is the vacuous-truth guard the design's own
        // acceptance note flags for other types — worth asserting
        // explicitly rather than assuming it "obviously" holds).
        assert_eq!(UltramapError::SelfAttestation, UltramapError::SelfAttestation);
    }

    #[test]
    fn not_yet_implemented_equality() {
        let a = UltramapError::NotYetImplemented {
            surface: "live:loom".to_string(),
        };
        let b = UltramapError::NotYetImplemented {
            surface: "live:loom".to_string(),
        };
        assert_eq!(a, b);
    }

    #[test]
    fn not_yet_implemented_inequality_different_surface() {
        let a = UltramapError::NotYetImplemented {
            surface: "live:loom".to_string(),
        };
        let b = UltramapError::NotYetImplemented {
            surface: "live:memory:hms".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn serialize_equality() {
        let a = UltramapError::Serialize { reason: "x".to_string() };
        let b = UltramapError::Serialize { reason: "x".to_string() };
        assert_eq!(a, b);
    }

    #[test]
    fn serialize_inequality() {
        let a = UltramapError::Serialize { reason: "x".to_string() };
        let b = UltramapError::Serialize { reason: "y".to_string() };
        assert_ne!(a, b);
    }

    // ---- cross-variant inequality (a Parse never equals a Git, etc.) --

    #[test]
    fn different_variants_are_never_equal_io_vs_unsafe_target() {
        let a = UltramapError::Io {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::UnsafeTarget { path: "p".to_string() };
        assert_ne!(a, b);
    }

    #[test]
    fn different_variants_are_never_equal_parse_vs_git() {
        let a = UltramapError::Parse {
            surface: "s".to_string(),
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let b = UltramapError::Git {
            op: "p".to_string(),
            reason: "r".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn different_variants_are_never_equal_anchor_conflict_vs_inferred_attestation() {
        let a = UltramapError::AnchorConflict { id: "x".to_string() };
        let b = UltramapError::InferredAttestation { relation: "x".to_string() };
        assert_ne!(a, b);
    }

    #[test]
    fn different_variants_are_never_equal_self_attestation_vs_not_yet_implemented() {
        let a = UltramapError::SelfAttestation;
        let b = UltramapError::NotYetImplemented {
            surface: "x".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn different_variants_are_never_equal_serialize_vs_io() {
        let a = UltramapError::Serialize { reason: "x".to_string() };
        let b = UltramapError::Io {
            path: "x".to_string(),
            reason: "x".to_string(),
        };
        assert_ne!(a, b);
    }

    // ---- is_not_yet_implemented / is_self_attestation predicates ------

    #[test]
    fn is_not_yet_implemented_true_for_that_variant() {
        let err = UltramapError::NotYetImplemented {
            surface: "live:loom".to_string(),
        };
        assert!(err.is_not_yet_implemented());
    }

    #[test]
    fn is_not_yet_implemented_false_for_every_other_variant() {
        for v in all_variants() {
            if matches!(v, UltramapError::NotYetImplemented { .. }) {
                continue;
            }
            assert!(!v.is_not_yet_implemented(), "{v:?} must not report is_not_yet_implemented()");
        }
    }

    #[test]
    fn is_self_attestation_true_for_that_variant() {
        assert!(UltramapError::SelfAttestation.is_self_attestation());
    }

    #[test]
    fn is_self_attestation_false_for_every_other_variant() {
        for v in all_variants() {
            if matches!(v, UltramapError::SelfAttestation) {
                continue;
            }
            assert!(!v.is_self_attestation(), "{v:?} must not report is_self_attestation()");
        }
    }

    // ---- tag(): stable, exhaustive, unique per variant -----------------

    #[test]
    fn tag_is_unique_per_variant() {
        let tags: Vec<&'static str> = all_variants().iter().map(UltramapError::tag).collect();
        let mut sorted = tags.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), tags.len(), "every variant must have a distinct tag(), got {tags:?}");
    }

    #[test]
    fn tag_values_match_the_documented_strings() {
        assert_eq!(
            UltramapError::Io {
                path: String::new(),
                reason: String::new()
            }
            .tag(),
            "io"
        );
        assert_eq!(UltramapError::UnsafeTarget { path: String::new() }.tag(), "unsafe_target");
        assert_eq!(
            UltramapError::Parse {
                surface: String::new(),
                path: String::new(),
                reason: String::new()
            }
            .tag(),
            "parse"
        );
        assert_eq!(
            UltramapError::Git {
                op: String::new(),
                reason: String::new()
            }
            .tag(),
            "git"
        );
        assert_eq!(UltramapError::AnchorConflict { id: String::new() }.tag(), "anchor_conflict");
        assert_eq!(
            UltramapError::InferredAttestation { relation: String::new() }.tag(),
            "inferred_attestation"
        );
        assert_eq!(UltramapError::SelfAttestation.tag(), "self_attestation");
        assert_eq!(UltramapError::NotYetImplemented { surface: String::new() }.tag(), "not_yet_implemented");
        assert_eq!(UltramapError::Serialize { reason: String::new() }.tag(), "serialize");
    }

    // ---- Debug / Clone / std::error::Error / Send+Sync -----------------

    #[test]
    fn debug_format_is_nonempty_for_every_variant() {
        for v in all_variants() {
            assert!(!format!("{v:?}").is_empty());
        }
    }

    #[test]
    fn clone_produces_an_equal_value_for_every_variant() {
        for v in all_variants() {
            let cloned = v.clone();
            assert_eq!(v, cloned);
        }
    }

    #[test]
    fn display_is_nonempty_for_every_variant() {
        for v in all_variants() {
            assert!(!v.to_string().is_empty());
        }
    }

    #[test]
    fn every_display_message_is_distinct_across_the_nine_canonical_instances() {
        let mut messages: Vec<String> = all_variants().iter().map(std::string::ToString::to_string).collect();
        let before = messages.len();
        messages.sort();
        messages.dedup();
        assert_eq!(messages.len(), before, "two distinct variants rendered an identical Display message");
    }

    #[test]
    fn std_error_source_is_none_for_every_variant() {
        // No variant uses `#[from]`, so `thiserror` never wires a `source()`
        // — this is the "no variant carries a non-Clone payload wrapped
        // behind an opaque source" acceptance note made explicit.
        for v in all_variants() {
            let as_dyn: &dyn std::error::Error = &v;
            assert!(as_dyn.source().is_none(), "{v:?} unexpectedly has a source()");
        }
    }

    #[test]
    fn error_implements_std_error_trait_object_safely() {
        let err = UltramapError::SelfAttestation;
        let as_dyn: &dyn std::error::Error = &err;
        assert!(!as_dyn.to_string().is_empty());
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn error_is_send_and_sync() {
        assert_send_sync::<UltramapError>();
    }

    #[test]
    fn error_is_usable_as_a_result_err_type() {
        fn fails() -> Result<(), UltramapError> {
            Err(UltramapError::Git {
                op: "rev-parse".to_string(),
                reason: "boom".to_string(),
            })
        }
        assert!(fails().is_err());
    }

    // ---- Robustness: unicode / empty-field values never panic ---------

    #[test]
    fn display_handles_empty_string_fields() {
        let err = UltramapError::Io {
            path: String::new(),
            reason: String::new(),
        };
        assert_eq!(err.to_string(), "i/o error at '': ");
    }

    #[test]
    fn display_handles_unicode_in_fields() {
        let err = UltramapError::Parse {
            surface: "\u{6587}\u{4ef6}".to_string(),
            path: "docs/\u{30c9}\u{30ad}\u{30e5}\u{30e1}\u{30f3}\u{30c8}.md".to_string(),
            reason: "\u{274c} malformed".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains('\u{274c}'));
        assert!(text.contains("docs/"));
    }

    #[test]
    fn display_handles_a_long_field_without_truncation() {
        let long_reason = "x".repeat(4096);
        let err = UltramapError::Serialize {
            reason: long_reason.clone(),
        };
        assert!(err.to_string().contains(&long_reason));
    }

    // ---- exhaustive match compiles without a wildcard arm --------------

    #[test]
    fn exhaustive_match_over_every_variant_compiles_and_runs() {
        for v in all_variants() {
            let described = match v {
                UltramapError::Io { .. } => "io",
                UltramapError::UnsafeTarget { .. } => "unsafe_target",
                UltramapError::Parse { .. } => "parse",
                UltramapError::Git { .. } => "git",
                UltramapError::AnchorConflict { .. } => "anchor_conflict",
                UltramapError::InferredAttestation { .. } => "inferred_attestation",
                UltramapError::SelfAttestation => "self_attestation",
                UltramapError::NotYetImplemented { .. } => "not_yet_implemented",
                UltramapError::Serialize { .. } => "serialize",
            };
            assert!(!described.is_empty());
        }
    }
}
