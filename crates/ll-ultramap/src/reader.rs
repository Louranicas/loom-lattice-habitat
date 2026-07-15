//! B3.5 (F3/C1 CONVERGENT) — the fold/replay reader: this crate's first
//! **live in-substrate consumer** of the `series.jsonl` corpus `emit.rs`
//! (B2) writes, and the exit-(d) "consumed by ≥1 non-agent organ" closure
//! (`ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B3, finding F3/C1).
//!
//! # Why this is a separate module, not more of `emit.rs`
//!
//! `emit.rs` already carries the WRITE side (`FrameSink`/`FileFrameSink`) at
//! 2,700+ lines; this module owns the READ side exclusively, mirroring the
//! `frame.rs`/`emit.rs` split's own no-god-module rationale. It depends only
//! on [`crate::frame::FrameMeta`] (the `Deserialize`-able reader-contract
//! seam B1 already built for exactly this purpose) and [`crate::fdio`] — it
//! never depends on `emit.rs`'s own `FrameSink`/`FileFrameSink` machinery,
//! so it can build independently of any particular sink implementation.
//!
//! # Never reconstructs an authoritative `MapFrame`
//!
//! [`crate::frame::MapFrame`] is `Serialize`-only by construction (the
//! forgery closure `frame.rs`'s own doc comment documents at length) — no
//! code anywhere in this crate can parse one back from bytes. This reader
//! never tries: it parses only [`FrameMeta`], the minimal, deliberately
//! non-authoritative header B1 built for precisely this reader. A
//! [`ReplayReport`] is therefore a re-derived SUMMARY over a sequence of
//! headers, never a reconstructed frame.
//!
//! # The accept-gate is fail-closed, per record, never per file
//!
//! Every line is independently run through [`FrameMeta::verify_schema`]
//! (the same [`crate::frame::parse_schema_tag`] accept-gate a genuine reader
//! is expected to run — `frame.rs`'s own doc comment). A record whose
//! `schema` names an unsupported major version is rejected and counted in
//! [`ReplayReport::schema_rejected`] — its `orphan_count`/`generation` are
//! never folded into this report's running state, so a forged or
//! schema-mismatched record can never smuggle a fabricated orphan-delta or
//! generation boundary into an otherwise-legitimate replay. One rejected
//! record never aborts replay of the records around it.
//!
//! # Malformed content is counted, never a panic and never fatal
//!
//! A line that is not even well-formed JSON (a truncated tail — see
//! `emit.rs`'s own doc comment, "Fail-open": a crash mid-append leaves at
//! most one trailing, newline-less partial fragment) fails
//! `serde_json::from_str::<FrameMeta>` and is counted in
//! [`ReplayReport::malformed_skipped`], never propagated as an error and
//! never a panic. [`replay_series`]'s only fallible outcomes
//! ([`ReaderError`]) are CONSTRUCTION-time refusals — a missing/symlinked
//! directory ancestor, or a symlinked `series.jsonl` leaf — never a
//! per-line content defect.
//!
//! # fd-relative, `O_NOFOLLOW`, reused (never re-authored) from `fdio.rs`
//!
//! [`crate::fdio::parent_dir_or_cwd`] locates the series file's parent
//! directory, [`crate::fdio::open_existing_dir_chain`] pins it read-only
//! (refusing a missing or symlinked ancestor — never creating one, per this
//! crate's "no write syscall at all" read-side law), and
//! [`crate::fdio::read_file_no_follow`] reads the leaf, refusing a symlink
//! squatting on the leaf name rather than following it (mapped to
//! [`ReaderError::Unsafe`]). A genuinely missing `series.jsonl` (the honest
//! "no frame has ever been emitted yet" state) is [`Ok`]`(None)` from that
//! primitive — [`replay_series`] returns an all-zero
//! [`ReplayReport::default`] for that case, never an error: an empty corpus
//! is a state to report, not a refusal.
//!
//! # F6 — the "orphans-closed" delta, the differentiating signal off a
//! measured-but-otherwise-inert count
//!
//! [`ReplayReport::orphans_closed_since_previous`] is the raw, signed delta
//! (`previous.orphan_count - last.orphan_count`) between the LAST two
//! schema-accepted records in file order (append order — `series.jsonl` is
//! strictly append-only, so file order already IS chronological order,
//! never re-sorted here): positive when the most recent transition closed
//! orphans, negative when it opened new ones, `0` when unchanged or when
//! fewer than two records were available to compare.
//! [`ReplayReport::total_orphans_closed`] is a **monotonically
//! non-decreasing accumulator**: the sum, across EVERY consecutive
//! schema-accepted pair in the whole replayed sequence, of only the
//! POSITIVE per-transition deltas (a transition that opened new orphans
//! contributes `0` here, never a negative adjustment) — this module's own
//! test suite proves the two fields can diverge
//! (`total_orphans_closed_never_decreases_even_when_a_later_transition_reopens_orphans`).

use std::fmt;
use std::path::Path;

use serde::Serialize;

use crate::fdio::{self, FdIoError};
use crate::frame::FrameMeta;

/// Why [`replay_series`] refused to run at all — see this module's own
/// top-of-file doc comment: these are CONSTRUCTION-time refusals only. A
/// malformed or schema-rejected LINE never produces one of these; it is
/// counted in the returned [`ReplayReport`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReaderError {
    /// A symlink was found where a plain directory/file was required —
    /// either an ancestor directory in `series_path`'s parent chain, or
    /// `series_path`'s own leaf name — and was refused rather than
    /// followed.
    Unsafe(String),
    /// Any other construction-time read failure: a missing ancestor
    /// directory (never created — this crate's read-side carries no write
    /// syscall), a permission failure, an oversized file exceeding
    /// [`crate::fdio::DEFAULT_MAX_READ_BYTES`], or `series_path` having no
    /// file-name component at all.
    Io(String),
}

impl fmt::Display for ReaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsafe(reason) => write!(f, "ultramap replay: refused an unsafe path: {reason}"),
            Self::Io(reason) => write!(f, "ultramap replay: {reason}"),
        }
    }
}

impl std::error::Error for ReaderError {}

/// Maps one [`FdIoError`] (from either the directory-chain pin or the leaf
/// read) into a [`ReaderError`] — the one conversion site both
/// [`replay_series`] call paths share.
fn map_fdio_error(err: FdIoError) -> ReaderError {
    match err {
        FdIoError::UnsafeTarget { path } => ReaderError::Unsafe(format!("{path}: symlink refused")),
        FdIoError::Io { path, reason, .. } => ReaderError::Io(format!("{path}: {reason}")),
        FdIoError::TooLarge { path, limit } => ReaderError::Io(format!("{path}: exceeds the {limit}-byte limit")),
    }
}

/// The re-derived summary [`replay_series`] returns over one `series.jsonl`
/// corpus — see this module's own top-of-file doc comment for the full
/// semantics of every field. `Serialize` (not `Deserialize`): this is an
/// OUTPUT summary a caller (the eventual `ll-cli ultramap replay --json`
/// verb) prints, never a wire record this crate itself needs to parse back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReplayReport {
    /// How many lines parsed as valid JSON, passed
    /// [`FrameMeta::verify_schema`]'s accept-gate, and were folded into this
    /// report — never counts a malformed or schema-rejected line.
    pub frame_count: usize,
    /// How many lines failed to parse as [`FrameMeta`] JSON at all (a
    /// truncated tail fragment, or any other malformed content) — skipped,
    /// never a panic and never fatal to the surrounding replay.
    pub malformed_skipped: usize,
    /// How many lines parsed as valid [`FrameMeta`] JSON but failed
    /// [`FrameMeta::verify_schema`]'s accept-gate (an unsupported major or
    /// an unrecognized family) — fail-closed rejected, never folded into
    /// [`ReplayReport::frame_count`] or this report's orphan-delta state.
    pub schema_rejected: usize,
    /// The raw, signed orphan-count delta between the LAST two
    /// schema-accepted records in file (append) order: positive = orphans
    /// closed since the prior record, negative = new orphans opened, `0`
    /// when unchanged or when fewer than two records exist to compare. See
    /// this module's own top-of-file doc comment ("F6") for why this is
    /// distinct from [`ReplayReport::total_orphans_closed`].
    pub orphans_closed_since_previous: i64,
    /// The cumulative sum, across every consecutive schema-accepted pair in
    /// the whole replayed sequence, of only the POSITIVE per-transition
    /// deltas — a monotonically non-decreasing "total closings observed"
    /// accumulator, never decremented by a transition that opened new
    /// orphans instead. See this module's own top-of-file doc comment
    /// ("F6").
    pub total_orphans_closed: i64,
    /// [`FrameMeta::generation`] of the FIRST schema-accepted record in
    /// file order, or [`None`] if [`ReplayReport::frame_count`] is `0`.
    pub first_generation: Option<String>,
    /// [`FrameMeta::generation`] of the LAST schema-accepted record in file
    /// order, or [`None`] if [`ReplayReport::frame_count`] is `0`.
    pub last_generation: Option<String>,
}

/// Replays one `series.jsonl` corpus (or any file sharing its one-JSON-
/// object-per-line shape) into a [`ReplayReport`] — see this module's own
/// top-of-file doc comment for the full contract: fd-relative + `O_NOFOLLOW`
/// (a symlinked `series_path` leaf, or a symlinked/missing ancestor
/// directory, is refused, never followed or created); every line is parsed
/// and accept-gated independently (a malformed or schema-rejected line is
/// counted, never fatal); a genuinely missing `series_path` is an honest,
/// all-zero [`ReplayReport::default`], never an error.
///
/// # Errors
///
/// Returns [`ReaderError::Unsafe`] if `series_path`'s own leaf name is a
/// symlink, or if a directory component in its parent chain is a symlink.
/// Returns [`ReaderError::Io`] if a directory component in its parent chain
/// is missing (never created — this crate's read side carries no write
/// syscall), if `series_path` has no file-name component, if the file's
/// content exceeds [`crate::fdio::DEFAULT_MAX_READ_BYTES`], or for any other
/// genuine read failure. Never returns an error for a malformed or
/// schema-rejected LINE (see this module's own top-of-file doc comment) —
/// those are counted in the returned [`ReplayReport`] instead.
pub fn replay_series(series_path: &Path) -> Result<ReplayReport, ReaderError> {
    let Some(bytes) = read_series_bytes(series_path)? else {
        return Ok(ReplayReport::default());
    };
    Ok(fold_lines(&bytes))
}

/// Reads `series_path` (the SAME fd-relative + `O_NOFOLLOW` discipline as
/// [`replay_series`]) and returns the LAST schema-accepted [`FrameMeta`]
/// record in file (append) order, or [`None`] if the file is missing/empty
/// or no record in it ever passed [`FrameMeta::verify_schema`]'s
/// accept-gate. A cheaper, single-record complement to [`replay_series`]'s
/// whole-corpus fold — for a caller (the `ll-cli ultramap frame` read mode)
/// that wants only the most recently emitted frame's own header, not an
/// aggregate summary over every record. Never reconstructs an authoritative
/// [`crate::frame::MapFrame`] — see this module's own top-of-file doc
/// comment.
///
/// # Errors
///
/// See [`replay_series`]'s own doc comment — the same construction-time-only
/// refusals, never a per-line content defect (a malformed or
/// schema-rejected line before the true last accepted record is silently
/// skipped over, exactly as [`replay_series`] counts rather than aborts on
/// one).
pub fn last_frame_meta(series_path: &Path) -> Result<Option<FrameMeta>, ReaderError> {
    let Some(bytes) = read_series_bytes(series_path)? else {
        return Ok(None);
    };
    Ok(fold_last_meta(&bytes))
}

/// The shared fd-relative + `O_NOFOLLOW` read [`replay_series`] and
/// [`last_frame_meta`] both perform: pins `series_path`'s parent directory
/// read-only (refusing a missing or symlinked ancestor), then reads the
/// leaf (refusing a symlink squatting on the leaf name). `Ok(None)` is the
/// honest "no file has ever been written here yet" state — never an error.
fn read_series_bytes(series_path: &Path) -> Result<Option<Vec<u8>>, ReaderError> {
    let Some(file_name) = series_path.file_name() else {
        return Err(ReaderError::Io(format!("{}: series path has no file name component", series_path.display())));
    };
    let dir = fdio::parent_dir_or_cwd(series_path);
    let dir_fd = fdio::open_existing_dir_chain(&dir).map_err(map_fdio_error)?;
    let display = dir.join(file_name);
    fdio::read_file_no_follow(&dir_fd, file_name, &display, fdio::DEFAULT_MAX_READ_BYTES).map_err(map_fdio_error)
}

/// The pure fold over `bytes` (already read) that keeps only the LAST
/// schema-accepted [`FrameMeta`] — [`last_frame_meta`]'s own filesystem-free
/// core, mirroring [`fold_lines`]'s own split rationale.
#[must_use]
fn fold_last_meta(bytes: &[u8]) -> Option<FrameMeta> {
    let text = String::from_utf8_lossy(bytes);
    let mut last = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(meta) = serde_json::from_str::<FrameMeta>(line) else {
            continue;
        };
        if meta.verify_schema().is_err() {
            continue;
        }
        last = Some(meta);
    }
    last
}

/// The pure fold over `bytes` (already read) into a [`ReplayReport`] — split
/// out of [`replay_series`] so the per-line accept-gate/fold logic is
/// directly unit-testable over hand-built byte content, without needing a
/// filesystem fixture for every case.
#[must_use]
fn fold_lines(bytes: &[u8]) -> ReplayReport {
    let text = String::from_utf8_lossy(bytes);
    let mut report = ReplayReport::default();
    let mut previous_orphan_count: Option<usize> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let meta: FrameMeta = match serde_json::from_str(line) {
            Ok(meta) => meta,
            Err(_parse_err) => {
                report.malformed_skipped += 1;
                continue;
            }
        };
        if meta.verify_schema().is_err() {
            report.schema_rejected += 1;
            continue;
        }

        report.frame_count += 1;
        if report.first_generation.is_none() {
            report.first_generation = Some(meta.generation.clone());
        }
        report.last_generation = Some(meta.generation.clone());

        if let Some(previous) = previous_orphan_count {
            let previous_i64 = i64::try_from(previous).unwrap_or(i64::MAX);
            let current_i64 = i64::try_from(meta.orphan_count).unwrap_or(i64::MAX);
            let delta = previous_i64 - current_i64;
            report.orphans_closed_since_previous = delta;
            if delta > 0 {
                // Untrusted input: `series.jsonl` may be tampered, so a
                // hostile log can present many large positive deltas (each
                // up to `i64::MAX`, the `orphan_count` clamp above) that fit
                // under the byte cap. A raw `+=` would overflow this i64
                // accumulator and PANIC under debug overflow-checks (a DoS on
                // this advisory reader) or wrap silently on release. Saturate
                // instead: the total is an advisory monotonic ceiling, and a
                // log claiming to close more than `i64::MAX` orphans is capped,
                // never crashed (cross-family SHO S1009378-B, probe 2).
                report.total_orphans_closed = report.total_orphans_closed.saturating_add(delta);
            }
        }
        previous_orphan_count = Some(meta.orphan_count);
    }

    report
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{fold_last_meta, fold_lines, last_frame_meta, map_fdio_error, replay_series, ReaderError, ReplayReport};
    use crate::fdio::FdIoError;
    use crate::frame::FrameScope;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-ultramap-reader-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    /// One minimal `FrameMeta`-shaped JSON line — every field
    /// [`crate::frame::FrameMeta`] needs, nothing else (mirrors the
    /// flattened shape `emit.rs`'s own `FrameRecord` writes, but without the
    /// (irrelevant to this reader) `"frame"` payload key).
    fn meta_line(generation: &str, orphan_count: usize, scope: &str) -> String {
        format!(
            r#"{{"schema":"habitat.map.frame.v1","generation":"{generation}","digest":"{}","orphan_count":{orphan_count},"total_exact_anchors":10,"scope":"{scope}"}}"#,
            "0".repeat(64)
        )
    }

    fn malformed_major_line(generation: &str) -> String {
        format!(
            r#"{{"schema":"habitat.map.frame.v9","generation":"{generation}","digest":"{}","orphan_count":1,"total_exact_anchors":10,"scope":"Recall"}}"#,
            "0".repeat(64)
        )
    }

    // ======================================================================
    // fold_lines — the pure, filesystem-free fold.
    // ======================================================================

    #[test]
    fn fold_lines_over_empty_bytes_is_the_default_report() {
        assert_eq!(fold_lines(b""), ReplayReport::default());
    }

    #[test]
    fn fold_lines_ignores_blank_lines() {
        let text = format!("\n\n{}\n\n", meta_line("gen1", 0, "Recall"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 1);
        assert_eq!(report.malformed_skipped, 0);
    }

    #[test]
    fn fold_lines_counts_a_single_valid_line() {
        let report = fold_lines(meta_line("gen1", 3, "Recall").as_bytes());
        assert_eq!(report.frame_count, 1);
        assert_eq!(report.first_generation.as_deref(), Some("gen1"));
        assert_eq!(report.last_generation.as_deref(), Some("gen1"));
    }

    #[test]
    fn fold_lines_first_and_last_generation_over_three_lines() {
        let text = [meta_line("gen1", 5, "Recall"), meta_line("gen2", 4, "Recall"), meta_line("gen3", 2, "FullMap")].join("\n");
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 3);
        assert_eq!(report.first_generation.as_deref(), Some("gen1"));
        assert_eq!(report.last_generation.as_deref(), Some("gen3"));
    }

    #[test]
    fn fold_lines_a_malformed_json_line_is_counted_not_fatal() {
        let text = format!("{}\nnot valid json at all\n{}", meta_line("gen1", 0, "Recall"), meta_line("gen2", 0, "Recall"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 2);
        assert_eq!(report.malformed_skipped, 1);
    }

    #[test]
    fn fold_lines_a_truncated_tail_fragment_is_counted_not_fatal() {
        // Mirrors emit.rs's own documented crash-mid-append shape: a
        // trailing, newline-less, incomplete JSON fragment.
        let text = format!("{}\n{{\"schema\":\"habitat.map.frame.v1\",\"generat", meta_line("gen1", 0, "Recall"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 1);
        assert_eq!(report.malformed_skipped, 1);
    }

    #[test]
    fn fold_lines_multiple_malformed_lines_are_all_counted() {
        let text = "garbage one\ngarbage two\ngarbage three".to_string();
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 0);
        assert_eq!(report.malformed_skipped, 3);
    }

    #[test]
    fn fold_lines_rejects_an_unsupported_schema_major_fail_closed() {
        let report = fold_lines(malformed_major_line("gen1").as_bytes());
        assert_eq!(report.frame_count, 0);
        assert_eq!(report.schema_rejected, 1);
        assert_eq!(report.malformed_skipped, 0, "a schema-major mismatch is a rejection, not a parse failure");
    }

    #[test]
    fn fold_lines_a_schema_rejected_record_never_updates_generation_or_orphan_state() {
        let text = format!("{}\n{}", meta_line("gen1", 5, "Recall"), malformed_major_line("gen-forged"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 1);
        assert_eq!(report.schema_rejected, 1);
        assert_eq!(report.last_generation.as_deref(), Some("gen1"), "the rejected record's generation must never be adopted");
    }

    #[test]
    fn fold_lines_rejects_an_unknown_schema_family_fail_closed() {
        let line = format!(
            r#"{{"schema":"totally.unknown.v1","generation":"g","digest":"{}","orphan_count":0,"total_exact_anchors":0,"scope":"Recall"}}"#,
            "0".repeat(64)
        );
        let report = fold_lines(line.as_bytes());
        assert_eq!(report.schema_rejected, 1);
    }

    #[test]
    fn fold_lines_a_single_line_has_no_orphan_delta_to_report() {
        let report = fold_lines(meta_line("gen1", 7, "Recall").as_bytes());
        assert_eq!(report.orphans_closed_since_previous, 0);
        assert_eq!(report.total_orphans_closed, 0);
    }

    #[test]
    fn fold_lines_orphans_closed_since_previous_is_positive_when_orphans_decrease() {
        let text = format!("{}\n{}", meta_line("gen1", 10, "Recall"), meta_line("gen2", 4, "Recall"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.orphans_closed_since_previous, 6);
        assert_eq!(report.total_orphans_closed, 6);
    }

    #[test]
    fn fold_lines_orphans_closed_since_previous_is_negative_when_orphans_increase() {
        let text = format!("{}\n{}", meta_line("gen1", 2, "Recall"), meta_line("gen2", 9, "Recall"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.orphans_closed_since_previous, -7);
        assert_eq!(report.total_orphans_closed, 0, "an opening transition must never contribute to the closed-only accumulator");
    }

    #[test]
    fn fold_lines_orphans_closed_since_previous_is_zero_when_unchanged() {
        let text = format!("{}\n{}", meta_line("gen1", 5, "Recall"), meta_line("gen2", 5, "Recall"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.orphans_closed_since_previous, 0);
        assert_eq!(report.total_orphans_closed, 0);
    }

    #[test]
    fn fold_lines_orphans_closed_since_previous_reflects_only_the_last_transition() {
        let text = [meta_line("gen1", 10, "Recall"), meta_line("gen2", 3, "Recall"), meta_line("gen3", 3, "Recall"), meta_line("gen4", 8, "Recall")].join("\n");
        let report = fold_lines(text.as_bytes());
        // Transitions: 10->3 (+7 closed), 3->3 (0), 3->8 (-5 opened). The
        // "since previous" field reflects only the LAST transition (-5).
        assert_eq!(report.orphans_closed_since_previous, -5);
    }

    /// **Overflow hardening — verbatim exploit vector (cross-family SHO
    /// S1009378-B, probe 2).** `orphan_count` is attacker-controllable
    /// (`series.jsonl` is untrusted and may be tampered). A log alternating
    /// `usize::MAX, 0, usize::MAX, 0` presents two `+i64::MAX` closed-deltas
    /// (each clamped through the `i64::try_from(..).unwrap_or(i64::MAX)` guard
    /// in [`fold_lines`]); the naive `+=` accumulation overflowed the i64
    /// total and PANICKED under the debug overflow-checks `cargo test` runs
    /// with — a `DoS` on this advisory reader. The fold must complete and
    /// saturate at `i64::MAX`, never panic. (64-bit only: on a 32-bit target
    /// `usize::MAX` fits in i64, the clamp never engages, and no overflow is
    /// reachable — so the exploit does not exist there.)
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn fold_lines_saturates_a_tampered_orphan_count_overflow_never_panics() {
        let text = [
            meta_line("gen1", usize::MAX, "Recall"),
            meta_line("gen2", 0, "Recall"),
            meta_line("gen3", usize::MAX, "Recall"),
            meta_line("gen4", 0, "Recall"),
        ]
        .join("\n");
        // Transitions: MAX->0 (+i64::MAX closed), 0->MAX (opened, not
        // accumulated), MAX->0 (+i64::MAX closed). The second closed-delta
        // would overflow a raw `i64 +=`; the fold must saturate instead.
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 4);
        assert_eq!(
            report.total_orphans_closed,
            i64::MAX,
            "the closed-orphan accumulator must saturate, not overflow, on a tampered log"
        );
    }

    #[test]
    fn total_orphans_closed_never_decreases_even_when_a_later_transition_reopens_orphans() {
        let text = [meta_line("gen1", 20, "Recall"), meta_line("gen2", 5, "Recall"), meta_line("gen3", 12, "Recall"), meta_line("gen4", 1, "Recall")].join("\n");
        let report = fold_lines(text.as_bytes());
        // Transitions: 20->5 (+15 closed), 5->12 (-7 opened, ignored), 12->1
        // (+11 closed). Total closed accumulates ONLY the positive
        // transitions: 15 + 11 = 26 -- never reduced by the -7 transition.
        assert_eq!(report.total_orphans_closed, 26);
        assert_eq!(report.orphans_closed_since_previous, 11, "the final transition alone");
    }

    #[test]
    fn total_orphans_closed_accumulates_across_many_closing_transitions() {
        let lines: Vec<String> = (0..10).rev().map(|n| meta_line(&format!("gen{n}"), n, "Recall")).collect();
        let report = fold_lines(lines.join("\n").as_bytes());
        assert_eq!(report.frame_count, 10);
        // 9->8->..->0: nine transitions, each closing exactly one orphan.
        assert_eq!(report.total_orphans_closed, 9);
    }

    #[test]
    fn fold_lines_frame_count_ignores_a_line_that_is_only_whitespace() {
        let text = format!("   \n{}\n\t\n", meta_line("gen1", 0, "Recall"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 1);
        assert_eq!(report.malformed_skipped, 0, "a whitespace-only line is not a malformed record, it is blank");
    }

    #[test]
    fn fold_lines_scope_field_is_accepted_for_both_variants() {
        let text = format!("{}\n{}", meta_line("gen1", 0, "Recall"), meta_line("gen2", 0, "FullMap"));
        let report = fold_lines(text.as_bytes());
        assert_eq!(report.frame_count, 2, "both FrameScope variants must parse through FrameMeta");
    }

    #[test]
    fn fold_lines_report_serializes_to_json_with_expected_keys() {
        let report = fold_lines(meta_line("gen1", 3, "Recall").as_bytes());
        let value = serde_json::to_value(&report).expect("serializes");
        let object = value.as_object().expect("object");
        for key in [
            "frame_count",
            "malformed_skipped",
            "schema_rejected",
            "orphans_closed_since_previous",
            "total_orphans_closed",
            "first_generation",
            "last_generation",
        ] {
            assert!(object.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn replay_report_default_is_all_zero_and_no_generations() {
        let report = ReplayReport::default();
        assert_eq!(report.frame_count, 0);
        assert_eq!(report.malformed_skipped, 0);
        assert_eq!(report.schema_rejected, 0);
        assert_eq!(report.orphans_closed_since_previous, 0);
        assert_eq!(report.total_orphans_closed, 0);
        assert!(report.first_generation.is_none());
        assert!(report.last_generation.is_none());
    }

    #[test]
    fn replay_report_clone_and_debug_are_usable() {
        let report = fold_lines(meta_line("gen1", 1, "Recall").as_bytes());
        let cloned = report.clone();
        assert_eq!(report, cloned);
        assert!(!format!("{report:?}").is_empty());
    }

    // ======================================================================
    // replay_series — the fd-relative, filesystem-backed entry point.
    // ======================================================================

    #[test]
    fn replay_series_over_a_missing_file_is_an_honest_empty_report_not_an_error() {
        let dir = scratch_dir("missing-file");
        let path = dir.join("series.jsonl");
        let report = replay_series(&path).expect("a missing file is not an error");
        assert_eq!(report, ReplayReport::default());
        cleanup(&dir);
    }

    #[test]
    fn replay_series_reads_real_lines_from_disk() {
        let dir = scratch_dir("real-lines");
        let path = dir.join("series.jsonl");
        let text = format!("{}\n{}\n", meta_line("real-gen-1", 4, "Recall"), meta_line("real-gen-2", 1, "FullMap"));
        std::fs::write(&path, text).expect("write");
        let report = replay_series(&path).expect("replays");
        assert_eq!(report.frame_count, 2);
        assert_eq!(report.first_generation.as_deref(), Some("real-gen-1"));
        assert_eq!(report.last_generation.as_deref(), Some("real-gen-2"));
        assert_eq!(report.orphans_closed_since_previous, 3);
        cleanup(&dir);
    }

    #[test]
    fn replay_series_refuses_a_symlinked_leaf() {
        let dir = scratch_dir("symlink-leaf");
        let real = dir.join("real-target.jsonl");
        std::fs::write(&real, meta_line("gen1", 0, "Recall")).expect("write real target");
        let link = dir.join("series.jsonl");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let err = replay_series(&link).expect_err("a symlinked leaf must be refused");
        assert!(matches!(err, ReaderError::Unsafe(_)), "expected Unsafe, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn replay_series_refuses_a_symlinked_parent_directory() {
        let dir = scratch_dir("symlink-parent");
        let real_subdir = dir.join("real-subdir");
        std::fs::create_dir_all(&real_subdir).expect("mkdir");
        std::fs::write(real_subdir.join("series.jsonl"), meta_line("gen1", 0, "Recall")).expect("write");
        let linked_subdir = dir.join("linked-subdir");
        std::os::unix::fs::symlink(&real_subdir, &linked_subdir).expect("symlink");
        let err = replay_series(&linked_subdir.join("series.jsonl")).expect_err("a symlinked ancestor must be refused");
        assert!(matches!(err, ReaderError::Unsafe(_)), "expected Unsafe, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn replay_series_errors_on_a_missing_ancestor_directory_never_creating_one() {
        let dir = scratch_dir("missing-ancestor");
        let path = dir.join("this-subdir-does-not-exist").join("series.jsonl");
        let err = replay_series(&path).expect_err("a missing ancestor directory must be refused");
        assert!(matches!(err, ReaderError::Io(_)), "expected Io, got {err:?}");
        assert!(!path.parent().expect("has parent").exists(), "the missing directory must never be created");
        cleanup(&dir);
    }

    #[test]
    fn replay_series_rejects_a_bare_path_with_no_file_name() {
        let err = replay_series(std::path::Path::new("/")).expect_err("must refuse");
        assert!(matches!(err, ReaderError::Io(_)));
    }

    #[test]
    fn replay_series_a_forged_unknown_major_line_is_fail_closed_rejected_end_to_end() {
        let dir = scratch_dir("forged-major");
        let path = dir.join("series.jsonl");
        let text = format!("{}\n{}\n", meta_line("gen1", 2, "Recall"), malformed_major_line("gen-forged"));
        std::fs::write(&path, text).expect("write");
        let report = replay_series(&path).expect("replays");
        assert_eq!(report.frame_count, 1);
        assert_eq!(report.schema_rejected, 1);
        assert_eq!(report.last_generation.as_deref(), Some("gen1"));
        cleanup(&dir);
    }

    #[test]
    fn replay_series_is_deterministic_across_repeated_reads_of_the_same_file() {
        let dir = scratch_dir("deterministic");
        let path = dir.join("series.jsonl");
        std::fs::write(&path, format!("{}\n{}\n", meta_line("gen1", 5, "Recall"), meta_line("gen2", 1, "Recall"))).expect("write");
        let first = replay_series(&path).expect("replays");
        let second = replay_series(&path).expect("replays");
        assert_eq!(first, second);
        cleanup(&dir);
    }

    #[test]
    fn replay_series_accepts_a_path_with_an_embedded_cur_dir_component() {
        // Proves `replay_series` tolerates a `.`-embedded path (the shape
        // `crate::fdio::open_existing_dir_chain` explicitly skips via its
        // own `Component::CurDir => continue` arm) WITHOUT mutating the
        // process-wide current directory (`std::env::set_current_dir` would
        // race every other test thread reading a relative path
        // concurrently — never done in this crate's test suites; absolute
        // scratch-dir paths are used everywhere instead).
        let dir = scratch_dir("cur-dir-component");
        let path = dir.join("series.jsonl");
        std::fs::write(&path, meta_line("gen1", 0, "Recall")).expect("write");
        let dotted = dir.join(".").join("series.jsonl");
        let report = replay_series(&dotted).expect("a '.'-embedded path must still resolve");
        assert_eq!(report.frame_count, 1);
        cleanup(&dir);
    }

    // ======================================================================
    // ReaderError — Display / Error / mapping.
    // ======================================================================

    #[test]
    fn reader_error_display_unsafe_names_the_reason() {
        let err = ReaderError::Unsafe("needle".to_string());
        assert!(err.to_string().contains("needle"));
    }

    #[test]
    fn reader_error_display_io_names_the_reason() {
        let err = ReaderError::Io("needle-io".to_string());
        assert!(err.to_string().contains("needle-io"));
    }

    #[test]
    fn reader_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_e: &E) {}
        assert_error(&ReaderError::Io("x".to_string()));
    }

    #[test]
    fn reader_error_is_clone_and_partial_eq() {
        let a = ReaderError::Unsafe("x".to_string());
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn map_fdio_error_unsafe_target_becomes_unsafe_variant() {
        let mapped = map_fdio_error(FdIoError::UnsafeTarget { path: "p".to_string() });
        assert!(matches!(mapped, ReaderError::Unsafe(_)));
    }

    #[test]
    fn map_fdio_error_io_becomes_io_variant() {
        let mapped = map_fdio_error(FdIoError::Io {
            path: "p".to_string(),
            reason: "boom".to_string(),
            kind: std::io::ErrorKind::Other,
        });
        assert!(matches!(mapped, ReaderError::Io(_)));
    }

    #[test]
    fn map_fdio_error_too_large_becomes_io_variant() {
        let mapped = map_fdio_error(FdIoError::TooLarge { path: "p".to_string(), limit: 10 });
        assert!(matches!(mapped, ReaderError::Io(_)));
    }

    #[test]
    fn frame_scope_debug_is_reachable_from_this_module_for_test_fixtures() {
        // A trivial sanity check that this test module's own `FrameScope`
        // import is genuinely load-bearing (used by `meta_line`'s callers
        // to name real scope strings), not a dead re-export.
        assert_ne!(format!("{:?}", FrameScope::Recall), format!("{:?}", FrameScope::FullMap));
    }

    // ======================================================================
    // fold_last_meta / last_frame_meta.
    // ======================================================================

    #[test]
    fn fold_last_meta_over_empty_bytes_is_none() {
        assert!(fold_last_meta(b"").is_none());
    }

    #[test]
    fn fold_last_meta_returns_the_single_record_when_only_one_exists() {
        let meta = fold_last_meta(meta_line("only-gen", 3, "Recall").as_bytes()).expect("present");
        assert_eq!(meta.generation, "only-gen");
        assert_eq!(meta.orphan_count, 3);
    }

    #[test]
    fn fold_last_meta_returns_the_last_of_several_records() {
        let text = [meta_line("gen1", 5, "Recall"), meta_line("gen2", 3, "Recall"), meta_line("gen3", 1, "FullMap")].join("\n");
        let meta = fold_last_meta(text.as_bytes()).expect("present");
        assert_eq!(meta.generation, "gen3");
        assert_eq!(meta.orphan_count, 1);
        assert_eq!(meta.scope, FrameScope::FullMap);
    }

    #[test]
    fn fold_last_meta_skips_a_trailing_schema_rejected_record() {
        let text = format!("{}\n{}", meta_line("gen1", 5, "Recall"), malformed_major_line("gen-forged-last"));
        let meta = fold_last_meta(text.as_bytes()).expect("present");
        assert_eq!(meta.generation, "gen1", "a trailing forged-major record must never become the reported last frame");
    }

    #[test]
    fn fold_last_meta_skips_a_trailing_malformed_line() {
        let text = format!("{}\nnot json", meta_line("gen1", 0, "Recall"));
        let meta = fold_last_meta(text.as_bytes()).expect("present");
        assert_eq!(meta.generation, "gen1");
    }

    #[test]
    fn fold_last_meta_none_when_every_record_is_schema_rejected() {
        let text = format!("{}\n{}", malformed_major_line("a"), malformed_major_line("b"));
        assert!(fold_last_meta(text.as_bytes()).is_none());
    }

    #[test]
    fn last_frame_meta_over_a_missing_file_is_none_not_an_error() {
        let dir = scratch_dir("last-meta-missing");
        let path = dir.join("series.jsonl");
        let result = last_frame_meta(&path).expect("a missing file is not an error");
        assert!(result.is_none());
        cleanup(&dir);
    }

    #[test]
    fn last_frame_meta_reads_the_true_last_record_from_disk() {
        let dir = scratch_dir("last-meta-real");
        let path = dir.join("series.jsonl");
        let text = format!("{}\n{}\n", meta_line("gen-a", 9, "Recall"), meta_line("gen-b", 2, "FullMap"));
        std::fs::write(&path, text).expect("write");
        let meta = last_frame_meta(&path).expect("reads").expect("present");
        assert_eq!(meta.generation, "gen-b");
        assert_eq!(meta.orphan_count, 2);
        assert_eq!(meta.scope, FrameScope::FullMap);
        cleanup(&dir);
    }

    #[test]
    fn last_frame_meta_refuses_a_symlinked_leaf() {
        let dir = scratch_dir("last-meta-symlink");
        let real = dir.join("real-target.jsonl");
        std::fs::write(&real, meta_line("gen1", 0, "Recall")).expect("write");
        let link = dir.join("series.jsonl");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let err = last_frame_meta(&link).expect_err("must refuse a symlinked leaf");
        assert!(matches!(err, ReaderError::Unsafe(_)));
        cleanup(&dir);
    }

    #[test]
    fn last_frame_meta_agrees_with_replay_series_last_generation() {
        let dir = scratch_dir("last-meta-agrees");
        let path = dir.join("series.jsonl");
        let text = format!("{}\n{}\n", meta_line("agree-1", 5, "Recall"), meta_line("agree-2", 1, "Recall"));
        std::fs::write(&path, text).expect("write");
        let report = replay_series(&path).expect("replays");
        let meta = last_frame_meta(&path).expect("reads").expect("present");
        assert_eq!(Some(meta.generation), report.last_generation);
    }
}
