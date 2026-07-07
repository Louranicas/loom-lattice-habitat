//! T4.6's expected-receipt model, parameterized over `gates/gate-map.toml`.
//!
//! # T4.6 write lease
//!
//! This file is entirely T4.6's to fill. Model one "expected receipt-
//! producing event" per `gates/gate-map.toml`'s `required_receipts` entries
//! (a vendored fixture copy — schema-vendoring precedent — never a live
//! read of the design-corpus path at test time, keeping this crate's
//! hermetic lane free of a filesystem dependency outside its own tree).
//! [`super::reconciler`] folds this list against the real receipts chain.
//!
//! # Why one expected event per gate (not per `required_receipts` array
//! element)
//!
//! Several gates (`GATE-LL-9` in particular) declare more than one string
//! inside their `required_receipts` array, but every real gate-seal receipt
//! this corpus has minted so far (`gates/receipts/gate-ll-3/
//! GATE-LL-3-0001-pass.json`'s `"action": "GATE-LL-3:agent-assimilation-
//! attention-seal"`, `gates/receipts/gate-ll-reception/
//! GATE-LL-RECEPTION-0001-pass.json`'s `"action":
//! "GATE-LL-RECEPTION:hermetic-lane-mint"`) mints exactly ONE receipt per
//! gate, whose `evidence[]` array is where per-sub-criterion detail lives.
//! Reconciling per `required_receipts` string would force inventing a
//! distinct `action` slug per array element that nothing in the corpus
//! actually mints — exactly the kind of fabrication `GATE-RB-01..05`'s own
//! `"TBC-at-T0.0 ... Assigning fields to gate numbers here would be
//! invention"` note warns against. So the audit unit here is the gate
//! itself: [`ExpectedGateReceipt::expected_action_prefix`] is the
//! `"{gate_id}:"` prefix every real gate-seal receipt's `action` is
//! observed to start with; a gate's *whole* `required_receipts` array is
//! kept (in [`ExpectedGateReceipt::required_receipts`]) as the audit's
//! human-readable detail, not further sub-divided into separate expected
//! events.
//!
//! # Vendored fixture (schema-vendoring precedent)
//!
//! [`GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`] is a hand-transcribed, partial
//! copy of every `[[gates]]` table in
//! `/home/louranicas/claude-code-workspace/loom-lattice/gates/gate-map.toml`
//! (read-only design-corpus reference, never opened at test time — G6
//! clean-room discipline extends to every design-corpus path, not just
//! Herdr) as it stood 2026-07-07 (workspace HEAD `c47f4f1`): **only** the
//! `id` and `required_receipts` fields are carried — `name`/`phase`/
//! `minted`/`defined`/`status`/`lane`/`hermetic_criteria`/`live_criteria`/
//! `notes`/`aliases`/`parent` are intentionally dropped because this
//! audit's reconciliation never reads them. This mirrors the precedent
//! already used elsewhere in this corpus for vendoring an external
//! document's schema into the crate that consumes it (`ll-loom`'s
//! `LOOM_CONTRACT_SCHEMA`, `ll-core`'s `lattice-receipt.schema.json` drift
//! guard, `ll-agent`'s `manifests/agents/*.toml`) — all via `include_str!`
//! of a real file. This file inlines its vendored text as a `const`
//! instead of `include_str!`-ing a sibling fixture file because T4.6's
//! write lease (`ARCHITECT CONTRACT` D3) names exactly two source files
//! (`expected.rs`, `reconciler.rs`) plus one test file — inlining keeps the
//! vendored copy inside that lease without minting a new path.
//!
//! If `gate-map.toml`'s `[[gates]]` inventory or any `required_receipts`
//! array changes, re-vendor this constant by hand (never generate it from a
//! live read) and re-run `receipt_coverage_fixture_transcription_matches_gate_map_snapshot`
//! below — that test pins the gate count and a handful of exact strings so
//! a stale re-vendor is caught mechanically, not just trusted.
//!
//! # This is a hermetic snapshot; live drift is a *named, covered* seam (P4 MEDIUM)
//!
//! [`GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`] is deliberately never re-read from
//! the live `gates/gate-map.toml` path inside this crate's hermetic tests —
//! `receipt_coverage_fixture_transcription_matches_gate_map_snapshot` and
//! `parses_the_real_vendored_fixture_into_the_pinned_gate_count` (below) both
//! only ever re-parse THIS constant, so by themselves they cannot detect a
//! live `gate-map.toml` edit that has drifted from this vendored copy. That
//! gap is real but is not silently left open: `crates/ll-comms/tests/
//! receipt_coverage.rs`'s `#[ignore]`d
//! `live_gate_map_toml_has_not_drifted_from_the_vendored_fixture` test — run
//! ONLY by `scripts/gate-stack-live.sh`'s live lane, never by the hermetic
//! gate or a bare `cargo test` — re-parses the real, out-of-repo
//! `gate-map.toml` with this exact same [`parse_expected_receipts`] grammar
//! and diffs it against this constant, reporting HONEST-DEGRADED if the live
//! file is unreachable and reddening the live lane on a genuine mismatch.
//! Re-vendoring this constant by hand (per the paragraph above) is what
//! clears that live-lane finding.

use std::collections::BTreeSet;

/// The vendored, partial copy of `gates/gate-map.toml`'s `[[gates]]`
/// inventory — see the module docs for exactly what is (and is not)
/// transcribed and why. Valid TOML syntax (so [`parse_expected_receipts`]
/// exercises the same array/quoting shapes the real file uses — a single
/// multi-line `required_receipts` array, `GATE-LL-9`'s, is preserved
/// verbatim to prove the multi-line path against real corpus text, not
/// just a synthetic fixture).
pub const GATE_MAP_REQUIRED_RECEIPTS_FIXTURE: &str = r#"
# Vendored partial copy of loom-lattice/gates/gate-map.toml's [[gates]]
# inventory (id + required_receipts fields only). See expected.rs module
# docs for provenance, scope, and re-vendoring instructions.

[[gates]]
id = "GATE-LL-0"
required_receipts = ["GATE-LL-0 gate receipt (lattice.receipt.v1, chain-linked) + WFE2 milestone mirror (framework §11.2 step 5)"]

[[gates]]
id = "GATE-LL-SPIKE"
required_receipts = ["one capability receipt per proof (a)-(d), or a downgrade receipt; receipts gate P1 and P3 entry"]

[[gates]]
id = "GATE-LL-1"
required_receipts = ["GATE-LL-1 gate receipt + WFE2 milestone mirror; burn-in drill receipt"]

[[gates]]
id = "GATE-LL-2"
required_receipts = ["GATE-LL-2 gate receipt + WFE2 milestone mirror; MVP-loop arrow receipts chain-verify"]

[[gates]]
id = "GATE-LL-3"
required_receipts = ["GATE-LL-3 gate receipt + WFE2 milestone mirror; ack/silence receipts minted by the attention ledger"]

[[gates]]
id = "GATE-LL-RECEPTION"
required_receipts = ["GATE-LL-RECEPTION gate receipt + WFE2 milestone mirror; interaction_ledger rows as evidence"]

[[gates]]
id = "GATE-LL-4"
required_receipts = ["GATE-LL-4 gate receipt + WFE2 milestone mirror; dispatch seal receipts; consent_audit rows"]

[[gates]]
id = "GATE-LL-OPS"
required_receipts = ["GATE-LL-OPS gate receipt + WFE2 milestone mirror; per-recipe execution receipts; GATE-RB-01..05 sub-receipts"]

[[gates]]
id = "GATE-RB-01..05"
required_receipts = ["one sub-receipt per GATE-RB id, rolled into the GATE-LL-OPS receipt"]

[[gates]]
id = "GATE-LL-NAV"
required_receipts = ["GATE-LL-NAV gate receipt + WFE2 milestone mirror; breadcrumb receipts on navigation"]

[[gates]]
id = "GATE-LL-6"
required_receipts = ["GATE-LL-6 gate receipt + WFE2 milestone mirror"]

[[gates]]
id = "GATE-LL-7"
required_receipts = ["GATE-LL-7 gate receipt + WFE2 milestone mirror; model receipts; operability-eval transcript receipt"]

[[gates]]
id = "GATE-LL-8"
required_receipts = ["GATE-LL-8 gate receipt + WFE2 milestone mirror"]

[[gates]]
id = "GATE-LL-9"
required_receipts = [
  "GATE-LL-9 gate receipt + WFE2 milestone mirror",
  "cross-family security verdict: @security-hardening-orchestrator (Zen/Pi, GPT-family) owns this gate end-to-end + the G6 similarity audit at P8 (framework §11.1/§11.3); Zen pane down -> same-family fallback stamped HONEST-DEGRADED (single-family), never skipped (framework §11.4)",
]

[[gates]]
id = "GATE-LL-SEAL"
required_receipts = ["SEAL receipt (lattice.receipt.v1) + WFE2 milestone mirror; a phase is NOT sealed if pulse COLLAPSEs, security lane reports Crit/High, or any judge is unseated/stale (fail-closed per R-16; framework §11.2)"]

[[gates]]
id = "GATE-LL-10"
required_receipts = ["GATE-LL-10 gate receipt + WFE2 milestone mirror (when the post-MVP phase is eventually minted)"]

[[gates]]
id = "GATE-LL-10-STUB"
required_receipts = ["GATE-LL-10-STUB receipt (lattice.receipt.v1, chain-linked), rolled into the GATE-LL-0 phase receipt + WFE2 milestone mirror"]
"#;

/// The total number of `[[gates]]` tables [`GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`]
/// vendors — pinned so a future re-vendor that silently drops or duplicates
/// a gate is caught mechanically (see this module's tests).
pub const VENDORED_GATE_COUNT: usize = 17;

/// One gate's vendored expected-receipt declaration, transcribed from
/// `gates/gate-map.toml`'s `[[gates]]` table (see
/// [`GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`] and [`parse_expected_receipts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedGateReceipt {
    /// The gate's stable id, exactly as `gate-map.toml` declares it (e.g.
    /// `"GATE-LL-4"`).
    pub gate_id: String,
    /// This gate's `required_receipts` array, verbatim, in declaration
    /// order. Kept for reporting/detail even though reconciliation itself
    /// only checks [`Self::expected_action_prefix`] (see module docs for
    /// why coverage is per-gate, not per array element).
    pub required_receipts: Vec<String>,
}

impl ExpectedGateReceipt {
    /// The `action` prefix (`"{gate_id}:"`) a real gate-seal receipt must
    /// carry to satisfy this gate's expected coverage — mirrors the
    /// corpus's own observed convention (see module docs for the two real
    /// receipt examples this is transcribed from).
    #[must_use]
    pub fn expected_action_prefix(&self) -> String {
        format!("{}:", self.gate_id)
    }
}

/// [`parse_expected_receipts`] failed against a malformed fixture.
///
/// Every variant carries the 1-based line number of the `[[gates]]` header
/// that opened the offending table, so a malformed re-vendor is easy to
/// locate by hand.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FixtureParseError {
    /// A `[[gates]]` table never set an `id` field before the next
    /// `[[gates]]` header (or EOF).
    #[error("line {line}: a `[[gates]]` table never set an `id` field")]
    MissingId {
        /// The line the offending `[[gates]]` header started at.
        line: usize,
    },
    /// The same gate id appeared in more than one `[[gates]]` table.
    #[error("line {line}: gate id '{gate_id}' is declared more than once in the fixture")]
    DuplicateGateId {
        /// The line the second (duplicate) `[[gates]]` header started at.
        line: usize,
        /// The duplicated gate id.
        gate_id: String,
    },
    /// A `[[gates]]` table set `id` but never set `required_receipts`.
    #[error("line {line}: gate '{gate_id}' has no `required_receipts` field")]
    MissingRequiredReceipts {
        /// The line the offending `[[gates]]` header started at.
        line: usize,
        /// The gate id that is missing `required_receipts`.
        gate_id: String,
    },
    /// A `[[gates]]` table declared `required_receipts` as an empty array.
    #[error("line {line}: gate '{gate_id}' declares an empty `required_receipts` array")]
    EmptyRequiredReceipts {
        /// The line the offending `[[gates]]` header started at.
        line: usize,
        /// The gate id whose `required_receipts` array is empty.
        gate_id: String,
    },
    /// A multi-line `required_receipts = [` array was never closed with a
    /// bare `]` line before EOF.
    #[error("line {line}: gate '{gate_id}' opens a `required_receipts` array that is never closed with `]`")]
    UnterminatedArray {
        /// The line the unterminated array's opening `required_receipts =
        /// [` was found on.
        line: usize,
        /// The gate id the unterminated array belongs to (empty if `id`
        /// was never set for this block either).
        gate_id: String,
    },
}

/// Extracts every double-quoted string literal's *content* from `text`,
/// ignoring everything outside quotes (brackets, commas, whitespace,
/// newlines) — this is what lets [`parse_expected_receipts`] treat a
/// single-line `["a", "b"]` array and a multi-line one identically, and
/// what correctly handles a quoted string containing an embedded comma
/// (`GATE-LL-9`'s second `required_receipts` entry has one) without
/// mis-splitting it. A backslash inside quotes escapes the following
/// character verbatim (so an escaped `\"` does not end the string early);
/// this fixture's real content never needs that, but the escape path is
/// exercised directly by this module's tests so it is proven, not just
/// assumed.
fn extract_quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
                continue;
            }
            if c == '"' {
                out.push(std::mem::take(&mut current));
                in_quotes = false;
            } else {
                current.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        }
    }
    out
}

/// If `trimmed` (an already-`.trim()`-ed line) starts with `field` followed
/// by an `=` (with any amount of whitespace in between), returns the
/// remainder after that `=` (left-trimmed). Returns `None` if `trimmed`
/// does not declare `field` at all.
fn strip_field<'a>(trimmed: &'a str, field: &str) -> Option<&'a str> {
    let rest = trimmed.strip_prefix(field)?;
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=')?;
    Some(rest.trim_start())
}

/// Finalizes the `[[gates]]` block that just ended (either because the
/// next `[[gates]]` header was seen or because `text` reached EOF),
/// validating and pushing it onto `gates`. A `block_start_line` of `None`
/// means no block has been opened yet (e.g. only leading comments seen so
/// far) — that case is not an error, it simply does nothing.
fn finalize_block(
    gates: &mut Vec<ExpectedGateReceipt>,
    seen_ids: &mut BTreeSet<String>,
    block_start_line: Option<usize>,
    id: Option<String>,
    receipts: Option<Vec<String>>,
) -> Result<(), FixtureParseError> {
    let Some(line) = block_start_line else {
        return Ok(());
    };
    let gate_id = id.ok_or(FixtureParseError::MissingId { line })?;
    if !seen_ids.insert(gate_id.clone()) {
        return Err(FixtureParseError::DuplicateGateId { line, gate_id });
    }
    let required_receipts =
        receipts.ok_or_else(|| FixtureParseError::MissingRequiredReceipts { line, gate_id: gate_id.clone() })?;
    if required_receipts.is_empty() {
        return Err(FixtureParseError::EmptyRequiredReceipts { line, gate_id });
    }
    gates.push(ExpectedGateReceipt { gate_id, required_receipts });
    Ok(())
}

/// Parses `text` (shaped like [`GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`]: a
/// sequence of `[[gates]]` tables, each declaring `id` and
/// `required_receipts`, with any other field lines, blank lines, and
/// `#`-comment lines ignored) into an ordered list of
/// [`ExpectedGateReceipt`] rows, one per table, in declaration order. This
/// is the "expected receipt events" half of the reconciler
/// (`super::reconciler`) — parameterized over whatever text is passed in,
/// never hardwired to [`GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`] itself, so a
/// test can seed a synthetic fixture to prove a specific parse path.
///
/// # Errors
///
/// Returns [`FixtureParseError`] if a `[[gates]]` table never sets `id`,
/// the same `id` is declared twice fixture-wide, a table never declares
/// `required_receipts`, declares it as an empty array, or opens a
/// multi-line `required_receipts` array that is never closed with a bare
/// `]` line before the next `[[gates]]` header or EOF.
pub fn parse_expected_receipts(text: &str) -> Result<Vec<ExpectedGateReceipt>, FixtureParseError> {
    let mut gates = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    let mut block_start_line: Option<usize> = None;
    let mut current_id: Option<String> = None;
    let mut current_receipts: Option<Vec<String>> = None;

    let mut in_array = false;
    let mut array_buffer = String::new();
    let mut array_start_line = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if in_array {
            if trimmed == "]" {
                in_array = false;
                current_receipts = Some(extract_quoted_strings(&array_buffer));
                array_buffer.clear();
            } else {
                array_buffer.push_str(raw_line);
                array_buffer.push('\n');
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if trimmed == "[[gates]]" {
            finalize_block(&mut gates, &mut seen_ids, block_start_line, current_id.take(), current_receipts.take())?;
            block_start_line = Some(line_no);
            continue;
        }

        if let Some(rest) = strip_field(trimmed, "id") {
            current_id = extract_quoted_strings(rest).into_iter().next();
            continue;
        }

        if let Some(rest) = strip_field(trimmed, "required_receipts") {
            if rest.trim_end().ends_with(']') {
                current_receipts = Some(extract_quoted_strings(rest));
            } else {
                in_array = true;
                array_start_line = line_no;
                array_buffer.clear();
                array_buffer.push_str(rest);
                array_buffer.push('\n');
            }
            // Falls off the loop body naturally (no `continue` needed —
            // this is the last check for the line).
        }

        // Any other field line (e.g. `name = "..."`, `phase = "..."`)
        // reaches here and is intentionally ignored: this fixture vendors
        // only `id` and `required_receipts` (see module docs).
    }

    if in_array {
        return Err(FixtureParseError::UnterminatedArray {
            line: array_start_line,
            gate_id: current_id.unwrap_or_default(),
        });
    }

    finalize_block(&mut gates, &mut seen_ids, block_start_line, current_id, current_receipts)?;

    Ok(gates)
}

#[cfg(test)]
mod tests {
    use super::{
        extract_quoted_strings, parse_expected_receipts, ExpectedGateReceipt, FixtureParseError,
        GATE_MAP_REQUIRED_RECEIPTS_FIXTURE, VENDORED_GATE_COUNT,
    };

    // ---- ExpectedGateReceipt ----------------------------------------------------

    #[test]
    fn expected_action_prefix_is_gate_id_plus_colon() {
        let gate = ExpectedGateReceipt {
            gate_id: "GATE-LL-4".to_string(),
            required_receipts: vec!["x".to_string()],
        };
        assert_eq!(gate.expected_action_prefix(), "GATE-LL-4:");
    }

    #[test]
    fn expected_gate_receipt_is_cloneable_and_structurally_comparable() {
        let a = ExpectedGateReceipt {
            gate_id: "GATE-LL-1".to_string(),
            required_receipts: vec!["a".to_string()],
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- extract_quoted_strings ---------------------------------------------------

    #[test]
    fn extract_quoted_strings_finds_a_single_string() {
        assert_eq!(extract_quoted_strings(r#"["hello"]"#), vec!["hello".to_string()]);
    }

    #[test]
    fn extract_quoted_strings_finds_multiple_strings_ignoring_commas_and_brackets() {
        assert_eq!(
            extract_quoted_strings(r#"["a", "b", "c"]"#),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }

    #[test]
    fn extract_quoted_strings_preserves_a_comma_embedded_inside_a_string() {
        assert_eq!(
            extract_quoted_strings(r#"["one, two, three"]"#),
            vec!["one, two, three".to_string()]
        );
    }

    #[test]
    fn extract_quoted_strings_handles_an_escaped_quote_inside_a_string() {
        assert_eq!(extract_quoted_strings(r#"["say \"hi\""]"#), vec!["say \"hi\"".to_string()]);
    }

    #[test]
    fn extract_quoted_strings_returns_empty_for_text_with_no_quotes() {
        assert!(extract_quoted_strings("no quotes here").is_empty());
    }

    #[test]
    fn extract_quoted_strings_ignores_unmatched_trailing_quote() {
        // A stray opening quote with no closer contributes nothing (rather
        // than panicking or fabricating a string) — the parser's line-based
        // caller relies on this not to explode on malformed input.
        assert_eq!(extract_quoted_strings(r#"["closed", "#), vec!["closed".to_string()]);
    }

    #[test]
    fn extract_quoted_strings_handles_text_spanning_multiple_lines() {
        let multiline = "\"line one\",\n\"line two\",\n";
        assert_eq!(extract_quoted_strings(multiline), vec!["line one".to_string(), "line two".to_string()]);
    }

    // ---- parse_expected_receipts: the real vendored fixture ------------------------

    #[test]
    fn parses_the_real_vendored_fixture_into_the_pinned_gate_count() {
        let gates = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("fixture parses");
        assert_eq!(gates.len(), VENDORED_GATE_COUNT);
    }

    #[test]
    fn receipt_coverage_fixture_transcription_matches_gate_map_snapshot() {
        // Pins a handful of exact gate ids + substrings so a stale
        // re-vendor (a dropped gate, a truncated required_receipts string)
        // is caught mechanically rather than merely trusted.
        let all_gates = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("fixture parses");
        let ids: Vec<&str> = all_gates.iter().map(|g| g.gate_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "GATE-LL-0",
                "GATE-LL-SPIKE",
                "GATE-LL-1",
                "GATE-LL-2",
                "GATE-LL-3",
                "GATE-LL-RECEPTION",
                "GATE-LL-4",
                "GATE-LL-OPS",
                "GATE-RB-01..05",
                "GATE-LL-NAV",
                "GATE-LL-6",
                "GATE-LL-7",
                "GATE-LL-8",
                "GATE-LL-9",
                "GATE-LL-SEAL",
                "GATE-LL-10",
                "GATE-LL-10-STUB",
            ]
        );
        let gate4 = all_gates.iter().find(|g| g.gate_id == "GATE-LL-4").expect("GATE-LL-4 present");
        assert_eq!(gate4.required_receipts.len(), 1);
        assert!(gate4.required_receipts[0].contains("dispatch seal receipts"));
    }

    #[test]
    fn gate_ll_9_multiline_array_yields_exactly_two_required_receipts() {
        let all_gates = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("fixture parses");
        let gate9 = all_gates.iter().find(|g| g.gate_id == "GATE-LL-9").expect("GATE-LL-9 present");
        assert_eq!(gate9.required_receipts.len(), 2);
        assert!(gate9.required_receipts[0].contains("GATE-LL-9 gate receipt"));
        assert!(gate9.required_receipts[1].contains("cross-family security verdict"));
        // The embedded comma inside "(Zen/Pi, GPT-family)" must not have
        // split this into a third, truncated entry.
        assert!(gate9.required_receipts[1].contains("(Zen/Pi, GPT-family)"));
    }

    #[test]
    fn every_vendored_gate_has_a_non_empty_gate_id_and_at_least_one_required_receipt() {
        let gates = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("fixture parses");
        for gate in &gates {
            assert!(!gate.gate_id.is_empty());
            assert!(!gate.required_receipts.is_empty(), "{} has no required_receipts", gate.gate_id);
        }
    }

    #[test]
    fn no_two_vendored_gate_ids_collide_under_the_action_prefix_rule() {
        // GATE-LL-1 / GATE-LL-10 is the sharpest case in the real corpus:
        // confirms the ":" terminator in expected_action_prefix keeps a
        // real receipt minted by gate B (whose action always starts
        // "{B}:...") from ever being mistaken for coverage of a different
        // gate A just because A's id is a string-prefix of B's id.
        let gates = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("fixture parses");
        for a in &gates {
            for b in &gates {
                if a.gate_id == b.gate_id {
                    continue;
                }
                let bs_hypothetical_action = format!("{}:example-receipt", b.gate_id);
                assert!(
                    !bs_hypothetical_action.starts_with(&a.expected_action_prefix()),
                    "gate {}'s receipts would be mistaken for coverage of gate {}",
                    b.gate_id,
                    a.gate_id
                );
            }
        }
    }

    // ---- parse_expected_receipts: single-line vs multi-line arrays -----------------

    #[test]
    fn single_line_required_receipts_array_parses() {
        let text = "[[gates]]\nid = \"G1\"\nrequired_receipts = [\"only one\"]\n";
        let gates = parse_expected_receipts(text).expect("parses");
        assert_eq!(gates.len(), 1);
        assert_eq!(gates[0].required_receipts, vec!["only one".to_string()]);
    }

    #[test]
    fn multi_line_required_receipts_array_parses() {
        let text = "[[gates]]\nid = \"G1\"\nrequired_receipts = [\n  \"first\",\n  \"second\",\n]\n";
        let gates = parse_expected_receipts(text).expect("parses");
        assert_eq!(gates[0].required_receipts, vec!["first".to_string(), "second".to_string()]);
    }

    #[test]
    fn blank_lines_and_comment_lines_are_ignored() {
        let text = "# a leading comment\n\n[[gates]]\n# a comment inside the table\nid = \"G1\"\n\nrequired_receipts = [\"x\"]\n\n";
        let gates = parse_expected_receipts(text).expect("parses");
        assert_eq!(gates.len(), 1);
        assert_eq!(gates[0].gate_id, "G1");
    }

    #[test]
    fn unrelated_field_lines_are_ignored_without_breaking_the_parse() {
        let text = "[[gates]]\nid = \"G1\"\nname = \"Something\"\nphase = \"P9\"\nrequired_receipts = [\"x\"]\nlane = \"hermetic\"\n";
        let gates = parse_expected_receipts(text).expect("parses");
        assert_eq!(gates.len(), 1);
        assert_eq!(gates[0].gate_id, "G1");
        assert_eq!(gates[0].required_receipts, vec!["x".to_string()]);
    }

    #[test]
    fn multiple_gates_parse_in_declaration_order() {
        let text = "[[gates]]\nid = \"G1\"\nrequired_receipts = [\"a\"]\n\n[[gates]]\nid = \"G2\"\nrequired_receipts = [\"b\"]\n\n[[gates]]\nid = \"G3\"\nrequired_receipts = [\"c\"]\n";
        let gates = parse_expected_receipts(text).expect("parses");
        let ids: Vec<&str> = gates.iter().map(|g| g.gate_id.as_str()).collect();
        assert_eq!(ids, vec!["G1", "G2", "G3"]);
    }

    #[test]
    fn empty_text_parses_to_an_empty_list() {
        assert_eq!(parse_expected_receipts("").expect("parses"), Vec::new());
    }

    #[test]
    fn only_comments_and_blank_lines_parses_to_an_empty_list() {
        let text = "# just a comment\n\n# another\n";
        assert_eq!(parse_expected_receipts(text).expect("parses"), Vec::new());
    }

    // ---- parse_expected_receipts: error paths ------------------------------------

    #[test]
    fn missing_id_is_reported_with_the_blocks_starting_line() {
        let text = "[[gates]]\nrequired_receipts = [\"x\"]\n";
        let err = parse_expected_receipts(text).expect_err("must fail: no id");
        assert_eq!(err, FixtureParseError::MissingId { line: 1 });
    }

    #[test]
    fn duplicate_gate_id_is_reported_with_the_second_blocks_line() {
        let text = "[[gates]]\nid = \"G1\"\nrequired_receipts = [\"a\"]\n\n[[gates]]\nid = \"G1\"\nrequired_receipts = [\"b\"]\n";
        let err = parse_expected_receipts(text).expect_err("must fail: duplicate id");
        assert_eq!(
            err,
            FixtureParseError::DuplicateGateId {
                line: 5,
                gate_id: "G1".to_string()
            }
        );
    }

    #[test]
    fn missing_required_receipts_is_reported() {
        let text = "[[gates]]\nid = \"G1\"\n";
        let err = parse_expected_receipts(text).expect_err("must fail: no required_receipts");
        assert_eq!(
            err,
            FixtureParseError::MissingRequiredReceipts {
                line: 1,
                gate_id: "G1".to_string()
            }
        );
    }

    #[test]
    fn empty_required_receipts_array_is_reported() {
        let text = "[[gates]]\nid = \"G1\"\nrequired_receipts = []\n";
        let err = parse_expected_receipts(text).expect_err("must fail: empty array");
        assert_eq!(
            err,
            FixtureParseError::EmptyRequiredReceipts {
                line: 1,
                gate_id: "G1".to_string()
            }
        );
    }

    #[test]
    fn unterminated_multiline_array_is_reported_at_eof() {
        let text = "[[gates]]\nid = \"G1\"\nrequired_receipts = [\n  \"a\",\n";
        let err = parse_expected_receipts(text).expect_err("must fail: never closed");
        assert_eq!(
            err,
            FixtureParseError::UnterminatedArray {
                line: 3,
                gate_id: "G1".to_string()
            }
        );
    }

    #[test]
    fn unterminated_array_before_id_was_ever_set_reports_an_empty_gate_id() {
        let text = "[[gates]]\nrequired_receipts = [\n  \"a\",\n";
        let err = parse_expected_receipts(text).expect_err("must fail: never closed, no id either");
        assert_eq!(
            err,
            FixtureParseError::UnterminatedArray {
                line: 2,
                gate_id: String::new()
            }
        );
    }

    #[test]
    fn fixture_parse_error_display_messages_are_human_readable() {
        let err = FixtureParseError::MissingId { line: 7 };
        assert_eq!(err.to_string(), "line 7: a `[[gates]]` table never set an `id` field");
        let err = FixtureParseError::DuplicateGateId {
            line: 3,
            gate_id: "G1".to_string(),
        };
        assert_eq!(err.to_string(), "line 3: gate id 'G1' is declared more than once in the fixture");
    }

    #[test]
    fn fixture_parse_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&FixtureParseError::MissingId { line: 1 });
    }

    #[test]
    fn fixture_parse_error_is_cloneable_and_structurally_comparable() {
        let a = FixtureParseError::MissingId { line: 1 };
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- strip_field (exercised indirectly through parse_expected_receipts) -------

    #[test]
    fn a_field_name_that_is_a_prefix_of_another_key_is_not_falsely_matched() {
        // "idle" starts with "id" but is not the `id` field; must be
        // ignored as an unrelated field rather than mis-parsed as `id`.
        let text = "[[gates]]\nidle = \"not-an-id\"\nid = \"real-id\"\nrequired_receipts = [\"x\"]\n";
        let gates = parse_expected_receipts(text).expect("parses");
        assert_eq!(gates[0].gate_id, "real-id");
    }
}
