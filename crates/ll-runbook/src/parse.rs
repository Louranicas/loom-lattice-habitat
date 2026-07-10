//! The two-stage runbook TOML parser: stage 1 walks the raw
//! [`toml::Value`] tree checking every field the fixed 8-field schema
//! requires, collecting a [`MissingFieldFinding`] for each absent or blank
//! one (never panicking on a malformed document); stage 2 — only reached
//! when stage 1 found nothing missing — builds a fully validated
//! [`Runbook`].
//!
//! A document that fails to parse as TOML *at all* (not even a value tree)
//! is a hard [`RunbookError::TomlSyntax`], distinct from a missing-field
//! finding (which requires a parseable document to walk).

use toml::{Table, Value};

use crate::error::RunbookError;
use crate::findings::MissingFieldFinding;
use crate::schema::{Abort, Authority, Boundary, Precondition, ReceiptSpec, Rollback, Runbook, Step, Verification};

/// The largest raw runbook TOML text [`parse_runbook_toml`] will even
/// attempt to hand to the `toml` parser, in bytes.
///
/// P3-ratified "cap sizes" law: without this cap, an oversized document
/// could force arbitrary parser/memory amplification work before any of
/// this module's field-by-field validation ever runs. The four real seed
/// runbooks this crate ships (`runbooks/*.toml`) are all under 5 KiB;
/// `262_144` (256 KiB, matching the `ll-agent` manifest cap's scale) leaves
/// roughly 50x headroom for legitimate growth while keeping the parser's
/// worst-case input size attacker-bounded, not attacker-sized.
pub(crate) const MAX_RUNBOOK_BYTES: usize = 262_144;

/// The result of parsing one runbook TOML document: either a fully
/// validated [`Runbook`], or the list of fields that were missing/blank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    /// Every required field was present and non-blank. Boxed: a
    /// [`Runbook`] is far larger than a [`Vec`] header, and this enum is
    /// frequently moved around inside [`crate::indexer::IndexReport`].
    Valid(Box<Runbook>),
    /// At least one required field was absent or blank; the runbook could
    /// not be fully validated.
    Invalid(Vec<MissingFieldFinding>),
}

impl ParseOutcome {
    /// Returns `true` if this outcome is [`ParseOutcome::Valid`].
    #[must_use]
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid(_))
    }

    /// Returns the parsed [`Runbook`], if this outcome is
    /// [`ParseOutcome::Valid`].
    #[must_use]
    pub fn as_runbook(&self) -> Option<&Runbook> {
        match self {
            Self::Valid(runbook) => Some(runbook.as_ref()),
            Self::Invalid(_) => None,
        }
    }

    /// Returns the missing-field findings, if this outcome is
    /// [`ParseOutcome::Invalid`] (empty otherwise).
    #[must_use]
    pub fn findings(&self) -> &[MissingFieldFinding] {
        match self {
            Self::Invalid(findings) => findings,
            Self::Valid(_) => &[],
        }
    }
}

/// Parses `text` as a runbook TOML document.
///
/// # Errors
///
/// Returns [`RunbookError::TooLarge`] if `text` exceeds
/// [`MAX_RUNBOOK_BYTES`] (checked BEFORE the TOML parser ever runs, so an
/// oversized hostile document cannot force parser/memory amplification
/// work), [`RunbookError::TomlSyntax`] if `text` is not well-formed TOML, or
/// its root value is not a table. A parseable-but-incomplete document (a
/// required field absent or blank) is **not** an error — it comes back as
/// `Ok(`[`ParseOutcome::Invalid`]`(findings))`.
pub fn parse_runbook_toml(source: impl Into<String>, text: &str) -> Result<ParseOutcome, RunbookError> {
    let source = source.into();
    if text.len() > MAX_RUNBOOK_BYTES {
        return Err(RunbookError::TooLarge {
            source,
            bytes: text.len(),
            max: MAX_RUNBOOK_BYTES,
        });
    }
    let value: Value = text.parse().map_err(|err: toml::de::Error| RunbookError::TomlSyntax {
        source: source.clone(),
        message: err.to_string(),
    })?;
    let table = value.as_table().ok_or_else(|| RunbookError::TomlSyntax {
        source: source.clone(),
        message: "runbook root must be a TOML table".to_string(),
    })?;

    let mut findings = Vec::new();
    let id = require_str(table, "id", &mut findings, &source, "root");
    // `mutating` is required-or-finding, at parity with `safe_stop`/
    // `idempotent`: a runbook that OMITS the flag must never silently
    // default to `false` (non-mutating) -- that would let a mutating
    // runbook skip GATE-RB-05's rollback requirement simply by leaving the
    // field out, the exact silent-default bug this parity fix closes.
    let mutating = require_bool(table, "mutating", &mut findings, &source, "root");
    let authority = extract_authority(table, &mut findings, &source, mutating);
    let boundary = extract_boundary(table, &mut findings, &source);
    let preconditions = extract_preconditions(table, &mut findings, &source);
    let steps = extract_steps(table, &mut findings, &source, mutating);
    let verification = extract_verification(table, &mut findings, &source);
    let receipt = extract_receipt(table, &mut findings, &source);
    let rollback = extract_rollback(table, &mut findings, &source);
    let abort = extract_abort(table, &mut findings, &source);

    if !findings.is_empty() {
        return Ok(ParseOutcome::Invalid(findings));
    }

    Ok(ParseOutcome::Valid(Box::new(Runbook {
        id,
        mutating,
        authority,
        boundary,
        preconditions,
        steps,
        verification,
        receipt,
        rollback,
        abort,
    })))
}

/// Reads a required, non-blank string field from `table`, pushing a
/// [`MissingFieldFinding`] and returning [`String::new`] if it is absent,
/// blank, or not a string.
fn require_str(table: &Table, key: &'static str, findings: &mut Vec<MissingFieldFinding>, source: &str, section: &str) -> String {
    match table.get(key).and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => raw.to_string(),
        _ => {
            findings.push(MissingFieldFinding::new(source, section, key));
            String::new()
        }
    }
}

/// Reads a required boolean field from `table`, pushing a
/// [`MissingFieldFinding`] and returning `false` if the key is absent or not
/// a boolean (a present `false` value is NOT a finding — only true absence
/// is).
fn require_bool(table: &Table, key: &'static str, findings: &mut Vec<MissingFieldFinding>, source: &str, section: &str) -> bool {
    if let Some(value) = table.get(key).and_then(Value::as_bool) {
        value
    } else {
        findings.push(MissingFieldFinding::new(source, section, key));
        false
    }
}

/// Reads an optional, non-blank string field, collapsing an absent key or a
/// blank value to `None`.
fn optional_str(table: &Table, key: &str) -> Option<String> {
    table
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|raw| !raw.is_empty())
        .map(str::to_string)
}

/// Reads an optional string array field, defaulting to an empty [`Vec`] and
/// silently dropping any non-string entry (a malformed entry inside an
/// optional metadata array is not itself a schema-required field).
fn optional_string_array(table: &Table, key: &str) -> Vec<String> {
    table
        .get(key)
        .and_then(Value::as_array)
        .map(|array| array.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

fn extract_authority(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str, mutating: bool) -> Authority {
    if let Some(sub) = table.get("authority").and_then(Value::as_table) {
        Authority {
            who: require_str(sub, "who", findings, source, "authority"),
            role: require_str(sub, "role", findings, source, "authority"),
            // Fail-closed default (LOW remediation): an OMITTED
            // `arm_required` must never silently read as "not arm-gated"
            // for a runbook that itself declares `mutating = true` -- the
            // omission now conservatively inherits the document's own
            // `mutating` flag (a non-mutating runbook makes no durable-
            // state change by definition, so "not arm-gated" is a sound
            // default there; a mutating one that leaves the key out is
            // conservatively treated as arm-gated instead of silently
            // unarmed). Only an EXPLICIT `arm_required` value ever
            // overrides this inference.
            arm_required: sub.get("arm_required").and_then(Value::as_bool).unwrap_or(mutating),
            arming_key: optional_str(sub, "arming_key"),
        }
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "authority"));
        Authority {
            who: String::new(),
            role: String::new(),
            arm_required: mutating,
            arming_key: None,
        }
    }
}

fn extract_boundary(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str) -> Boundary {
    if let Some(sub) = table.get("boundary").and_then(Value::as_table) {
        Boundary {
            scope: require_str(sub, "scope", findings, source, "boundary"),
            allowed_paths: optional_string_array(sub, "allowed_paths"),
        }
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "boundary"));
        Boundary {
            scope: String::new(),
            allowed_paths: Vec::new(),
        }
    }
}

fn extract_preconditions(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str) -> Vec<Precondition> {
    if let Some(array) = table.get("preconditions").and_then(Value::as_array) {
        array
            .iter()
            .enumerate()
            .map(|(index, entry)| extract_one_precondition(entry, findings, source, index))
            .collect()
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "preconditions"));
        Vec::new()
    }
}

fn extract_one_precondition(entry: &Value, findings: &mut Vec<MissingFieldFinding>, source: &str, index: usize) -> Precondition {
    let section = format!("preconditions[{index}]");
    if let Some(sub) = entry.as_table() {
        Precondition {
            id: require_str(sub, "id", findings, source, &section),
            description: require_str(sub, "description", findings, source, &section),
            checked_by_step: optional_str(sub, "checked_by_step"),
        }
    } else {
        findings.push(MissingFieldFinding::new(source, section, "id"));
        Precondition {
            id: String::new(),
            description: String::new(),
            checked_by_step: None,
        }
    }
}

fn extract_steps(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str, mutating: bool) -> Vec<Step> {
    if let Some(array) = table.get("steps").and_then(Value::as_array) {
        array
            .iter()
            .enumerate()
            .map(|(index, entry)| extract_one_step(entry, findings, source, index, mutating))
            .collect()
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "steps"));
        Vec::new()
    }
}

fn extract_one_step(entry: &Value, findings: &mut Vec<MissingFieldFinding>, source: &str, index: usize, mutating: bool) -> Step {
    let section = format!("steps[{index}]");
    let Some(sub) = entry.as_table() else {
        findings.push(MissingFieldFinding::new(source, section, "id"));
        return Step {
            id: String::new(),
            description: String::new(),
            armed: mutating,
            idempotent: false,
            marker: None,
            requires: Vec::new(),
        };
    };
    let id = require_str(sub, "id", findings, source, &section);
    let description = require_str(sub, "description", findings, source, &section);
    // Fail-closed default (LOW remediation): an OMITTED per-step `armed`
    // must never silently read as "not armed" for a runbook that itself
    // declares `mutating = true` -- the omission now conservatively
    // inherits the document's own `mutating` flag, mirroring
    // `authority.arm_required`'s identical inference just above.
    // `fsm::walk_default`'s own invariant is "always halts at the first
    // armed step it reaches"; an author of a mutating runbook who simply
    // forgets to declare a step's arm status now gets that same
    // conservative halt rather than a silent pass-through. A non-mutating
    // runbook makes no durable-state change by definition, so "not armed"
    // remains the correct default there. Only an EXPLICIT `armed` value
    // ever overrides this inference.
    let armed = sub.get("armed").and_then(Value::as_bool).unwrap_or(mutating);
    let idempotent = require_bool(sub, "idempotent", findings, source, &section);
    let marker = optional_str(sub, "marker");
    if !idempotent && marker.is_none() {
        findings.push(MissingFieldFinding::new(source, section.clone(), "marker"));
    }
    let requires = optional_string_array(sub, "requires");
    Step {
        id,
        description,
        armed,
        idempotent,
        marker,
        requires,
    }
}

fn extract_verification(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str) -> Vec<Verification> {
    if let Some(array) = table.get("verification").and_then(Value::as_array) {
        array
            .iter()
            .enumerate()
            .map(|(index, entry)| extract_one_verification(entry, findings, source, index))
            .collect()
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "verification"));
        Vec::new()
    }
}

fn extract_one_verification(entry: &Value, findings: &mut Vec<MissingFieldFinding>, source: &str, index: usize) -> Verification {
    let section = format!("verification[{index}]");
    if let Some(sub) = entry.as_table() {
        Verification {
            step_id: require_str(sub, "step_id", findings, source, &section),
            description: require_str(sub, "description", findings, source, &section),
            evidence: optional_str(sub, "evidence"),
        }
    } else {
        findings.push(MissingFieldFinding::new(source, section, "step_id"));
        Verification {
            step_id: String::new(),
            description: String::new(),
            evidence: None,
        }
    }
}

fn extract_receipt(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str) -> ReceiptSpec {
    if let Some(sub) = table.get("receipt").and_then(Value::as_table) {
        ReceiptSpec {
            action: require_str(sub, "action", findings, source, "receipt"),
            note: optional_str(sub, "note"),
        }
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "receipt"));
        ReceiptSpec {
            action: String::new(),
            note: None,
        }
    }
}

fn extract_rollback(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str) -> Rollback {
    if let Some(sub) = table.get("rollback").and_then(Value::as_table) {
        Rollback {
            description: require_str(sub, "description", findings, source, "rollback"),
            steps: optional_string_array(sub, "steps"),
        }
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "rollback"));
        Rollback {
            description: String::new(),
            steps: Vec::new(),
        }
    }
}

fn extract_abort(table: &Table, findings: &mut Vec<MissingFieldFinding>, source: &str) -> Abort {
    if let Some(sub) = table.get("abort").and_then(Value::as_table) {
        Abort {
            description: require_str(sub, "description", findings, source, "abort"),
            safe_stop: require_bool(sub, "safe_stop", findings, source, "abort"),
        }
    } else {
        findings.push(MissingFieldFinding::new(source, "root", "abort"));
        Abort {
            description: String::new(),
            safe_stop: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_runbook_toml;
    use crate::error::RunbookError;

    const WELL_FORMED: &str = r#"
        id = "seed"
        mutating = true

        [authority]
        who = "operator"
        role = "ops"
        arm_required = false

        [boundary]
        scope = "test scope"

        [[preconditions]]
        id = "p1"
        description = "pre one"
        checked_by_step = "step-1"

        [[steps]]
        id = "step-1"
        description = "do the thing"
        armed = false
        idempotent = true

        [[steps]]
        id = "step-2"
        description = "do another thing"
        armed = false
        idempotent = false
        marker = "not safe to repeat"

        [[verification]]
        step_id = "step-1"
        description = "check it happened"
        evidence = "log line"

        [[verification]]
        step_id = "step-2"
        description = "check it happened too"
        evidence = "log line 2"

        [receipt]
        action = "runbook.seed.run"

        [rollback]
        description = "undo"
        steps = ["undo step-2", "undo step-1"]

        [abort]
        description = "stop safely"
        safe_stop = true
    "#;

    #[test]
    fn well_formed_document_parses_as_valid() {
        let outcome = parse_runbook_toml("seed.toml", WELL_FORMED).expect("parses");
        assert!(outcome.is_valid());
        let runbook = outcome.as_runbook().expect("valid runbook");
        assert_eq!(runbook.id, "seed");
        assert!(runbook.mutating);
        assert_eq!(runbook.steps.len(), 2);
        assert_eq!(runbook.verification.len(), 2);
    }

    #[test]
    fn oversized_document_is_rejected_before_the_toml_parser_ever_runs() {
        // P3-ratified "cap sizes" law: exceeds MAX_RUNBOOK_BYTES with
        // deliberately malformed TOML (`{{{`) -- if the cap were not
        // checked first, this would surface as `TomlSyntax`, not
        // `TooLarge`.
        let oversized = format!("id = \"x\"\n{}", "{{{".repeat(super::MAX_RUNBOOK_BYTES));
        let err = parse_runbook_toml("huge.toml", &oversized).expect_err("must fail");
        assert!(matches!(err, RunbookError::TooLarge { .. }), "expected TooLarge, got {err:?}");
    }

    #[test]
    fn document_exactly_at_the_byte_cap_is_not_rejected_as_too_large() {
        // Proves the cap is `>`, not `>=`.
        let mut text = WELL_FORMED.to_string();
        while text.len() < super::MAX_RUNBOOK_BYTES {
            text.push('\n');
        }
        text.truncate(super::MAX_RUNBOOK_BYTES);
        let result = parse_runbook_toml("exact.toml", &text);
        assert!(!matches!(result, Err(RunbookError::TooLarge { .. })), "a document exactly at the cap must not be refused as too-large: {result:?}");
    }

    #[test]
    fn malformed_toml_is_a_hard_error() {
        let err = parse_runbook_toml("broken.toml", "this = [is not closed").expect_err("must fail");
        assert!(matches!(err, RunbookError::TomlSyntax { .. }));
    }

    #[test]
    fn non_table_root_is_a_hard_error() {
        let err = parse_runbook_toml("scalar.toml", "\"just a string\"").expect_err("must fail");
        assert!(matches!(err, RunbookError::TomlSyntax { .. }));
    }

    #[test]
    fn empty_document_reports_all_eight_top_level_sections_missing() {
        let outcome = parse_runbook_toml("empty.toml", "").expect("parses");
        let findings = outcome.findings();
        for section in ["authority", "boundary", "preconditions", "steps", "verification", "receipt", "rollback", "abort"] {
            assert!(
                findings.iter().any(|f| f.field == section),
                "expected a finding for '{section}', got {findings:?}"
            );
        }
    }

    #[test]
    fn empty_document_also_reports_root_id_and_mutating_missing() {
        // `mutating` is required-or-finding, at parity with `safe_stop`/
        // `idempotent` (Finding 3 remediation): an absent `mutating` must
        // surface as a root-section finding, exactly like an absent `id`,
        // never silently default to `false`.
        let outcome = parse_runbook_toml("empty.toml", "").expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "root" && f.field == "id"));
        assert!(findings.iter().any(|f| f.section == "root" && f.field == "mutating"));
    }

    #[test]
    fn missing_authority_who_is_reported() {
        let text = WELL_FORMED.replace("who = \"operator\"", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "authority" && f.field == "who"));
    }

    #[test]
    fn blank_boundary_scope_is_reported_same_as_absent() {
        let text = WELL_FORMED.replace("scope = \"test scope\"", "scope = \"   \"");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "boundary" && f.field == "scope"));
    }

    #[test]
    fn precondition_missing_description_is_reported_with_indexed_section() {
        let text = WELL_FORMED.replace("description = \"pre one\"", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "preconditions[0]" && f.field == "description"));
    }

    #[test]
    fn step_non_idempotent_without_marker_is_reported() {
        let text = WELL_FORMED.replace("marker = \"not safe to repeat\"", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.field == "marker"));
    }

    #[test]
    fn step_idempotent_true_does_not_require_marker() {
        let outcome = parse_runbook_toml("seed.toml", WELL_FORMED).expect("parses");
        assert!(outcome.is_valid(), "well-formed fixture must not require a marker on its idempotent step");
    }

    #[test]
    fn step_missing_idempotent_key_is_reported() {
        let text = WELL_FORMED.replacen("idempotent = true", "", 1);
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.field == "idempotent"));
    }

    #[test]
    fn verification_missing_step_id_is_reported() {
        let text = WELL_FORMED.replace("step_id = \"step-1\"", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.field == "step_id"));
    }

    #[test]
    fn verification_missing_evidence_is_not_a_finding() {
        let text = WELL_FORMED.replace("evidence = \"log line\"", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid(), "evidence is optional at the structural layer (semantic concern of GATE-RB-03)");
    }

    #[test]
    fn receipt_missing_action_is_reported() {
        let text = WELL_FORMED.replace("action = \"runbook.seed.run\"", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "receipt" && f.field == "action"));
    }

    #[test]
    fn rollback_missing_description_is_reported() {
        let text = WELL_FORMED.replace("description = \"undo\"", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "rollback" && f.field == "description"));
    }

    #[test]
    fn rollback_missing_steps_key_is_not_a_finding() {
        let text = WELL_FORMED.replace("steps = [\"undo step-2\", \"undo step-1\"]", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid(), "rollback.steps absence is a semantic GATE-RB-05 concern, not structural");
    }

    #[test]
    fn abort_missing_safe_stop_is_reported() {
        let text = WELL_FORMED.replace("safe_stop = true", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "abort" && f.field == "safe_stop"));
    }

    #[test]
    fn abort_safe_stop_false_is_structurally_valid() {
        let text = WELL_FORMED.replace("safe_stop = true", "safe_stop = false");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid(), "a declared false is present, not missing");
        assert!(!outcome.as_runbook().expect("valid").abort.safe_stop);
    }

    #[test]
    fn missing_root_id_is_reported() {
        let text = WELL_FORMED.replacen("id = \"seed\"", "", 1);
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "root" && f.field == "id"));
    }

    #[test]
    fn mutating_absent_is_reported_never_silently_defaulted_to_false() {
        // Finding 3 remediation: an absent `mutating` is a MissingFieldFinding
        // (parity with `safe_stop`/`idempotent`), never a silent `false`
        // default -- a mutating runbook that omits the flag must not be
        // able to skip GATE-RB-05's rollback requirement this way.
        let text = WELL_FORMED.replace("mutating = true", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(!outcome.is_valid(), "an absent 'mutating' must invalidate the document, not default it");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "root" && f.field == "mutating"), "expected a finding for 'mutating', got {findings:?}");
    }

    #[test]
    fn arm_required_absent_on_a_mutating_runbook_defaults_to_true_never_silently_reads_as_not_arm_gated() {
        // LOW remediation: an OMITTED `authority.arm_required` on a
        // MUTATING runbook must fail CLOSED (read as arm-gated), never
        // silently read as unarmed the way `unwrap_or(false)` used to. The
        // document is still structurally VALID (this is a default-value
        // law, not a required-field law like `mutating`) -- only the
        // resulting runtime value flips direction. WELL_FORMED declares
        // `mutating = true`, so the omission now inherits that.
        let text = WELL_FORMED.replace("arm_required = false\n", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid(), "arm_required omission is a default, not a missing-field finding");
        assert!(outcome.as_runbook().expect("valid").authority.arm_required, "an omitted arm_required on a mutating runbook must default to true (fail-closed)");
    }

    #[test]
    fn arm_required_absent_on_a_non_mutating_runbook_defaults_to_false() {
        // A non-mutating runbook makes no durable-state change by
        // definition, so an omitted `arm_required` correctly stays `false`
        // there -- the fail-closed inference is scoped to `mutating`
        // runbooks, never a blanket default that would also perturb every
        // purely observational document that never declared the field.
        let text = WELL_FORMED.replace("mutating = true", "mutating = false").replace("arm_required = false\n", "");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid());
        assert!(!outcome.as_runbook().expect("valid").authority.arm_required);
    }

    #[test]
    fn arm_required_explicit_false_is_still_honored_even_on_a_mutating_runbook() {
        // Positive regression: an EXPLICIT `arm_required = false` must
        // still read as false -- only OMISSION inherits `mutating`, never
        // an author's explicit, deliberate declaration.
        let outcome = parse_runbook_toml("seed.toml", WELL_FORMED).expect("parses");
        assert!(!outcome.as_runbook().expect("valid").authority.arm_required);
    }

    #[test]
    fn step_armed_absent_on_a_mutating_runbook_defaults_to_true_never_silently_reads_as_not_armed() {
        // LOW remediation: an OMITTED per-step `armed` on a MUTATING
        // runbook must fail CLOSED (read as armed -- `fsm::walk_default`
        // halts there), never silently read as unarmed (a pass-through)
        // merely because the author left the key out.
        let text = WELL_FORMED.replace("armed = false\n        idempotent = true", "idempotent = true");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid(), "armed omission is a default, not a missing-field finding");
        let runbook = outcome.as_runbook().expect("valid");
        assert!(runbook.steps[0].armed, "an omitted step 'armed' on a mutating runbook must default to true (fail-closed)");
    }

    #[test]
    fn step_armed_absent_on_a_non_mutating_runbook_defaults_to_false() {
        let text = WELL_FORMED
            .replace("mutating = true", "mutating = false")
            .replace("armed = false\n        idempotent = true", "idempotent = true");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid());
        assert!(!outcome.as_runbook().expect("valid").steps[0].armed);
    }

    #[test]
    fn step_armed_explicit_false_is_still_honored() {
        // Positive regression: an EXPLICIT `armed = false` must still read
        // as false.
        let outcome = parse_runbook_toml("seed.toml", WELL_FORMED).expect("parses");
        let runbook = outcome.as_runbook().expect("valid");
        assert!(!runbook.steps[0].armed);
        assert!(!runbook.steps[1].armed);
    }

    #[test]
    fn mutating_false_is_structurally_valid_when_explicitly_declared() {
        // A present `mutating = false` is NOT a finding -- only true
        // absence is (same law as `abort.safe_stop`).
        let text = WELL_FORMED.replace("mutating = true", "mutating = false");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        assert!(outcome.is_valid(), "a declared false is present, not missing");
        assert!(!outcome.as_runbook().expect("valid").mutating);
    }

    #[test]
    fn non_table_precondition_entry_is_reported() {
        // A standalone fixture (not derived from WELL_FORMED via string
        // replacement): `preconditions` must be its own top-level array
        // assignment, immediately after `id`, before any `[section]`
        // header opens — otherwise a naive text substitution would nest it
        // inside whichever table happens to precede it in the source.
        const TEXT: &str = r#"
            id = "seed"
            preconditions = ["not-a-table"]

            [authority]
            who = "operator"
            role = "ops"

            [boundary]
            scope = "test scope"

            [[steps]]
            id = "step-1"
            description = "do the thing"
            idempotent = true

            [[verification]]
            step_id = "step-1"
            description = "check it happened"
            evidence = "log line"

            [receipt]
            action = "runbook.seed.run"

            [rollback]
            description = "undo"

            [abort]
            description = "stop safely"
            safe_stop = true
        "#;
        let outcome = parse_runbook_toml("f.toml", TEXT).expect("parses");
        let findings = outcome.findings();
        assert!(findings.iter().any(|f| f.section == "preconditions[0]"), "expected a preconditions[0] finding, got {findings:?}");
    }

    #[test]
    fn allowed_paths_parses_string_array() {
        let text = WELL_FORMED.replace("scope = \"test scope\"", "scope = \"test scope\"\nallowed_paths = [\"a\", \"b\"]");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let runbook = outcome.as_runbook().expect("valid");
        assert_eq!(runbook.boundary.allowed_paths, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn requires_array_parses_on_a_step() {
        let text = WELL_FORMED.replace("idempotent = true", "idempotent = true\nrequires = [\"p1\"]");
        let outcome = parse_runbook_toml("f.toml", &text).expect("parses");
        let runbook = outcome.as_runbook().expect("valid");
        assert_eq!(runbook.steps[0].requires, vec!["p1".to_string()]);
    }

    #[test]
    fn findings_accumulate_across_multiple_absent_sections() {
        let outcome = parse_runbook_toml("f.toml", "id = \"x\"").expect("parses");
        let findings = outcome.findings();
        assert!(findings.len() >= 8, "expected at least the 8 top-level sections, got {findings:?}");
    }

    #[test]
    fn parse_outcome_as_runbook_is_none_for_invalid() {
        let outcome = parse_runbook_toml("f.toml", "").expect("parses");
        assert!(outcome.as_runbook().is_none());
    }

    #[test]
    fn parse_outcome_findings_is_empty_for_valid() {
        let outcome = parse_runbook_toml("seed.toml", WELL_FORMED).expect("parses");
        assert!(outcome.findings().is_empty());
    }
}
