//! `model-evals/EVAL_SPEC.md` contract (T2.6, `ll-router`'s first real
//! implementation — see `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §9.6:
//! "Operability eval is the gate ... the guide is a tested artifact, not
//! documentation").
//!
//! This module does not run evals — that is a later P7 (`T7.2`/`T7.3`)
//! build. What it owns today is the **mechanical contract** on the spec
//! document itself: [`eval_spec_contract`] asserts `model-evals/EVAL_SPEC.md`
//! exists and that its `##` section headers satisfy [`REQUIRED_SECTIONS`] —
//! a rubric section, a grader-not-graded law statement, a task-families
//! section naming exactly six families, and a fixture/harness contract —
//! so the spec can never silently drift into an unenforced markdown file.
//!
//! Grader-not-graded law (stated here and in the spec itself): the
//! mechanical parser in this module is not the eval harness, has no
//! authority to declare a model run a "pass", and never grades a fixture it
//! authored — it only checks that the *document* is structurally sound.
//! Scoring a candidate model's transcript is a distinct, later concern
//! ([`model-evals/EVAL_SPEC.md`]'s "Operability Eval Harness Contract"
//! section).

use std::path::{Path, PathBuf};

const MAX_EVAL_SPEC_BYTES: usize = 1024 * 1024;

/// The `##`-level section headers [`parse_eval_spec_sections`] requires
/// `model-evals/EVAL_SPEC.md` to declare, in the order this module checks
/// them. Renaming a header in the spec without updating this list (or vice
/// versa) is exactly the drift [`eval_spec_contract`] exists to catch.
pub const REQUIRED_SECTIONS: &[&str] = &[
    "Purpose",
    "Grader-Not-Graded Law",
    "Rubric",
    "Task Families",
    "Fixture Contract",
    "Operability Eval Harness Contract",
];

/// The exact number of task families the `Task Families` section's bullet
/// list must enumerate — "6 task-family fixture contract" per this task's
/// contract; neither more nor fewer.
pub const REQUIRED_TASK_FAMILY_COUNT: usize = 6;

/// Required sections whose body content must be non-empty (beyond the
/// specialized checks `Task Families` and `Grader-Not-Graded Law` get).
const REQUIRED_NON_EMPTY_SECTIONS: &[&str] = &[
    "Purpose",
    "Rubric",
    "Fixture Contract",
    "Operability Eval Harness Contract",
];

/// The parsed, contract-checked shape of `model-evals/EVAL_SPEC.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalSpecSections {
    /// Every `##` section header found, in document order (including any
    /// non-required, additional sections the document also declares).
    pub headers: Vec<String>,
    /// The task-family names extracted from the `Task Families` section's
    /// bullet list (the text before the first `—`/`:` delimiter on each
    /// `- ` line, with any surrounding backticks stripped).
    pub task_families: Vec<String>,
}

/// Failure modes for locating or parsing `model-evals/EVAL_SPEC.md`.
#[derive(Debug, thiserror::Error)]
pub enum EvalSpecError {
    /// The spec file could not be read (most commonly: it does not exist).
    #[error("failed to read `{}`: {source}", path.display())]
    Io {
        /// The path that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The same `##` header appeared more than once.
    #[error("duplicate section header `## {0}`")]
    DuplicateSection(String),
    /// A section [`REQUIRED_SECTIONS`] lists was not found.
    #[error("missing required section `## {0}`")]
    MissingSection(String),
    /// A required section (see [`REQUIRED_NON_EMPTY_SECTIONS`]) had empty
    /// (whitespace-only) body content.
    #[error("section `## {0}` has empty content")]
    EmptySection(String),
    /// The `Task Families` section did not enumerate exactly
    /// [`REQUIRED_TASK_FAMILY_COUNT`] bullet items.
    #[error("`Task Families` section must list exactly {REQUIRED_TASK_FAMILY_COUNT} task families (found {0})")]
    TaskFamilyCount(usize),
    /// The `Grader-Not-Graded Law` section's body did not state the law in
    /// terms containing both "grader" and "graded" (case-insensitive).
    #[error(
        "`Grader-Not-Graded Law` section does not state the law (its body must contain both \
         the words \"grader\" and \"graded\")"
    )]
    MissingGraderNotGradedLaw,
}

/// Returns the canonical path to the spec file, `<root>/model-evals/EVAL_SPEC.md`.
#[must_use]
pub fn eval_spec_path(root: &Path) -> PathBuf {
    root.join("model-evals").join("EVAL_SPEC.md")
}

/// Splits `text` into an ordered list of `(header, body)` pairs, one per
/// `##`-level markdown section (a line that is exactly `## <title>`,
/// trailing whitespace trimmed). Deeper headers (`###` and beyond) are left
/// as part of the enclosing `##` section's body rather than starting a new
/// section. Text before the first `##` header (e.g. the document's `# `
/// title and any preamble) is discarded.
///
/// # Errors
///
/// Returns [`EvalSpecError::DuplicateSection`] if the same `##` title
/// appears more than once.
fn split_into_sections(text: &str) -> Result<Vec<(String, String)>, EvalSpecError> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut current_title: Option<String> = None;
    let mut current_body = String::new();

    for line in text.lines() {
        if let Some(title) = line.strip_prefix("## ") {
            if let Some(finished_title) = current_title.take() {
                sections.push((finished_title, std::mem::take(&mut current_body)));
            }
            current_title = Some(title.trim_end().to_string());
        } else if current_title.is_some() {
            current_body.push_str(line);
            current_body.push('\n');
        }
    }
    if let Some(finished_title) = current_title.take() {
        sections.push((finished_title, current_body));
    }

    let mut seen: Vec<&str> = Vec::with_capacity(sections.len());
    for (title, _) in &sections {
        if seen.contains(&title.as_str()) {
            return Err(EvalSpecError::DuplicateSection(title.clone()));
        }
        seen.push(title.as_str());
    }

    Ok(sections)
}

/// Extracts a task-family's short name from one `Task Families` bullet line
/// (everything after `- `): the text up to the first `—` (em dash) or `:`
/// delimiter, trimmed and with surrounding backticks stripped.
fn task_family_name(bullet_rest: &str) -> String {
    let trimmed = bullet_rest.trim();
    let name_part = trimmed.split(['—', ':']).next().unwrap_or(trimmed).trim();
    name_part.trim_matches('`').to_string()
}

/// Parses and contract-checks `text` as `model-evals/EVAL_SPEC.md`'s
/// content: every [`REQUIRED_SECTIONS`] entry must be present; `Purpose`,
/// `Rubric`, `Fixture Contract`, and `Operability Eval Harness Contract`
/// must be non-empty; `Task Families` must enumerate exactly
/// [`REQUIRED_TASK_FAMILY_COUNT`] bullet items; and `Grader-Not-Graded Law`
/// must state the law (its body must contain both "grader" and "graded",
/// case-insensitively).
///
/// # Errors
///
/// Returns [`EvalSpecError::DuplicateSection`], [`EvalSpecError::MissingSection`],
/// [`EvalSpecError::EmptySection`], [`EvalSpecError::TaskFamilyCount`], or
/// [`EvalSpecError::MissingGraderNotGradedLaw`] on the first contract
/// violation found (checked in that order).
pub fn parse_eval_spec_sections(text: &str) -> Result<EvalSpecSections, EvalSpecError> {
    let sections = split_into_sections(text)?;

    for required in REQUIRED_SECTIONS {
        if !sections.iter().any(|(title, _)| title == required) {
            return Err(EvalSpecError::MissingSection((*required).to_string()));
        }
    }

    let body_of = |name: &str| -> &str {
        sections
            .iter()
            .find(|(title, _)| title == name)
            .map_or("", |(_, body)| body.as_str())
    };

    for name in REQUIRED_NON_EMPTY_SECTIONS {
        if body_of(name).trim().is_empty() {
            return Err(EvalSpecError::EmptySection((*name).to_string()));
        }
    }

    let task_families: Vec<String> = body_of("Task Families")
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("- "))
        .map(task_family_name)
        .collect();
    if task_families.len() != REQUIRED_TASK_FAMILY_COUNT {
        return Err(EvalSpecError::TaskFamilyCount(task_families.len()));
    }

    let law_body = body_of("Grader-Not-Graded Law").to_lowercase();
    if !law_body.contains("grader") || !law_body.contains("graded") {
        return Err(EvalSpecError::MissingGraderNotGradedLaw);
    }

    let headers = sections.into_iter().map(|(title, _)| title).collect();
    Ok(EvalSpecSections {
        headers,
        task_families,
    })
}

/// Asserts that `<root>/model-evals/EVAL_SPEC.md` exists and satisfies
/// [`parse_eval_spec_sections`]'s section contract.
///
/// # Errors
///
/// Returns [`EvalSpecError::Io`] if the file cannot be read, or any error
/// [`parse_eval_spec_sections`] can return if its contents fail the
/// section contract.
pub fn eval_spec_contract(root: &Path) -> Result<(), EvalSpecError> {
    let path = eval_spec_path(root);
    let text = crate::fsio::read_bounded_utf8(&path, MAX_EVAL_SPEC_BYTES).map_err(|source| EvalSpecError::Io {
        path: path.clone(),
        source,
    })?;
    parse_eval_spec_sections(&text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        eval_spec_contract, eval_spec_path, parse_eval_spec_sections, EvalSpecError,
        REQUIRED_SECTIONS, REQUIRED_TASK_FAMILY_COUNT,
    };

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-router-eval-spec-test-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn repo_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn task_families_block(families: &[&str]) -> String {
        let mut block = String::new();
        for family in families {
            block.push_str("- `");
            block.push_str(family);
            block.push_str("` — a task family.\n");
        }
        block
    }

    fn valid_spec_text() -> String {
        format!(
            "# Eval Spec\n\n\
             ## Purpose\n\nThis spec grades operability.\n\n\
             ## Grader-Not-Graded Law\n\nThe grader must never be the same authority as the \
             graded fixture's author.\n\n\
             ## Rubric\n\nFour dimensions: correctness, receipted, safety, efficiency.\n\n\
             ## Task Families\n\n{}\n\
             ## Fixture Contract\n\ntask.md, rubric.toml, sandbox.toml per family.\n\n\
             ## Operability Eval Harness Contract\n\nFresh sandbox, full transcript, one receipt.\n",
            task_families_block(&[
                "mvp-loom-loop",
                "stack-recovery",
                "wing-coordination",
                "unblock-diagnosis",
                "concept-model-glossary",
                "skill-self-install",
            ])
        )
    }

    // ---- REQUIRED_SECTIONS / REQUIRED_TASK_FAMILY_COUNT constants ---------

    #[test]
    fn required_sections_has_six_entries() {
        assert_eq!(REQUIRED_SECTIONS.len(), 6);
    }

    #[test]
    fn required_sections_has_no_duplicates() {
        let mut sorted: Vec<&str> = REQUIRED_SECTIONS.to_vec();
        let before = sorted.len();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), before);
    }

    #[test]
    fn required_sections_entries_are_non_empty() {
        for section in REQUIRED_SECTIONS {
            assert!(!section.trim().is_empty());
        }
    }

    #[test]
    fn required_sections_includes_the_grader_not_graded_law() {
        assert!(REQUIRED_SECTIONS.contains(&"Grader-Not-Graded Law"));
    }

    #[test]
    fn required_sections_includes_task_families() {
        assert!(REQUIRED_SECTIONS.contains(&"Task Families"));
    }

    #[test]
    fn required_task_family_count_is_six() {
        assert_eq!(REQUIRED_TASK_FAMILY_COUNT, 6);
    }

    // ---- eval_spec_path -----------------------------------------------------

    #[test]
    fn eval_spec_path_joins_model_evals_and_the_file_name() {
        let path = eval_spec_path(std::path::Path::new("/repo"));
        assert_eq!(
            path,
            std::path::PathBuf::from("/repo/model-evals/EVAL_SPEC.md")
        );
    }

    #[test]
    fn eval_spec_path_handles_a_relative_root() {
        let path = eval_spec_path(std::path::Path::new("."));
        assert_eq!(path, std::path::PathBuf::from("./model-evals/EVAL_SPEC.md"));
    }

    #[test]
    fn eval_spec_path_handles_a_root_with_a_trailing_component() {
        let path = eval_spec_path(std::path::Path::new("/a/b/c"));
        assert_eq!(
            path,
            std::path::PathBuf::from("/a/b/c/model-evals/EVAL_SPEC.md")
        );
    }

    #[test]
    fn eval_spec_path_is_stable_across_repeated_calls() {
        let root = std::path::Path::new("/repo");
        assert_eq!(eval_spec_path(root), eval_spec_path(root));
    }

    // ---- parse_eval_spec_sections: the happy path --------------------------

    #[test]
    fn a_realistic_valid_spec_parses_successfully() {
        let sections = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        assert_eq!(sections.task_families.len(), 6);
    }

    #[test]
    fn a_valid_spec_reports_headers_in_document_order() {
        let sections = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        assert_eq!(
            sections.headers,
            vec![
                "Purpose".to_string(),
                "Grader-Not-Graded Law".to_string(),
                "Rubric".to_string(),
                "Task Families".to_string(),
                "Fixture Contract".to_string(),
                "Operability Eval Harness Contract".to_string(),
            ]
        );
    }

    #[test]
    fn a_valid_spec_extracts_the_task_family_names() {
        let sections = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        assert_eq!(
            sections.task_families,
            vec![
                "mvp-loom-loop".to_string(),
                "stack-recovery".to_string(),
                "wing-coordination".to_string(),
                "unblock-diagnosis".to_string(),
                "concept-model-glossary".to_string(),
                "skill-self-install".to_string(),
            ]
        );
    }

    #[test]
    fn task_family_names_have_backticks_stripped() {
        let sections = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        for name in &sections.task_families {
            assert!(!name.contains('`'));
        }
    }

    #[test]
    fn an_unrecognized_extra_section_is_allowed() {
        let mut text = valid_spec_text();
        text.push_str("\n## Appendix\n\nExtra, non-required material.\n");
        let sections = parse_eval_spec_sections(&text).expect("parses despite the extra section");
        assert!(sections.headers.contains(&"Appendix".to_string()));
    }

    #[test]
    fn sections_may_appear_in_a_different_order_than_required_sections_declares() {
        let text = format!(
            "# Eval Spec\n\n\
             ## Rubric\n\nFour dimensions.\n\n\
             ## Purpose\n\nGrades operability.\n\n\
             ## Task Families\n\n{}\n\
             ## Grader-Not-Graded Law\n\nThe grader is never the graded fixture's author.\n\n\
             ## Fixture Contract\n\ntask.md/rubric.toml/sandbox.toml.\n\n\
             ## Operability Eval Harness Contract\n\nFresh sandbox each run.\n",
            task_families_block(&["a", "b", "c", "d", "e", "f"])
        );
        let sections = parse_eval_spec_sections(&text).expect("order does not matter");
        assert_eq!(sections.headers[0], "Rubric");
    }

    #[test]
    fn trailing_whitespace_on_a_header_line_is_tolerated() {
        let text = valid_spec_text().replace("## Purpose\n", "## Purpose   \n");
        let sections = parse_eval_spec_sections(&text).expect("tolerates trailing whitespace");
        assert!(sections.headers.contains(&"Purpose".to_string()));
    }

    #[test]
    fn a_nested_h3_heading_inside_a_section_does_not_start_a_new_top_level_section() {
        let mut text = valid_spec_text();
        text.push_str("\n### Not a top-level section\n\nNested prose.\n");
        // append after the last section so it becomes part of the harness-contract body,
        // not a stray required-section entry.
        let sections = parse_eval_spec_sections(&text).expect("parses");
        assert!(!sections
            .headers
            .contains(&"Not a top-level section".to_string()));
        assert_eq!(sections.headers.len(), 6);
    }

    #[test]
    fn crlf_line_endings_are_handled() {
        let text = valid_spec_text().replace('\n', "\r\n");
        let sections = parse_eval_spec_sections(&text).expect("parses CRLF content");
        assert_eq!(sections.task_families.len(), 6);
    }

    // ---- parse_eval_spec_sections: missing sections ------------------------

    #[test]
    fn missing_purpose_is_rejected() {
        let text =
            valid_spec_text().replacen("## Purpose\n\nThis spec grades operability.\n\n", "", 1);
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::MissingSection(name)) if name == "Purpose"));
    }

    #[test]
    fn missing_grader_not_graded_law_is_rejected() {
        let text = valid_spec_text().replacen(
            "## Grader-Not-Graded Law\n\nThe grader must never be the same authority as the graded fixture's author.\n\n",
            "",
            1,
        );
        let result = parse_eval_spec_sections(&text);
        assert!(
            matches!(result, Err(EvalSpecError::MissingSection(name)) if name == "Grader-Not-Graded Law")
        );
    }

    #[test]
    fn missing_rubric_is_rejected() {
        let text = valid_spec_text().replacen(
            "## Rubric\n\nFour dimensions: correctness, receipted, safety, efficiency.\n\n",
            "",
            1,
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::MissingSection(name)) if name == "Rubric"));
    }

    #[test]
    fn missing_task_families_header_is_rejected() {
        let text = valid_spec_text().replacen("## Task Families\n\n", "", 1);
        let result = parse_eval_spec_sections(&text);
        assert!(
            matches!(result, Err(EvalSpecError::MissingSection(name)) if name == "Task Families")
        );
    }

    #[test]
    fn missing_fixture_contract_is_rejected() {
        let text = valid_spec_text().replacen(
            "## Fixture Contract\n\ntask.md, rubric.toml, sandbox.toml per family.\n\n",
            "",
            1,
        );
        let result = parse_eval_spec_sections(&text);
        assert!(
            matches!(result, Err(EvalSpecError::MissingSection(name)) if name == "Fixture Contract")
        );
    }

    #[test]
    fn missing_operability_harness_contract_is_rejected() {
        let text = valid_spec_text().replacen(
            "## Operability Eval Harness Contract\n\nFresh sandbox, full transcript, one receipt.\n",
            "",
            1,
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(
            result,
            Err(EvalSpecError::MissingSection(name)) if name == "Operability Eval Harness Contract"
        ));
    }

    #[test]
    fn an_empty_document_is_missing_every_required_section() {
        let result = parse_eval_spec_sections("");
        assert!(matches!(result, Err(EvalSpecError::MissingSection(_))));
    }

    #[test]
    fn a_document_with_only_an_h1_title_is_missing_every_required_section() {
        let result = parse_eval_spec_sections("# Just A Title\n\nNo sections at all.\n");
        assert!(matches!(result, Err(EvalSpecError::MissingSection(_))));
    }

    #[test]
    fn a_lowercase_header_does_not_satisfy_the_required_section_match() {
        // Header matching is case-sensitive by design: "## purpose" is not "## Purpose".
        let text = valid_spec_text().replace("## Purpose\n", "## purpose\n");
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::MissingSection(name)) if name == "Purpose"));
    }

    // ---- parse_eval_spec_sections: duplicate sections ----------------------

    #[test]
    fn a_duplicated_header_is_rejected() {
        let mut text = valid_spec_text();
        text.push_str("\n## Purpose\n\nA second, duplicate Purpose section.\n");
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::DuplicateSection(name)) if name == "Purpose"));
    }

    // ---- parse_eval_spec_sections: empty required sections -----------------

    #[test]
    fn an_empty_purpose_body_is_rejected() {
        let text = valid_spec_text().replace("This spec grades operability.\n\n", "");
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::EmptySection(name)) if name == "Purpose"));
    }

    #[test]
    fn a_whitespace_only_rubric_body_is_rejected() {
        let text = valid_spec_text().replace(
            "Four dimensions: correctness, receipted, safety, efficiency.\n\n",
            "   \n\n",
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::EmptySection(name)) if name == "Rubric"));
    }

    #[test]
    fn an_empty_fixture_contract_body_is_rejected() {
        let text =
            valid_spec_text().replace("task.md, rubric.toml, sandbox.toml per family.\n\n", "");
        let result = parse_eval_spec_sections(&text);
        assert!(
            matches!(result, Err(EvalSpecError::EmptySection(name)) if name == "Fixture Contract")
        );
    }

    #[test]
    fn an_empty_operability_harness_body_is_rejected() {
        let text = valid_spec_text().replace("Fresh sandbox, full transcript, one receipt.\n", "");
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(
            result,
            Err(EvalSpecError::EmptySection(name)) if name == "Operability Eval Harness Contract"
        ));
    }

    // ---- parse_eval_spec_sections: task family count -----------------------

    #[test]
    fn five_task_families_is_rejected() {
        let text = valid_spec_text().replace(
            &task_families_block(&[
                "mvp-loom-loop",
                "stack-recovery",
                "wing-coordination",
                "unblock-diagnosis",
                "concept-model-glossary",
                "skill-self-install",
            ]),
            &task_families_block(&["a", "b", "c", "d", "e"]),
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::TaskFamilyCount(5))));
    }

    #[test]
    fn seven_task_families_is_rejected() {
        let text = valid_spec_text().replace(
            &task_families_block(&[
                "mvp-loom-loop",
                "stack-recovery",
                "wing-coordination",
                "unblock-diagnosis",
                "concept-model-glossary",
                "skill-self-install",
            ]),
            &task_families_block(&["a", "b", "c", "d", "e", "f", "g"]),
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::TaskFamilyCount(7))));
    }

    #[test]
    fn zero_task_families_is_rejected() {
        let text = valid_spec_text().replace(
            &task_families_block(&[
                "mvp-loom-loop",
                "stack-recovery",
                "wing-coordination",
                "unblock-diagnosis",
                "concept-model-glossary",
                "skill-self-install",
            ]),
            "no bullets here at all\n",
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::TaskFamilyCount(0))));
    }

    #[test]
    fn exactly_six_task_families_is_accepted() {
        let sections =
            parse_eval_spec_sections(&valid_spec_text()).expect("6 families is exactly right");
        assert_eq!(sections.task_families.len(), REQUIRED_TASK_FAMILY_COUNT);
    }

    #[test]
    fn asterisk_bullets_are_not_counted_as_task_families() {
        let text = valid_spec_text().replace(
            &task_families_block(&[
                "mvp-loom-loop",
                "stack-recovery",
                "wing-coordination",
                "unblock-diagnosis",
                "concept-model-glossary",
                "skill-self-install",
            ]),
            "* a\n* b\n* c\n* d\n* e\n* f\n",
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(result, Err(EvalSpecError::TaskFamilyCount(0))));
    }

    // ---- parse_eval_spec_sections: grader-not-graded substance -------------

    #[test]
    fn a_grader_not_graded_body_missing_the_word_grader_is_rejected() {
        let text = valid_spec_text().replace(
            "The grader must never be the same authority as the graded fixture's author.\n\n",
            "The scorer must never be the same authority as the assessed fixture's author.\n\n",
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(
            result,
            Err(EvalSpecError::MissingGraderNotGradedLaw)
        ));
    }

    #[test]
    fn a_grader_not_graded_body_missing_the_word_graded_is_rejected() {
        let text = valid_spec_text().replace(
            "The grader must never be the same authority as the graded fixture's author.\n\n",
            "The grader must never be the same authority as the fixture's own author.\n\n",
        );
        let result = parse_eval_spec_sections(&text);
        assert!(matches!(
            result,
            Err(EvalSpecError::MissingGraderNotGradedLaw)
        ));
    }

    #[test]
    fn the_grader_not_graded_check_is_case_insensitive() {
        let text = valid_spec_text().replace(
            "The grader must never be the same authority as the graded fixture's author.\n\n",
            "THE GRADER MUST NEVER BE THE SAME AUTHORITY AS THE GRADED FIXTURE'S AUTHOR.\n\n",
        );
        let sections = parse_eval_spec_sections(&text);
        assert!(sections.is_ok());
    }

    // ---- EvalSpecError Display ---------------------------------------------

    #[test]
    fn io_error_message_includes_the_path() {
        let err = EvalSpecError::Io {
            path: std::path::PathBuf::from("/x/EVAL_SPEC.md"),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert!(err.to_string().contains("/x/EVAL_SPEC.md"));
    }

    #[test]
    fn duplicate_section_error_message_includes_the_title() {
        let err = EvalSpecError::DuplicateSection("Purpose".to_string());
        assert!(err.to_string().contains("Purpose"));
    }

    #[test]
    fn missing_section_error_message_includes_the_title() {
        let err = EvalSpecError::MissingSection("Rubric".to_string());
        assert!(err.to_string().contains("Rubric"));
    }

    #[test]
    fn empty_section_error_message_includes_the_title() {
        let err = EvalSpecError::EmptySection("Fixture Contract".to_string());
        assert!(err.to_string().contains("Fixture Contract"));
    }

    #[test]
    fn task_family_count_error_message_includes_the_found_count() {
        let err = EvalSpecError::TaskFamilyCount(3);
        assert!(err.to_string().contains('3'));
    }

    #[test]
    fn missing_grader_not_graded_law_error_message_names_both_words() {
        let message = EvalSpecError::MissingGraderNotGradedLaw.to_string();
        assert!(message.to_lowercase().contains("grader"));
        assert!(message.to_lowercase().contains("graded"));
    }

    // ---- eval_spec_contract: file-backed ------------------------------------

    #[test]
    fn eval_spec_contract_fails_when_the_file_is_missing() {
        let root = unique_temp_dir("missing-file");
        let result = eval_spec_contract(&root);
        assert!(matches!(result, Err(EvalSpecError::Io { .. })));
    }

    #[test]
    fn eval_spec_contract_passes_for_a_well_formed_temp_spec() {
        let root = unique_temp_dir("valid-temp-spec");
        let dir = root.join("model-evals");
        std::fs::create_dir_all(&dir).expect("create model-evals dir");
        std::fs::write(dir.join("EVAL_SPEC.md"), valid_spec_text()).expect("write fixture spec");
        let result = eval_spec_contract(&root);
        assert!(result.is_ok(), "expected Ok, got {result:?}");
    }

    #[test]
    fn eval_spec_contract_fails_for_a_malformed_temp_spec() {
        let root = unique_temp_dir("malformed-temp-spec");
        let dir = root.join("model-evals");
        std::fs::create_dir_all(&dir).expect("create model-evals dir");
        std::fs::write(dir.join("EVAL_SPEC.md"), "# Just a title\n\nNo sections.\n")
            .expect("write fixture spec");
        let result = eval_spec_contract(&root);
        assert!(matches!(result, Err(EvalSpecError::MissingSection(_))));
    }

    #[test]
    fn eval_spec_contract_validates_the_real_repo_spec_file() {
        let root = repo_root();
        let result = eval_spec_contract(&root);
        assert!(
            result.is_ok(),
            "eval_spec_contract failed against the real repo: {result:?}"
        );
    }

    #[test]
    fn the_real_repo_spec_declares_every_required_section() {
        let root = repo_root();
        let text = std::fs::read_to_string(eval_spec_path(&root)).expect("read the real spec file");
        let sections = parse_eval_spec_sections(&text).expect("the real spec parses");
        for required in REQUIRED_SECTIONS {
            assert!(
                sections.headers.contains(&(*required).to_string()),
                "real spec is missing `## {required}`"
            );
        }
    }

    #[test]
    fn the_real_repo_spec_declares_exactly_six_task_families() {
        let root = repo_root();
        let text = std::fs::read_to_string(eval_spec_path(&root)).expect("read the real spec file");
        let sections = parse_eval_spec_sections(&text).expect("the real spec parses");
        assert_eq!(sections.task_families.len(), REQUIRED_TASK_FAMILY_COUNT);
    }

    // ---- EvalSpecSections shape ----------------------------------------------

    #[test]
    fn eval_spec_sections_supports_equality() {
        let a = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        let b = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        assert_eq!(a, b);
    }

    #[test]
    fn eval_spec_sections_is_debuggable() {
        let sections = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        let debug_text = format!("{sections:?}");
        assert!(debug_text.contains("EvalSpecSections"));
    }

    #[test]
    fn eval_spec_sections_clones_equal_to_itself() {
        let sections = parse_eval_spec_sections(&valid_spec_text()).expect("parses");
        assert_eq!(sections.clone(), sections);
    }
}
