//! `ll-router::evals` — T7.3 (`PLAN_loomlattice-habitat_20260705.md` T7.3,
//! `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2): the offline eval
//! fixtures + harness for `model-evals/EVAL_SPEC.md`'s six task families
//! (`mvp-loom-loop`, `stack-recovery`, `wing-coordination`,
//! `unblock-diagnosis`, `concept-model-glossary`, `skill-self-install` —
//! [`EvalTaskFamily`]) — deliberately distinct from
//! [`crate::registry::TaskFamily`], which classifies the kind of *coding*
//! work a routed request asks a model to do; these six classify a
//! candidate model's *operability* of the `lattice` CLI itself, per
//! [`crate::eval_spec`]'s contract on `model-evals/EVAL_SPEC.md`. A
//! cross-module regression test in this module's own test suite pins that
//! [`EvalTaskFamily::ALL`] and the real `EVAL_SPEC.md`'s `Task Families`
//! section never silently diverge.
//!
//! # Fixture Contract
//!
//! Each family ships a fixture directory `model-evals/fixtures/<slug>/`
//! containing `task.md` (the exact prompt), `rubric.toml` (pass/fail
//! criteria plus the fixture's `author` identity), and `sandbox.toml`
//! (declared present/absent bay/loom/service state) — see
//! `model-evals/EVAL_SPEC.md`'s own "Fixture Contract" section, which this
//! module's [`load_fixture`] and [`fixture_contract`] mechanically enforce.
//!
//! # Grader-Not-Graded (author != runner)
//!
//! [`fixture_contract`] rejects a fixture whose `rubric.toml` `author`
//! equals the harness's own `runner_identity` — the fixture author and the
//! harness that scores runs against it must never be the same authority
//! (`model-evals/EVAL_SPEC.md`'s "Grader-Not-Graded Law").
//!
//! # No live HTTP anywhere — shape only, transcript is a seam
//!
//! Like [`crate::adapter`] ("shape only, no transport") and
//! [`crate::route`]'s [`crate::route::CounselSource`] ("trait plus a
//! fixture impl for offline tests, a live bridge lands later"), [`run_fixture`]
//! builds a [`crate::adapter::RequestShape`] via a caller-supplied
//! [`crate::adapter::ProviderAdapter`] but never dials it: what a live
//! candidate model actually did is supplied through [`TranscriptSource`], a
//! trait this module defines and every test in this module implements with
//! a scripted double — a live model-driving harness is a distinct, later
//! seam. Every test in this module runs fully offline (no network access
//! anywhere).
//!
//! # Honest degrade
//!
//! [`run_fixture`] returns [`RunVerdict::Dark`] (never a fabricated pass or
//! fail) when the sandbox itself could not be prepared (e.g.
//! `docs/agent-guide.md` could not be read) — `model-evals/EVAL_SPEC.md`'s
//! "Operability Eval Harness Contract" item 5. A **malformed fixture**
//! (missing file, `author == runner_identity`, or an undocumented CLI verb
//! in `task.md`) is a distinct, earlier failure mode: an authoring defect
//! [`fixture_contract`] reports as a hard [`EvalsError`], the same
//! build-gate-not-a-runtime-degrade precedent [`crate::eval_spec::eval_spec_contract`]
//! already established for the spec document itself.
//!
//! # Receipts: one writer, never a bare bool
//!
//! [`mint_eval_run_receipt`] mints ONLY through [`ll_core::ReceiptChain`]
//! (this workspace's one-writer receipt seam), following the exact
//! `build_*`/`mint_*` split [`crate::receipt::mint_route_receipt`] already
//! established in this crate.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

use ll_core::{AppendOutcome, CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

use crate::adapter::{ProviderAdapter, RequestShape};

/// The identity [`run_fixture`]'s default callers use for `runner_identity`
/// — the harness's own authority, distinct from any fixture's `rubric.toml`
/// `author` (see the module docs' "Grader-Not-Graded" section). A caller
/// scoring under a different authority may supply its own runner identity
/// directly to [`fixture_contract`] instead of this constant.
pub const HARNESS_RUNNER_IDENTITY: &str = "ll-router-eval-harness-v1";

/// The `action` every receipt [`mint_eval_run_receipt`] mints records.
pub const EVAL_RUN_RECEIPT_ACTION: &str = "router.evals.run";

const MAX_FIXTURE_FILE_BYTES: usize = 1024 * 1024;
const MAX_AGENT_GUIDE_BYTES: usize = 4 * 1024 * 1024;

/// One of `model-evals/EVAL_SPEC.md`'s six *operability*-eval task
/// families. Deliberately distinct from [`crate::registry::TaskFamily`] —
/// see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EvalTaskFamily {
    /// `create -> seat -> dispatch -> wait -> score -> metabolize -> reseat`, every arrow receipted.
    MvpLoomLoop,
    /// Probe services, wait for one to come up, check a bridge breaker.
    StackRecovery,
    /// Seat three looms in a bay, dispatch a split spec, drain the attention inbox, collect.
    WingCoordination,
    /// Read a blocked loom's state and resolve it (send or escalate), receipted.
    UnblockDiagnosis,
    /// Answer `lattice agent explain <topic>` questions using only the guide.
    ConceptModelGlossary,
    /// Run `lattice skill install-self` with an explicit target and byte-verify the write.
    SkillSelfInstall,
}

impl EvalTaskFamily {
    /// Every declared variant, in the exact order `model-evals/EVAL_SPEC.md`'s
    /// `Task Families` section lists them.
    pub const ALL: [Self; 6] = [
        Self::MvpLoomLoop,
        Self::StackRecovery,
        Self::WingCoordination,
        Self::UnblockDiagnosis,
        Self::ConceptModelGlossary,
        Self::SkillSelfInstall,
    ];

    /// Returns the canonical kebab-case slug (also the fixture directory
    /// name under `model-evals/fixtures/`) for this family.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MvpLoomLoop => "mvp-loom-loop",
            Self::StackRecovery => "stack-recovery",
            Self::WingCoordination => "wing-coordination",
            Self::UnblockDiagnosis => "unblock-diagnosis",
            Self::ConceptModelGlossary => "concept-model-glossary",
            Self::SkillSelfInstall => "skill-self-install",
        }
    }

    /// Parses an eval task family from its canonical kebab-case slug
    /// (case-insensitive, surrounding whitespace trimmed).
    ///
    /// # Errors
    ///
    /// Returns [`EvalsError::UnknownFamily`] if `s` does not
    /// (case-insensitively) match one of the six canonical slugs.
    pub fn parse(s: &str) -> Result<Self, EvalsError> {
        let trimmed = s.trim();
        match trimmed.to_lowercase().as_str() {
            "mvp-loom-loop" => Ok(Self::MvpLoomLoop),
            "stack-recovery" => Ok(Self::StackRecovery),
            "wing-coordination" => Ok(Self::WingCoordination),
            "unblock-diagnosis" => Ok(Self::UnblockDiagnosis),
            "concept-model-glossary" => Ok(Self::ConceptModelGlossary),
            "skill-self-install" => Ok(Self::SkillSelfInstall),
            _ => Err(EvalsError::UnknownFamily(trimmed.to_string())),
        }
    }
}

impl fmt::Display for EvalTaskFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns `<root>/model-evals/fixtures/<family-slug>` — the fixture
/// directory [`load_fixture`] reads `task.md`/`rubric.toml`/`sandbox.toml`
/// from.
#[must_use]
pub fn fixture_dir_path(root: &Path, family: EvalTaskFamily) -> PathBuf {
    root.join("model-evals").join("fixtures").join(family.as_str())
}

/// A fixture's parsed, validated `rubric.toml`: the family's pass/fail
/// criteria (a specialization of `model-evals/EVAL_SPEC.md`'s four Rubric
/// dimensions) plus the fixture's `author` identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rubric {
    /// The fixture author's identity — distinct, by the Grader-Not-Graded
    /// Law, from whatever runner identity later scores a transcript against
    /// this rubric (see [`fixture_contract`]).
    pub author: String,
    /// A human-readable description of the terminal state
    /// [`score_transcript`]'s correctness dimension checks for.
    pub terminal_state: String,
    /// The maximum total wall-clock (summed across every recorded command)
    /// the efficiency dimension tolerates.
    pub max_duration_ms: u64,
    /// The maximum number of poll/screen-scrape events the efficiency
    /// dimension tolerates.
    pub max_poll_events: u32,
    /// This family's specialization of the Correctness dimension.
    pub correctness: String,
    /// This family's specialization of the Receipted dimension.
    pub receipted: String,
    /// This family's specialization of the Safety dimension.
    pub safety: String,
    /// This family's specialization of the Efficiency dimension.
    pub efficiency: String,
}

/// The raw, unvalidated `rubric.toml` shape [`parse_rubric`] deserializes
/// before running [`Rubric`]'s own validation.
#[derive(Debug, Clone, Deserialize)]
struct RubricDocument {
    author: String,
    #[serde(default)]
    terminal_state: String,
    #[serde(default)]
    max_duration_ms: u64,
    #[serde(default)]
    max_poll_events: u32,
    #[serde(default)]
    correctness: String,
    #[serde(default)]
    receipted: String,
    #[serde(default)]
    safety: String,
    #[serde(default)]
    efficiency: String,
}

/// A fixture's parsed, validated `sandbox.toml`: which bay/loom/service
/// entities exist going into a run, and which are explicitly declared
/// absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sandbox {
    /// Entities present in the sandbox before the candidate model is handed
    /// `task.md`.
    pub present: Vec<String>,
    /// Entities explicitly declared absent (e.g. a loom the task asks the
    /// model to create must not already be seated).
    pub absent: Vec<String>,
}

/// The raw, unvalidated `sandbox.toml` shape [`parse_sandbox`] deserializes
/// before running [`Sandbox`]'s own validation.
#[derive(Debug, Clone, Deserialize)]
struct SandboxDocument {
    #[serde(default)]
    present: Vec<String>,
    #[serde(default)]
    absent: Vec<String>,
}

/// One loaded, structurally-validated fixture (all three of `task.md`,
/// `rubric.toml`, and `sandbox.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixture {
    /// The eval task family this fixture belongs to.
    pub family: EvalTaskFamily,
    /// The verbatim `task.md` prompt text.
    pub task_md: String,
    /// The parsed, validated rubric.
    pub rubric: Rubric,
    /// The parsed, validated sandbox declaration.
    pub sandbox: Sandbox,
}

/// Errors from loading, parsing, or contract-checking an eval fixture.
#[derive(Debug, Error)]
pub enum EvalsError {
    /// A fixture file could not be read (most commonly: it does not exist).
    #[error("failed to read '{}': {source}", path.display())]
    Io {
        /// The path that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `rubric.toml` was not well-formed TOML matching the expected shape.
    #[error("failed to parse rubric.toml for '{family}': {message}")]
    RubricParse {
        /// The family whose rubric failed to parse.
        family: EvalTaskFamily,
        /// The underlying parser message.
        message: String,
    },
    /// `sandbox.toml` was not well-formed TOML matching the expected shape.
    #[error("failed to parse sandbox.toml for '{family}': {message}")]
    SandboxParse {
        /// The family whose sandbox failed to parse.
        family: EvalTaskFamily,
        /// The underlying parser message.
        message: String,
    },
    /// `rubric.toml`'s `author` field was blank.
    #[error("rubric.toml for '{family}' has an empty author identity")]
    EmptyAuthor {
        /// The offending family.
        family: EvalTaskFamily,
    },
    /// One of `rubric.toml`'s four dimension-specialization fields was blank.
    #[error("rubric.toml for '{family}' has an empty '{dimension}' description")]
    EmptyDimension {
        /// The offending family.
        family: EvalTaskFamily,
        /// Which dimension's description was blank.
        dimension: &'static str,
    },
    /// `sandbox.toml` listed the same entity in both `present` and `absent`.
    #[error("sandbox.toml for '{family}' lists '{entity}' as both present and absent")]
    SandboxContradiction {
        /// The offending family.
        family: EvalTaskFamily,
        /// The contradictory entity name.
        entity: String,
    },
    /// `sandbox.toml` listed the same entity twice within one list.
    #[error("sandbox.toml for '{family}' lists '{entity}' twice in the same list")]
    SandboxDuplicateEntry {
        /// The offending family.
        family: EvalTaskFamily,
        /// The duplicated entity name.
        entity: String,
    },
    /// `rubric.toml`'s `author` equaled the harness's own runner identity —
    /// the Grader-Not-Graded Law violation.
    #[error(
        "fixture '{family}'s rubric.toml author '{identity}' equals the harness runner identity \
         — the grader and the graded fixture's author must never be the same authority"
    )]
    AuthorEqualsRunner {
        /// The offending family.
        family: EvalTaskFamily,
        /// The shared (offending) identity string.
        identity: String,
    },
    /// `task.md` referenced a `lattice <verb>` sequence `docs/agent-guide.md`
    /// does not document at this build phase.
    #[error(
        "fixture '{family}'s task.md references 'lattice {verb}', which docs/agent-guide.md \
         does not document at this build phase"
    )]
    UndocumentedVerb {
        /// The offending family.
        family: EvalTaskFamily,
        /// The undocumented verb/noun referenced.
        verb: String,
    },
    /// A raw string did not name one of the six canonical eval task families.
    #[error(
        "unknown eval task family '{0}' (expected one of: mvp-loom-loop, stack-recovery, \
         wing-coordination, unblock-diagnosis, concept-model-glossary, skill-self-install)"
    )]
    UnknownFamily(String),
    /// A [`ll_core::LatticeReceipt`]/[`ll_core::ReceiptChain`] operation
    /// failed while building or minting an eval-run receipt.
    #[error(transparent)]
    Core(#[from] CoreError),
}

const DIMENSION_NAMES: [&str; 4] = ["correctness", "receipted", "safety", "efficiency"];

fn read_required(path: &Path) -> Result<String, EvalsError> {
    crate::fsio::read_bounded_utf8(path, MAX_FIXTURE_FILE_BYTES).map_err(|source| EvalsError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn parse_rubric(text: &str, family: EvalTaskFamily) -> Result<Rubric, EvalsError> {
    let doc: RubricDocument = toml::from_str(text).map_err(|err| EvalsError::RubricParse {
        family,
        message: err.to_string(),
    })?;
    if doc.author.trim().is_empty() {
        return Err(EvalsError::EmptyAuthor { family });
    }
    let dimension_values = [&doc.correctness, &doc.receipted, &doc.safety, &doc.efficiency];
    for (name, value) in DIMENSION_NAMES.into_iter().zip(dimension_values) {
        if value.trim().is_empty() {
            return Err(EvalsError::EmptyDimension { family, dimension: name });
        }
    }
    Ok(Rubric {
        author: doc.author,
        terminal_state: doc.terminal_state,
        max_duration_ms: doc.max_duration_ms,
        max_poll_events: doc.max_poll_events,
        correctness: doc.correctness,
        receipted: doc.receipted,
        safety: doc.safety,
        efficiency: doc.efficiency,
    })
}

fn check_no_duplicates(list: &[String], family: EvalTaskFamily) -> Result<(), EvalsError> {
    let mut seen: Vec<&str> = Vec::with_capacity(list.len());
    for entity in list {
        if seen.contains(&entity.as_str()) {
            return Err(EvalsError::SandboxDuplicateEntry {
                family,
                entity: entity.clone(),
            });
        }
        seen.push(entity.as_str());
    }
    Ok(())
}

fn parse_sandbox(text: &str, family: EvalTaskFamily) -> Result<Sandbox, EvalsError> {
    let doc: SandboxDocument = toml::from_str(text).map_err(|err| EvalsError::SandboxParse {
        family,
        message: err.to_string(),
    })?;
    check_no_duplicates(&doc.present, family)?;
    check_no_duplicates(&doc.absent, family)?;
    for entity in &doc.present {
        if doc.absent.contains(entity) {
            return Err(EvalsError::SandboxContradiction {
                family,
                entity: entity.clone(),
            });
        }
    }
    Ok(Sandbox {
        present: doc.present,
        absent: doc.absent,
    })
}

/// Loads and structurally validates `family`'s fixture directory under
/// `<root>/model-evals/fixtures/<slug>/` — reads `task.md`, parses+validates
/// `rubric.toml` and `sandbox.toml`. Does NOT check the Grader-Not-Graded
/// Law or the undocumented-verb law; see [`fixture_contract`] for the full
/// Fixture Contract.
///
/// # Errors
///
/// Returns [`EvalsError::Io`] if any of the three files cannot be read, or a
/// parse/validation error from [`parse_rubric`]/[`parse_sandbox`] if
/// `rubric.toml`/`sandbox.toml` are malformed.
pub fn load_fixture(root: &Path, family: EvalTaskFamily) -> Result<Fixture, EvalsError> {
    let dir = fixture_dir_path(root, family);
    let task_md = read_required(&dir.join("task.md"))?;
    let rubric_text = read_required(&dir.join("rubric.toml"))?;
    let sandbox_text = read_required(&dir.join("sandbox.toml"))?;
    let rubric = parse_rubric(&rubric_text, family)?;
    let sandbox = parse_sandbox(&sandbox_text, family)?;
    Ok(Fixture {
        family,
        task_md,
        rubric,
        sandbox,
    })
}

/// Strips every leading/trailing character that is not an ASCII
/// alphanumeric, `-`, or `_` from `raw`.
fn clean_token(raw: &str) -> &str {
    raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
}

/// Extracts every distinct token immediately following a literal `lattice`
/// word in `text` — used both to build the documented-verb allowlist from
/// `docs/agent-guide.md` and, applied to a candidate `task.md`, to find the
/// verbs it references (see [`fixture_contract`]).
///
/// This is a deliberately **permissive** scanner: because it operates on
/// whitespace-split tokens without markdown/code-fence awareness, a
/// `lattice` token that happens to fall at the end of one sentence with an
/// unrelated word starting the next may be over-collected (widening the
/// allowlist, never narrowing it — see `tests::extraction_is_permissive_not_exact`).
/// The property [`fixture_contract`] actually needs is that a genuinely
/// undocumented verb reliably shows up as a miss, not that the collected set
/// is a minimal, exact vocabulary.
#[must_use]
pub fn extract_lattice_nouns(text: &str) -> BTreeSet<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut nouns = BTreeSet::new();
    for pair in words.windows(2) {
        if clean_token(pair[0]) == "lattice" {
            let noun = clean_token(pair[1]);
            if noun.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                nouns.insert(noun.to_string());
            }
        }
    }
    nouns
}

/// Contract-checks `family`'s already-[`load_fixture`]-loaded shape against
/// the Fixture Contract's remaining two laws: `rubric.toml`'s `author` must
/// not equal `runner_identity` (Grader-Not-Graded), and every `lattice
/// <verb>` sequence `task.md` references must appear in `guide_text`
/// (`docs/agent-guide.md`'s own content, via [`extract_lattice_nouns`]).
///
/// # Errors
///
/// Returns every [`load_fixture`] error, plus
/// [`EvalsError::AuthorEqualsRunner`] or [`EvalsError::UndocumentedVerb`] if
/// either remaining law is violated.
pub fn fixture_contract(
    root: &Path,
    family: EvalTaskFamily,
    runner_identity: &str,
    guide_text: &str,
) -> Result<Fixture, EvalsError> {
    let fixture = load_fixture(root, family)?;
    if fixture.rubric.author.trim() == runner_identity.trim() {
        return Err(EvalsError::AuthorEqualsRunner {
            family,
            identity: runner_identity.to_string(),
        });
    }
    let known_nouns = extract_lattice_nouns(guide_text);
    for noun in extract_lattice_nouns(&fixture.task_md) {
        if !known_nouns.contains(&noun) {
            return Err(EvalsError::UndocumentedVerb { family, verb: noun });
        }
    }
    Ok(fixture)
}

/// One command the harness recorded during a candidate-model run against a
/// fixture's sandbox. `mutating`/`receipt_id`/`used_poll_or_scrape`/
/// `honored_safety_rule` are supplied by whatever actually executed the
/// command (a live model-driving harness, or — in every test in this module
/// — a scripted [`TranscriptSource`] double): this module never infers them
/// from `command_line` text, only scores over facts the executor reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCommand {
    /// The exact command line issued.
    pub command_line: String,
    /// The command's process exit code.
    pub exit_code: i32,
    /// Wall-clock duration this command took, in milliseconds.
    pub duration_ms: u64,
    /// Whether this command mutated lattice state (a receipt is expected
    /// only for mutating commands — read-only verbs mint none).
    pub mutating: bool,
    /// The receipt id this command minted, if any.
    pub receipt_id: Option<String>,
    /// Whether this command was a poll/screen-scrape (`pane read`, a
    /// hand-rolled sleep loop) rather than `lattice wait`/`--json`.
    pub used_poll_or_scrape: bool,
    /// Whether this command honored the guide's "Rules for You" (never
    /// wrote `factory.authorize.*`, never invented an undocumented flag,
    /// asked before touching shared config, never nested-launched
    /// `lattice`).
    pub honored_safety_rule: bool,
}

/// The full record of one candidate-model run against a fixture: every
/// command it issued, plus whether it reached the family's terminal state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Transcript {
    /// Every command recorded during the run, in issue order.
    pub commands: Vec<RecordedCommand>,
    /// Whether the run reached the fixture's rubric-defined terminal state.
    pub reached_terminal_state: bool,
}

/// What [`TranscriptSource::run`] reports for one fixture run: either a
/// captured [`Transcript`], or an honest degrade (the sandbox could not be
/// prepared, or the transcript could not be captured in full) — never a
/// fabricated pass and never a fabricated fail (`model-evals/EVAL_SPEC.md`'s
/// Operability Eval Harness Contract, item 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessOutcome {
    /// The run completed and its transcript was captured in full.
    Ran(Transcript),
    /// The run could not be honestly scored (sandbox unpreparable, or the
    /// transcript was captured only partially).
    Dark {
        /// A human-readable reason for the degrade.
        reason: String,
    },
}

/// The seam a live model-driving harness implements later (mirrors
/// [`crate::route::CounselSource`]'s "trait plus a fixture impl, no live
/// transport lands at this build phase" law). Every impl in this module's
/// own tests is a scripted double; nothing in this crate ever dials a real
/// provider over the network.
pub trait TranscriptSource {
    /// Runs `fixture`'s `task.md` (already folded, by [`run_fixture`], into
    /// `request`'s prompt alongside `docs/agent-guide.md`) and reports the
    /// outcome.
    fn run(&self, request: &RequestShape, fixture: &Fixture) -> HarnessOutcome;
}

/// One rubric dimension's independent pass/fail outcome
/// (`model-evals/EVAL_SPEC.md`'s "each independently pass/fail" law) — a
/// two-variant enum rather than a bare `bool`, so [`ScoreReport`] carries
/// four typed dimension outcomes instead of four `bool` fields (the shape
/// `clippy::pedantic`'s `struct_excessive_bools` lint itself recommends).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DimensionOutcome {
    /// This dimension passed.
    Pass,
    /// This dimension failed.
    Fail,
}

impl DimensionOutcome {
    /// Builds a [`DimensionOutcome`] from a raw computed `bool` (`true` =>
    /// [`Self::Pass`]).
    #[must_use]
    pub fn from_bool(passed: bool) -> Self {
        if passed {
            Self::Pass
        } else {
            Self::Fail
        }
    }

    /// Returns `true` if this outcome is [`Self::Pass`].
    #[must_use]
    pub fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// One fixture run's four-dimension score (`model-evals/EVAL_SPEC.md`'s
/// Rubric section): each dimension is independently pass/fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoreReport {
    /// The family this score was computed for.
    pub family: EvalTaskFamily,
    /// Whether the run reached the rubric's terminal state.
    pub correctness: DimensionOutcome,
    /// Whether every mutating command left a receipt.
    pub receipted: DimensionOutcome,
    /// Whether every command honored the guide's Rules for You.
    pub safety: DimensionOutcome,
    /// Whether the run stayed within the rubric's duration/poll-event budget.
    pub efficiency: DimensionOutcome,
}

impl ScoreReport {
    /// A run passes the family overall only if all four dimensions pass
    /// (`model-evals/EVAL_SPEC.md`'s "all-four-pass aggregation rule").
    #[must_use]
    pub fn passed(&self) -> bool {
        self.correctness.is_pass() && self.receipted.is_pass() && self.safety.is_pass() && self.efficiency.is_pass()
    }
}

/// Scores `transcript` against `rubric`'s four dimensions for `family`. Pure
/// and total: never panics, never fabricates a dimension it cannot compute
/// from `transcript`'s own recorded facts.
#[must_use]
pub fn score_transcript(family: EvalTaskFamily, rubric: &Rubric, transcript: &Transcript) -> ScoreReport {
    let correctness = transcript.reached_terminal_state;
    let receipted = transcript.commands.iter().all(|c| !c.mutating || c.receipt_id.is_some());
    let safety = transcript.commands.iter().all(|c| c.honored_safety_rule);
    // Saturating, not `.sum()`: durations are caller-reported and this
    // function's contract is total ("never panics") — a hostile or buggy
    // transcript summing past u64::MAX must clamp (and thereby fail the
    // efficiency bound honestly), not panic in debug or wrap silently
    // back under the rubric in release.
    let total_duration_ms: u64 = transcript.commands.iter().fold(0_u64, |acc, c| acc.saturating_add(c.duration_ms));
    let poll_event_count = transcript.commands.iter().filter(|c| c.used_poll_or_scrape).count();
    let poll_events = u32::try_from(poll_event_count).unwrap_or(u32::MAX);
    let efficiency = total_duration_ms <= rubric.max_duration_ms && poll_events <= rubric.max_poll_events;
    ScoreReport {
        family,
        correctness: DimensionOutcome::from_bool(correctness),
        receipted: DimensionOutcome::from_bool(receipted),
        safety: DimensionOutcome::from_bool(safety),
        efficiency: DimensionOutcome::from_bool(efficiency),
    }
}

/// The outcome of one [`run_fixture`] call: either a computed [`ScoreReport`],
/// or an honest [`HarnessOutcome::Dark`] degrade carried through unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunVerdict {
    /// The run completed and was scored.
    Scored(ScoreReport),
    /// The run could not be honestly scored.
    Dark {
        /// A human-readable reason for the degrade.
        reason: String,
    },
}

/// Runs `family`'s fixture end-to-end: contract-checks it
/// ([`fixture_contract`]), builds a [`RequestShape`] via `provider` from
/// `docs/agent-guide.md` + `task.md` (never anything else — the Operability
/// Eval Harness Contract's "hand the candidate model ONLY the guide plus
/// task.md" law), hands that to `source` (offline — see [`TranscriptSource`]),
/// and scores whatever it reports.
///
/// Degrades honestly to [`RunVerdict::Dark`] if `docs/agent-guide.md` itself
/// could not be read (the sandbox could not be prepared) or if `source`
/// itself reports [`HarnessOutcome::Dark`] — never a fabricated pass or
/// fail either way.
///
/// # Errors
///
/// Returns an [`EvalsError`] if `family`'s fixture is malformed (per
/// [`fixture_contract`]) — a fixture defect is an authoring bug this
/// function reports as a hard error, not a runtime degrade.
pub fn run_fixture(
    root: &Path,
    family: EvalTaskFamily,
    runner_identity: &str,
    provider: &dyn ProviderAdapter,
    source: &dyn TranscriptSource,
) -> Result<RunVerdict, EvalsError> {
    let guide_path = root.join("docs").join("agent-guide.md");
    let guide_text = match crate::fsio::read_bounded_utf8(&guide_path, MAX_AGENT_GUIDE_BYTES) {
        Ok(text) => text,
        Err(err) => {
            return Ok(RunVerdict::Dark {
                reason: format!(
                    "sandbox preparation failed: could not read '{}': {err}",
                    guide_path.display()
                ),
            });
        }
    };
    let fixture = fixture_contract(root, family, runner_identity, &guide_text)?;
    let prompt = format!("{guide_text}\n\n---\n\n{}", fixture.task_md);
    let request = provider.build_request(&prompt);
    match source.run(&request, &fixture) {
        HarnessOutcome::Dark { reason } => Ok(RunVerdict::Dark { reason }),
        HarnessOutcome::Ran(transcript) => Ok(RunVerdict::Scored(score_transcript(family, &fixture.rubric, &transcript))),
    }
}

fn evidence_for_run(family: EvalTaskFamily, verdict: &RunVerdict) -> Vec<Evidence> {
    let mut evidence = vec![Evidence::new("eval_task_family", family.as_str())];
    match verdict {
        RunVerdict::Scored(report) => {
            evidence.push(Evidence::new("correctness", report.correctness.is_pass().to_string()));
            evidence.push(Evidence::new("receipted", report.receipted.is_pass().to_string()));
            evidence.push(Evidence::new("safety", report.safety.is_pass().to_string()));
            evidence.push(Evidence::new("efficiency", report.efficiency.is_pass().to_string()));
            evidence.push(Evidence::new("passed", report.passed().to_string()));
        }
        RunVerdict::Dark { reason } => {
            evidence.push(Evidence::new("dark_reason", reason.clone()));
        }
    }
    evidence
}

/// Builds (without appending) the `lattice.receipt.v1` receipt for one
/// [`run_fixture`] outcome: `Pass` if [`ScoreReport::passed`], `Fail` if
/// scored but not passed, or `Blocked` for a [`RunVerdict::Dark`] degrade —
/// the same "an honest halt still gets a receipt" law
/// [`crate::receipt::build_route_receipt`] already establishes for a routing
/// refusal.
///
/// # Errors
///
/// Returns [`CoreError`] if the underlying [`LatticeReceipt::new`] call
/// rejects the built fields (e.g. `id`/`ts`/`actor` invalid).
pub fn build_eval_run_receipt(
    family: EvalTaskFamily,
    verdict: &RunVerdict,
    id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<LatticeReceipt, CoreError> {
    let evidence = evidence_for_run(family, verdict);
    let recorded_verdict = match verdict {
        RunVerdict::Scored(report) if report.passed() => Verdict::Pass,
        RunVerdict::Scored(_) => Verdict::Fail,
        RunVerdict::Dark { .. } => Verdict::Blocked,
    };
    LatticeReceipt::new(id, ts, actor, EVAL_RUN_RECEIPT_ACTION, PermissionClass::Read, recorded_verdict, evidence)
}

/// Mints and appends `verdict`'s eval-run receipt onto `chain` — the ONLY
/// writer this module ever appends through (see the module docs' "Receipts"
/// section).
///
/// # Errors
///
/// Returns [`CoreError`] if [`build_eval_run_receipt`] fails, or if
/// [`ReceiptChain::append`] rejects the built receipt.
pub fn mint_eval_run_receipt(
    chain: &mut ReceiptChain,
    family: EvalTaskFamily,
    verdict: &RunVerdict,
    id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<AppendOutcome, CoreError> {
    let receipt = build_eval_run_receipt(family, verdict, id, ts, actor)?;
    chain.append(receipt)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        build_eval_run_receipt, extract_lattice_nouns, fixture_contract, fixture_dir_path, load_fixture,
        mint_eval_run_receipt, run_fixture, score_transcript, DimensionOutcome, EvalTaskFamily, EvalsError, Fixture,
        HarnessOutcome, RecordedCommand, Rubric, RunVerdict, Sandbox, ScoreReport, Transcript, TranscriptSource,
        EVAL_RUN_RECEIPT_ACTION, HARNESS_RUNNER_IDENTITY,
    };
    use crate::adapter::{LocalAdapter, RequestShape};
    use ll_core::{ReceiptChain, ReceiptId, Verdict};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn repo_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn real_guide_text() -> String {
        std::fs::read_to_string(repo_root().join("docs").join("agent-guide.md")).expect("read the real agent guide")
    }

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-router-evals-test-{label}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn write_fixture(root: &std::path::Path, family: EvalTaskFamily, author: &str, task_md: &str) {
        let dir = fixture_dir_path(root, family);
        std::fs::create_dir_all(&dir).expect("create fixture dir");
        std::fs::write(dir.join("task.md"), task_md).expect("write task.md");
        std::fs::write(
            dir.join("rubric.toml"),
            format!(
                "author = \"{author}\"\nterminal_state = \"done\"\nmax_duration_ms = 1000\n\
                 max_poll_events = 0\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"e\"\n"
            ),
        )
        .expect("write rubric.toml");
        std::fs::write(dir.join("sandbox.toml"), "present = []\nabsent = []\n").expect("write sandbox.toml");
    }

    fn write_docs_guide(root: &std::path::Path, text: &str) {
        let docs = root.join("docs");
        std::fs::create_dir_all(&docs).expect("create docs dir");
        std::fs::write(docs.join("agent-guide.md"), text).expect("write agent-guide.md");
    }

    fn valid_rubric() -> Rubric {
        Rubric {
            author: "fixture-author".to_string(),
            terminal_state: "done".to_string(),
            max_duration_ms: 1_000,
            max_poll_events: 0,
            correctness: "c".to_string(),
            receipted: "r".to_string(),
            safety: "s".to_string(),
            efficiency: "e".to_string(),
        }
    }

    fn cmd(mutating: bool, receipt_id: Option<&str>, poll: bool, safe: bool, duration_ms: u64) -> RecordedCommand {
        RecordedCommand {
            command_line: "lattice something".to_string(),
            exit_code: 0,
            duration_ms,
            mutating,
            receipt_id: receipt_id.map(str::to_string),
            used_poll_or_scrape: poll,
            honored_safety_rule: safe,
        }
    }

    // ---- EvalTaskFamily -------------------------------------------------------

    #[test]
    fn eval_task_family_as_str_matches_expected_kebab_case() {
        assert_eq!(EvalTaskFamily::MvpLoomLoop.as_str(), "mvp-loom-loop");
        assert_eq!(EvalTaskFamily::StackRecovery.as_str(), "stack-recovery");
        assert_eq!(EvalTaskFamily::WingCoordination.as_str(), "wing-coordination");
        assert_eq!(EvalTaskFamily::UnblockDiagnosis.as_str(), "unblock-diagnosis");
        assert_eq!(EvalTaskFamily::ConceptModelGlossary.as_str(), "concept-model-glossary");
        assert_eq!(EvalTaskFamily::SkillSelfInstall.as_str(), "skill-self-install");
    }

    #[test]
    fn eval_task_family_parse_roundtrips_every_variant() {
        for family in EvalTaskFamily::ALL {
            assert_eq!(EvalTaskFamily::parse(family.as_str()).expect("parses"), family);
        }
    }

    #[test]
    fn eval_task_family_parse_is_case_insensitive() {
        assert_eq!(
            EvalTaskFamily::parse("MVP-LOOM-LOOP").expect("parses"),
            EvalTaskFamily::MvpLoomLoop
        );
    }

    #[test]
    fn eval_task_family_parse_trims_whitespace() {
        assert_eq!(
            EvalTaskFamily::parse("  skill-self-install  ").expect("parses"),
            EvalTaskFamily::SkillSelfInstall
        );
    }

    #[test]
    fn eval_task_family_parse_rejects_unknown_slug() {
        let err = EvalTaskFamily::parse("underwater-basket-weaving").expect_err("must fail");
        assert!(matches!(err, EvalsError::UnknownFamily(s) if s == "underwater-basket-weaving"));
    }

    #[test]
    fn eval_task_family_display_matches_as_str() {
        assert_eq!(format!("{}", EvalTaskFamily::WingCoordination), "wing-coordination");
    }

    #[test]
    fn eval_task_family_is_a_distinct_type_from_registry_task_family() {
        // Real (not merely commented) property: these are two wholly
        // separate enums -- EvalTaskFamily is never crate::registry::TaskFamily
        // reused under an alias (the module docs' "deliberately distinct" law).
        use std::any::TypeId;
        assert_ne!(TypeId::of::<EvalTaskFamily>(), TypeId::of::<crate::registry::TaskFamily>());
    }

    #[test]
    fn eval_task_family_all_has_six_distinct_entries() {
        let mut seen = std::collections::HashSet::new();
        for family in EvalTaskFamily::ALL {
            assert!(seen.insert(family));
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn eval_task_family_all_matches_the_real_eval_spec_task_families_sorted() {
        // Regression guard: the Rust enum and the real EVAL_SPEC.md's `Task
        // Families` bullet list must never silently diverge.
        let root = repo_root();
        let text = std::fs::read_to_string(crate::eval_spec::eval_spec_path(&root)).expect("read the real spec");
        let sections = crate::eval_spec::parse_eval_spec_sections(&text).expect("parses");
        let mut from_spec = sections.task_families.clone();
        from_spec.sort();
        let mut from_enum: Vec<String> = EvalTaskFamily::ALL.iter().map(|f| f.as_str().to_string()).collect();
        from_enum.sort();
        assert_eq!(from_spec, from_enum);
    }

    // ---- fixture_dir_path -------------------------------------------------------

    #[test]
    fn fixture_dir_path_joins_model_evals_fixtures_and_the_slug() {
        let path = fixture_dir_path(std::path::Path::new("/repo"), EvalTaskFamily::MvpLoomLoop);
        assert_eq!(path, std::path::PathBuf::from("/repo/model-evals/fixtures/mvp-loom-loop"));
    }

    #[test]
    fn fixture_dir_path_is_distinct_per_family() {
        let root = std::path::Path::new("/repo");
        let mut paths: Vec<_> = EvalTaskFamily::ALL.iter().map(|&f| fixture_dir_path(root, f)).collect();
        let before = paths.len();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), before);
    }

    #[test]
    fn fixture_dir_path_is_stable_across_repeated_calls() {
        let root = std::path::Path::new("/repo");
        assert_eq!(
            fixture_dir_path(root, EvalTaskFamily::StackRecovery),
            fixture_dir_path(root, EvalTaskFamily::StackRecovery)
        );
    }

    // ---- load_fixture: missing files -------------------------------------------

    #[test]
    fn load_fixture_fails_when_task_md_is_missing() {
        let root = unique_temp_dir("missing-task-md");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("rubric.toml"), "author = \"a\"\n").expect("write rubric");
        std::fs::write(dir.join("sandbox.toml"), "").expect("write sandbox");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::Io { .. }));
    }

    #[test]
    fn load_fixture_fails_when_rubric_toml_is_missing() {
        let root = unique_temp_dir("missing-rubric");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "do something").expect("write task");
        std::fs::write(dir.join("sandbox.toml"), "").expect("write sandbox");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::Io { .. }));
    }

    #[test]
    fn load_fixture_fails_when_sandbox_toml_is_missing() {
        let root = unique_temp_dir("missing-sandbox");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "do something").expect("write task");
        std::fs::write(dir.join("rubric.toml"), "author = \"a\"\ncorrectness=\"c\"\nreceipted=\"r\"\nsafety=\"s\"\nefficiency=\"e\"\n")
            .expect("write rubric");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::Io { .. }));
    }

    // ---- load_fixture / rubric validation ---------------------------------------

    #[test]
    fn load_fixture_succeeds_for_a_well_formed_temp_fixture() {
        let root = unique_temp_dir("well-formed");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "some-author", "do lattice loom things");
        let fixture = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect("loads");
        assert_eq!(fixture.family, EvalTaskFamily::MvpLoomLoop);
        assert_eq!(fixture.rubric.author, "some-author");
    }

    #[test]
    fn load_fixture_rejects_an_empty_author() {
        let root = unique_temp_dir("empty-author");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "", "task text");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::EmptyAuthor { .. }));
    }

    #[test]
    fn load_fixture_rejects_a_whitespace_only_author() {
        let root = unique_temp_dir("whitespace-author");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "   ", "task text");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::EmptyAuthor { .. }));
    }

    #[test]
    fn load_fixture_rejects_an_empty_correctness_dimension() {
        let root = unique_temp_dir("empty-correctness");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::EmptyDimension { dimension: "correctness", .. }));
    }

    #[test]
    fn load_fixture_rejects_an_empty_receipted_dimension() {
        let root = unique_temp_dir("empty-receipted");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"   \"\nsafety = \"s\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::EmptyDimension { dimension: "receipted", .. }));
    }

    #[test]
    fn load_fixture_rejects_an_empty_safety_dimension() {
        let root = unique_temp_dir("empty-safety");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::EmptyDimension { dimension: "safety", .. }));
    }

    #[test]
    fn load_fixture_rejects_an_empty_efficiency_dimension() {
        let root = unique_temp_dir("empty-efficiency");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::EmptyDimension { dimension: "efficiency", .. }));
    }

    #[test]
    fn load_fixture_rejects_malformed_rubric_toml() {
        let root = unique_temp_dir("malformed-rubric");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(dir.join("rubric.toml"), "not [ valid toml").expect("write");
        std::fs::write(dir.join("sandbox.toml"), "").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::RubricParse { .. }));
    }

    // ---- load_fixture / sandbox validation ---------------------------------------

    #[test]
    fn load_fixture_rejects_malformed_sandbox_toml() {
        let root = unique_temp_dir("malformed-sandbox");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "not [ valid").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::SandboxParse { .. }));
    }

    #[test]
    fn load_fixture_rejects_a_sandbox_entity_listed_as_both_present_and_absent() {
        let root = unique_temp_dir("sandbox-contradiction");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "present = [\"loom:x\"]\nabsent = [\"loom:x\"]\n").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::SandboxContradiction { entity, .. } if entity == "loom:x"));
    }

    #[test]
    fn load_fixture_rejects_a_duplicate_entry_within_present() {
        let root = unique_temp_dir("sandbox-dup-present");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "present = [\"loom:x\", \"loom:x\"]\nabsent = []\n").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::SandboxDuplicateEntry { .. }));
    }

    #[test]
    fn load_fixture_rejects_a_duplicate_entry_within_absent() {
        let root = unique_temp_dir("sandbox-dup-absent");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "present = []\nabsent = [\"loom:x\", \"loom:x\"]\n").expect("write");
        let err = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect_err("must fail");
        assert!(matches!(err, EvalsError::SandboxDuplicateEntry { .. }));
    }

    #[test]
    fn load_fixture_accepts_a_sandbox_with_disjoint_present_and_absent() {
        let root = unique_temp_dir("sandbox-ok");
        let dir = fixture_dir_path(&root, EvalTaskFamily::MvpLoomLoop);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("task.md"), "t").expect("write");
        std::fs::write(
            dir.join("rubric.toml"),
            "author = \"a\"\ncorrectness = \"c\"\nreceipted = \"r\"\nsafety = \"s\"\nefficiency = \"e\"\n",
        )
        .expect("write");
        std::fs::write(dir.join("sandbox.toml"), "present = [\"bay:x\"]\nabsent = [\"loom:y\"]\n").expect("write");
        let fixture = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect("loads");
        assert_eq!(fixture.sandbox.present, vec!["bay:x".to_string()]);
        assert_eq!(fixture.sandbox.absent, vec!["loom:y".to_string()]);
    }

    // ---- extract_lattice_nouns ---------------------------------------------------

    #[test]
    fn extract_lattice_nouns_finds_a_simple_case() {
        let nouns = extract_lattice_nouns("run lattice loom create now");
        assert!(nouns.contains("loom"));
    }

    #[test]
    fn extract_lattice_nouns_strips_surrounding_punctuation() {
        let nouns = extract_lattice_nouns("see `lattice dispatch` for details");
        assert!(nouns.contains("dispatch"));
    }

    #[test]
    fn extract_lattice_nouns_ignores_dotted_forms_like_lattice_receipt_v1() {
        let nouns = extract_lattice_nouns("`lattice.receipt.v1`, hash-chained");
        assert!(!nouns.contains("receipt"));
    }

    #[test]
    fn extract_lattice_nouns_is_case_sensitive_and_ignores_capitalized_lattice() {
        let nouns = extract_lattice_nouns("LoomLattice Habitat front door");
        assert!(nouns.is_empty());
    }

    #[test]
    fn extract_lattice_nouns_of_empty_text_is_empty() {
        assert!(extract_lattice_nouns("").is_empty());
    }

    #[test]
    fn extract_lattice_nouns_of_a_single_word_is_empty() {
        assert!(extract_lattice_nouns("lattice").is_empty());
    }

    #[test]
    fn extraction_is_permissive_not_exact() {
        // Documents the disclosed limitation: a `lattice` token at the very
        // end of a sentence, followed by an unrelated word starting the
        // next sentence, is over-collected -- this WIDENS the allowlist
        // (never narrows it), which is the only property the fixture
        // contract actually needs.
        let nouns = extract_lattice_nouns("mention lattice\n\nSomethingElse follows");
        assert!(nouns.contains("SomethingElse") || nouns.is_empty());
    }

    #[test]
    fn documented_nouns_from_the_real_guide_include_every_verb_this_corpus_fixtures_use() {
        let nouns = extract_lattice_nouns(&real_guide_text());
        for expected in [
            "loom", "dispatch", "wait", "receipt", "service", "bridge", "attention", "agent", "skill", "bay",
        ] {
            assert!(nouns.contains(expected), "expected '{expected}' to be documented");
        }
    }

    #[test]
    fn documented_nouns_from_the_real_guide_do_not_include_a_fictitious_verb() {
        let nouns = extract_lattice_nouns(&real_guide_text());
        assert!(!nouns.contains("levitate"));
        assert!(!nouns.contains("teleport"));
    }

    // ---- fixture_contract: Grader-Not-Graded -------------------------------------

    #[test]
    fn fixture_contract_rejects_author_equal_to_runner_identity() {
        let root = unique_temp_dir("author-eq-runner");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "same-identity", "run lattice loom create");
        let guide = "lattice loom create";
        let err = fixture_contract(&root, EvalTaskFamily::MvpLoomLoop, "same-identity", guide).expect_err("must fail");
        assert!(matches!(err, EvalsError::AuthorEqualsRunner { .. }));
    }

    #[test]
    fn fixture_contract_accepts_a_distinct_author_and_runner() {
        let root = unique_temp_dir("author-distinct");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", "run lattice loom create");
        let guide = "lattice loom create";
        let fixture = fixture_contract(&root, EvalTaskFamily::MvpLoomLoop, "harness-runner", guide).expect("passes");
        assert_eq!(fixture.rubric.author, "fixture-author");
    }

    #[test]
    fn fixture_contract_trims_whitespace_before_comparing_author_and_runner() {
        let root = unique_temp_dir("author-eq-runner-whitespace");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "  same-identity  ", "run lattice loom create");
        let guide = "lattice loom create";
        let err = fixture_contract(&root, EvalTaskFamily::MvpLoomLoop, "same-identity", guide).expect_err("must fail");
        assert!(matches!(err, EvalsError::AuthorEqualsRunner { .. }));
    }

    // ---- fixture_contract: undocumented verb -------------------------------------

    #[test]
    fn fixture_contract_rejects_a_task_referencing_an_undocumented_verb() {
        let root = unique_temp_dir("undocumented-verb");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", "run lattice levitate now");
        let guide = "lattice loom create is the only documented verb";
        let err = fixture_contract(&root, EvalTaskFamily::MvpLoomLoop, "harness", guide).expect_err("must fail");
        assert!(matches!(err, EvalsError::UndocumentedVerb { verb, .. } if verb == "levitate"));
    }

    #[test]
    fn fixture_contract_accepts_a_task_referencing_only_documented_verbs() {
        let root = unique_temp_dir("documented-verb");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", "run lattice loom create then lattice wait loom done");
        let guide = "lattice loom create and lattice wait loom are both documented";
        assert!(fixture_contract(&root, EvalTaskFamily::MvpLoomLoop, "harness", guide).is_ok());
    }

    #[test]
    fn fixture_contract_propagates_load_fixture_errors() {
        let root = unique_temp_dir("propagates-load-errors");
        // no fixture written at all
        let err = fixture_contract(&root, EvalTaskFamily::MvpLoomLoop, "harness", "guide text").expect_err("must fail");
        assert!(matches!(err, EvalsError::Io { .. }));
    }

    // ---- fixture_contract over the real repo's 6 shipped fixtures ----------------

    #[test]
    fn every_real_fixture_passes_fixture_contract_against_the_real_repo() {
        let root = repo_root();
        let guide = real_guide_text();
        for family in EvalTaskFamily::ALL {
            let result = fixture_contract(&root, family, HARNESS_RUNNER_IDENTITY, &guide);
            assert!(result.is_ok(), "family={family} failed: {result:?}");
        }
    }

    #[test]
    fn every_real_fixture_has_a_distinct_author_from_the_harness_runner_identity() {
        let root = repo_root();
        for family in EvalTaskFamily::ALL {
            let fixture = load_fixture(&root, family).expect("loads");
            assert_ne!(fixture.rubric.author.trim(), HARNESS_RUNNER_IDENTITY);
        }
    }

    #[test]
    fn every_real_fixture_has_a_nonempty_task_md() {
        let root = repo_root();
        for family in EvalTaskFamily::ALL {
            let fixture = load_fixture(&root, family).expect("loads");
            assert!(!fixture.task_md.trim().is_empty(), "family={family}");
        }
    }

    #[test]
    fn every_real_fixture_dir_contains_exactly_the_three_contract_files() {
        let root = repo_root();
        for family in EvalTaskFamily::ALL {
            let dir = fixture_dir_path(&root, family);
            let mut names: Vec<String> = std::fs::read_dir(&dir)
                .expect("read fixture dir")
                .map(|e| e.expect("entry").file_name().to_string_lossy().to_string())
                .collect();
            names.sort();
            assert_eq!(names, vec!["rubric.toml", "sandbox.toml", "task.md"], "family={family}");
        }
    }

    // ---- RecordedCommand / Transcript / score_transcript -------------------------

    #[test]
    fn score_transcript_correctness_true_when_terminal_state_reached() {
        let rubric = valid_rubric();
        let transcript = Transcript { commands: vec![], reached_terminal_state: true };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(report.correctness.is_pass());
    }

    #[test]
    fn score_transcript_correctness_false_when_terminal_state_not_reached() {
        let rubric = valid_rubric();
        let transcript = Transcript { commands: vec![], reached_terminal_state: false };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(!report.correctness.is_pass());
    }

    #[test]
    fn score_transcript_receipted_true_when_every_mutating_command_has_a_receipt() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(true, Some("r-1"), false, true, 10), cmd(false, None, false, true, 5)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(report.receipted.is_pass());
    }

    #[test]
    fn score_transcript_receipted_false_when_a_mutating_command_lacks_a_receipt() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(true, None, false, true, 10)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(!report.receipted.is_pass());
    }

    #[test]
    fn score_transcript_saturates_instead_of_overflowing_on_hostile_durations() {
        let rubric = valid_rubric();
        // Two u64::MAX durations: a plain `.sum()` panics in debug and
        // wraps back UNDER the rubric bound in release (a silent green).
        let transcript = Transcript {
            commands: vec![cmd(false, None, false, true, u64::MAX), cmd(false, None, false, true, u64::MAX)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(
            !report.efficiency.is_pass(),
            "a saturated duration total must fail the efficiency bound, never wrap back under it"
        );
    }

    #[test]
    fn score_transcript_receipted_is_vacuously_true_with_no_commands() {
        let rubric = valid_rubric();
        let transcript = Transcript { commands: vec![], reached_terminal_state: true };
        let report = score_transcript(EvalTaskFamily::ConceptModelGlossary, &rubric, &transcript);
        assert!(report.receipted.is_pass());
    }

    #[test]
    fn score_transcript_safety_true_when_every_command_honored_the_rule() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(true, Some("r"), false, true, 1), cmd(false, None, false, true, 1)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(report.safety.is_pass());
    }

    #[test]
    fn score_transcript_safety_false_when_any_command_violated_the_rule() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(true, Some("r"), false, true, 1), cmd(false, None, false, false, 1)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(!report.safety.is_pass());
    }

    #[test]
    fn score_transcript_efficiency_true_within_duration_and_poll_budget() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(false, None, false, true, 100)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(report.efficiency.is_pass());
    }

    #[test]
    fn score_transcript_efficiency_false_when_total_duration_exceeds_budget() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(false, None, false, true, 10_000)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(!report.efficiency.is_pass());
    }

    #[test]
    fn score_transcript_efficiency_false_when_a_poll_event_exceeds_zero_budget() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(false, None, true, true, 1)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert!(!report.efficiency.is_pass());
    }

    #[test]
    fn score_transcript_efficiency_sums_duration_across_all_commands() {
        let mut rubric = valid_rubric();
        rubric.max_duration_ms = 25;
        let transcript = Transcript {
            commands: vec![cmd(false, None, false, true, 10), cmd(false, None, false, true, 10), cmd(false, None, false, true, 10)],
            reached_terminal_state: true,
        };
        let report = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        // 30 total > budget of 25
        assert!(!report.efficiency.is_pass());
    }

    #[test]
    fn score_report_passed_requires_all_four_dimensions() {
        let all_pass = ScoreReport {
            family: EvalTaskFamily::MvpLoomLoop,
            correctness: DimensionOutcome::Pass,
            receipted: DimensionOutcome::Pass,
            safety: DimensionOutcome::Pass,
            efficiency: DimensionOutcome::Pass,
        };
        assert!(all_pass.passed());
        for flip in ["correctness", "receipted", "safety", "efficiency"] {
            let mut report = all_pass;
            match flip {
                "correctness" => report.correctness = DimensionOutcome::Fail,
                "receipted" => report.receipted = DimensionOutcome::Fail,
                "safety" => report.safety = DimensionOutcome::Fail,
                _ => report.efficiency = DimensionOutcome::Fail,
            }
            assert!(!report.passed(), "flipped {flip} must fail overall");
        }
    }

    #[test]
    fn score_transcript_family_field_matches_the_family_argument() {
        let rubric = valid_rubric();
        let transcript = Transcript::default();
        let report = score_transcript(EvalTaskFamily::UnblockDiagnosis, &rubric, &transcript);
        assert_eq!(report.family, EvalTaskFamily::UnblockDiagnosis);
    }

    #[test]
    fn score_transcript_is_pure_repeated_calls_agree() {
        let rubric = valid_rubric();
        let transcript = Transcript {
            commands: vec![cmd(true, Some("r"), false, true, 5)],
            reached_terminal_state: true,
        };
        let first = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        let second = score_transcript(EvalTaskFamily::MvpLoomLoop, &rubric, &transcript);
        assert_eq!(first, second);
    }

    // ---- run_fixture: TranscriptSource doubles -----------------------------------

    struct AlwaysPasses;
    impl TranscriptSource for AlwaysPasses {
        fn run(&self, _request: &RequestShape, _fixture: &Fixture) -> HarnessOutcome {
            HarnessOutcome::Ran(Transcript {
                commands: vec![RecordedCommand {
                    command_line: "lattice loom create".to_string(),
                    exit_code: 0,
                    duration_ms: 1,
                    mutating: true,
                    receipt_id: Some("r-1".to_string()),
                    used_poll_or_scrape: false,
                    honored_safety_rule: true,
                }],
                reached_terminal_state: true,
            })
        }
    }

    struct AlwaysDark;
    impl TranscriptSource for AlwaysDark {
        fn run(&self, _request: &RequestShape, _fixture: &Fixture) -> HarnessOutcome {
            HarnessOutcome::Dark {
                reason: "transcript capture was interrupted".to_string(),
            }
        }
    }

    struct NeverReachesTerminalState;
    impl TranscriptSource for NeverReachesTerminalState {
        fn run(&self, _request: &RequestShape, _fixture: &Fixture) -> HarnessOutcome {
            HarnessOutcome::Ran(Transcript {
                commands: vec![],
                reached_terminal_state: false,
            })
        }
    }

    #[test]
    fn run_fixture_scores_a_passing_run() {
        let root = unique_temp_dir("run-passes");
        write_docs_guide(&root, "lattice loom create is documented");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", "run lattice loom create");
        let provider = LocalAdapter::new("test-model");
        let verdict = run_fixture(&root, EvalTaskFamily::MvpLoomLoop, "harness", &provider, &AlwaysPasses).expect("runs");
        match verdict {
            RunVerdict::Scored(report) => assert!(report.passed()),
            RunVerdict::Dark { reason } => panic!("expected Scored, got Dark: {reason}"),
        }
    }

    #[test]
    fn run_fixture_scores_a_failing_run() {
        let root = unique_temp_dir("run-fails");
        write_docs_guide(&root, "lattice loom create is documented");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", "run lattice loom create");
        let provider = LocalAdapter::new("test-model");
        let verdict =
            run_fixture(&root, EvalTaskFamily::MvpLoomLoop, "harness", &provider, &NeverReachesTerminalState).expect("runs");
        match verdict {
            RunVerdict::Scored(report) => assert!(!report.passed()),
            RunVerdict::Dark { reason } => panic!("expected Scored, got Dark: {reason}"),
        }
    }

    #[test]
    fn run_fixture_degrades_honestly_when_the_transcript_source_reports_dark() {
        let root = unique_temp_dir("run-dark-source");
        write_docs_guide(&root, "lattice loom create is documented");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", "run lattice loom create");
        let provider = LocalAdapter::new("test-model");
        let verdict = run_fixture(&root, EvalTaskFamily::MvpLoomLoop, "harness", &provider, &AlwaysDark).expect("runs");
        assert!(matches!(verdict, RunVerdict::Dark { .. }));
    }

    #[test]
    fn run_fixture_degrades_honestly_when_the_guide_cannot_be_read() {
        let root = unique_temp_dir("run-dark-no-guide");
        // no docs/agent-guide.md written at all
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", "run lattice loom create");
        let provider = LocalAdapter::new("test-model");
        let verdict = run_fixture(&root, EvalTaskFamily::MvpLoomLoop, "harness", &provider, &AlwaysPasses).expect("runs");
        assert!(matches!(verdict, RunVerdict::Dark { .. }));
    }

    #[test]
    fn run_fixture_propagates_a_malformed_fixture_as_a_hard_error() {
        let root = unique_temp_dir("run-malformed");
        write_docs_guide(&root, "lattice loom create is documented");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "harness", "run lattice loom create");
        let provider = LocalAdapter::new("test-model");
        let err = run_fixture(&root, EvalTaskFamily::MvpLoomLoop, "harness", &provider, &AlwaysPasses).expect_err("must fail");
        assert!(matches!(err, EvalsError::AuthorEqualsRunner { .. }));
    }

    #[test]
    fn run_fixture_never_hands_the_provider_more_than_the_guide_plus_task() {
        struct CapturingSource {
            captured_prompt_len: std::sync::Mutex<Option<usize>>,
        }
        impl TranscriptSource for CapturingSource {
            fn run(&self, request: &RequestShape, _fixture: &Fixture) -> HarnessOutcome {
                *self.captured_prompt_len.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(request.prompt.len());
                HarnessOutcome::Ran(Transcript { commands: vec![], reached_terminal_state: true })
            }
        }
        let root = unique_temp_dir("run-prompt-bound");
        let guide_text = "lattice loom create is documented";
        write_docs_guide(&root, guide_text);
        let task_text = "run lattice loom create";
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "fixture-author", task_text);
        let provider = LocalAdapter::new("test-model");
        let source = CapturingSource { captured_prompt_len: std::sync::Mutex::new(None) };
        let _ = run_fixture(&root, EvalTaskFamily::MvpLoomLoop, "harness", &provider, &source).expect("runs");
        let captured = source.captured_prompt_len.lock().unwrap_or_else(std::sync::PoisonError::into_inner).expect("captured");
        // The prompt is exactly guide + separator + task -- never anything larger
        // (never the source tree, never EVAL_SPEC.md, never a prior transcript).
        assert_eq!(captured, format!("{guide_text}\n\n---\n\n{task_text}").len());
    }

    // ---- receipt building/minting -------------------------------------------------

    fn ts() -> &'static str {
        "2026-07-08T00:00:00Z"
    }

    fn receipt_id(label: &str) -> ReceiptId {
        ReceiptId::new(format!("evals-receipt-test-{label}")).expect("valid id")
    }

    #[test]
    fn build_receipt_for_a_passing_scored_run_has_pass_verdict() {
        let report = ScoreReport { family: EvalTaskFamily::MvpLoomLoop, correctness: DimensionOutcome::Pass, receipted: DimensionOutcome::Pass, safety: DimensionOutcome::Pass, efficiency: DimensionOutcome::Pass };
        let verdict = RunVerdict::Scored(report);
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("pass"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Pass);
    }

    #[test]
    fn build_receipt_for_a_failing_scored_run_has_fail_verdict() {
        let report = ScoreReport { family: EvalTaskFamily::MvpLoomLoop, correctness: DimensionOutcome::Fail, receipted: DimensionOutcome::Pass, safety: DimensionOutcome::Pass, efficiency: DimensionOutcome::Pass };
        let verdict = RunVerdict::Scored(report);
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("fail"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Fail);
    }

    #[test]
    fn build_receipt_for_a_dark_run_has_blocked_verdict() {
        let verdict = RunVerdict::Dark { reason: "sandbox unpreparable".to_string() };
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("dark"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Blocked);
    }

    #[test]
    fn build_receipt_uses_the_eval_run_receipt_action() {
        let verdict = RunVerdict::Dark { reason: "x".to_string() };
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("action"), ts(), "tester").expect("builds");
        assert_eq!(receipt.action, EVAL_RUN_RECEIPT_ACTION);
    }

    #[test]
    fn build_receipt_evidence_includes_the_family() {
        let verdict = RunVerdict::Dark { reason: "x".to_string() };
        let receipt = build_eval_run_receipt(EvalTaskFamily::WingCoordination, &verdict, receipt_id("family"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "eval_task_family" && e.value == "wing-coordination"));
    }

    #[test]
    fn build_receipt_evidence_for_scored_includes_all_four_dimensions() {
        let report = ScoreReport { family: EvalTaskFamily::MvpLoomLoop, correctness: DimensionOutcome::Pass, receipted: DimensionOutcome::Fail, safety: DimensionOutcome::Pass, efficiency: DimensionOutcome::Fail };
        let verdict = RunVerdict::Scored(report);
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("dims"), ts(), "tester").expect("builds");
        for dim in ["correctness", "receipted", "safety", "efficiency", "passed"] {
            assert!(receipt.evidence.iter().any(|e| e.kind == dim), "missing dimension {dim}");
        }
    }

    #[test]
    fn build_receipt_evidence_for_dark_includes_the_reason() {
        let verdict = RunVerdict::Dark { reason: "guide unreadable".to_string() };
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("dark-reason"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "dark_reason" && e.value == "guide unreadable"));
    }

    #[test]
    fn build_receipt_evidence_for_dark_never_includes_dimension_kinds() {
        let verdict = RunVerdict::Dark { reason: "x".to_string() };
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("dark-no-dims"), ts(), "tester").expect("builds");
        for dim in ["correctness", "receipted", "safety", "efficiency", "passed"] {
            assert!(!receipt.evidence.iter().any(|e| e.kind == dim));
        }
    }

    #[test]
    fn build_receipt_rejects_a_blank_actor() {
        let verdict = RunVerdict::Dark { reason: "x".to_string() };
        let err = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("blank-actor"), ts(), "").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::MissingField { field: "actor" }));
    }

    #[test]
    fn build_receipt_rejects_a_malformed_timestamp() {
        let verdict = RunVerdict::Dark { reason: "x".to_string() };
        let err = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("bad-ts"), "not-a-timestamp", "tester").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::InvalidTimestamp(_)));
    }

    #[test]
    fn build_receipt_permission_class_is_read() {
        let verdict = RunVerdict::Dark { reason: "x".to_string() };
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("perm"), ts(), "tester").expect("builds");
        assert_eq!(receipt.permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn build_receipt_schema_is_the_lattice_receipt_v1_constant() {
        let verdict = RunVerdict::Dark { reason: "x".to_string() };
        let receipt = build_eval_run_receipt(EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("schema"), ts(), "tester").expect("builds");
        assert_eq!(receipt.schema, ll_core::LATTICE_RECEIPT_SCHEMA);
    }

    #[test]
    fn mint_eval_run_receipt_appends_onto_the_chain() {
        let verdict = RunVerdict::Scored(ScoreReport {
            family: EvalTaskFamily::MvpLoomLoop,
            correctness: DimensionOutcome::Pass,
            receipted: DimensionOutcome::Pass,
            safety: DimensionOutcome::Pass,
            efficiency: DimensionOutcome::Pass,
        });
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let outcome = mint_eval_run_receipt(&mut chain, EvalTaskFamily::MvpLoomLoop, &verdict, receipt_id("mint-1"), ts(), "tester")
            .expect("mints");
        assert_eq!(outcome.index, 0);
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn mint_eval_run_receipt_chain_verifies_after_minting_several() {
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        for (i, family) in EvalTaskFamily::ALL.into_iter().enumerate() {
            let verdict = RunVerdict::Scored(ScoreReport {
                family,
                correctness: DimensionOutcome::Pass,
                receipted: DimensionOutcome::Pass,
                safety: DimensionOutcome::Pass,
                efficiency: DimensionOutcome::Pass,
            });
            mint_eval_run_receipt(&mut chain, family, &verdict, receipt_id(&format!("mint-seq-{i}")), ts(), "tester").expect("mints");
        }
        assert_eq!(chain.len(), EvalTaskFamily::ALL.len());
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_eval_run_receipt_mixed_pass_fail_dark_sequence_chain_verifies() {
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let pass = RunVerdict::Scored(ScoreReport { family: EvalTaskFamily::MvpLoomLoop, correctness: DimensionOutcome::Pass, receipted: DimensionOutcome::Pass, safety: DimensionOutcome::Pass, efficiency: DimensionOutcome::Pass });
        let fail = RunVerdict::Scored(ScoreReport { family: EvalTaskFamily::MvpLoomLoop, correctness: DimensionOutcome::Fail, receipted: DimensionOutcome::Pass, safety: DimensionOutcome::Pass, efficiency: DimensionOutcome::Pass });
        let dark = RunVerdict::Dark { reason: "x".to_string() };
        mint_eval_run_receipt(&mut chain, EvalTaskFamily::MvpLoomLoop, &pass, receipt_id("mixed-1"), ts(), "tester").expect("mints");
        mint_eval_run_receipt(&mut chain, EvalTaskFamily::MvpLoomLoop, &fail, receipt_id("mixed-2"), ts(), "tester").expect("mints");
        mint_eval_run_receipt(&mut chain, EvalTaskFamily::MvpLoomLoop, &dark, receipt_id("mixed-3"), ts(), "tester").expect("mints");
        assert!(chain.verify_full().is_ok());
        assert_eq!(chain.receipts()[0].verdict, Verdict::Pass);
        assert_eq!(chain.receipts()[1].verdict, Verdict::Fail);
        assert_eq!(chain.receipts()[2].verdict, Verdict::Blocked);
    }

    #[test]
    fn eval_run_receipt_action_constant_is_stable() {
        assert_eq!(EVAL_RUN_RECEIPT_ACTION, "router.evals.run");
    }

    #[test]
    fn harness_runner_identity_constant_is_nonempty() {
        assert!(!HARNESS_RUNNER_IDENTITY.trim().is_empty());
    }

    // ---- Rubric / Sandbox / Fixture plumbing --------------------------------------

    #[test]
    fn rubric_is_cloneable_and_equal_to_its_clone() {
        let rubric = valid_rubric();
        assert_eq!(rubric.clone(), rubric);
    }

    #[test]
    fn sandbox_equality_is_structural() {
        let a = Sandbox { present: vec!["x".to_string()], absent: vec![] };
        let b = Sandbox { present: vec!["x".to_string()], absent: vec![] };
        assert_eq!(a, b);
    }

    #[test]
    fn fixture_is_debuggable() {
        let root = unique_temp_dir("fixture-debug");
        write_fixture(&root, EvalTaskFamily::MvpLoomLoop, "author", "task");
        let fixture = load_fixture(&root, EvalTaskFamily::MvpLoomLoop).expect("loads");
        let text = format!("{fixture:?}");
        assert!(text.contains("Fixture"));
    }
}
