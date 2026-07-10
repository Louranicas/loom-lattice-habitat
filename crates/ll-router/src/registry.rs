//! `ll-router::registry` — T7.2 (`PLAN_loomlattice-habitat_20260705.md`
//! T7.2, `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2 P7-1): the model
//! registry — model → task-family → capability floor (top-20% ±10% band,
//! benchmark timestamp) — plus the TIERWRIGHT counsel bridge this crate's
//! registry consults.
//!
//! # Staleness-aware by construction
//!
//! Every [`ModelEntry`] carries a `benchmark_ts`: a `lattice.receipt.v1`-valid
//! RFC 3339 timestamp recording when its capability scores were last
//! measured. [`ModelEntry::new`] rejects a blank or malformed timestamp
//! outright — an entry with no verifiable benchmark provenance cannot be
//! constructed at all, so "staleness-aware" is a type invariant, not a
//! convention a caller could forget to check.
//!
//! # The capability floor (top-20% ±10% band)
//!
//! [`ModelRegistry::capability_floor`] computes, for one [`TaskFamily`], the
//! score a model must meet to be considered for [`crate::route::route`]:
//! sort every registered model's score for that family descending, take the
//! smallest score among the top 20% (rounded up — one model always
//! qualifies as "top 20%" even in a two-model registry), then apply a 10%
//! downward tolerance band so a close competitor is not excluded by a
//! rounding accident. See that function's own docs for the exact formula.
//!
//! # TOML overrides, no network
//!
//! [`ModelRegistry::default_fixture`] seeds an honest, disclosed set of
//! illustrative fixture entries (clearly not live benchmark truth — see its
//! own docs). [`load_overrides_from_path`] / [`model_entries_from_toml`]
//! parse a TOML document (`[[model]]` tables) into a `Vec<`[`ModelEntry`]`>`
//! a caller can fold over the default via [`ModelRegistry::merge_overrides`]
//! — entirely offline, no network access anywhere in this module.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

/// The fraction of top-scoring models [`ModelRegistry::capability_floor`]
/// treats as "top 20%" before applying [`FLOOR_TOLERANCE`].
const TOP_PERCENTILE_DIVISOR: usize = 5; // 1/5 == 20%

/// The downward tolerance [`ModelRegistry::capability_floor`] applies to the
/// top-20% cutoff score: a model scoring within 10% of the cutoff still
/// qualifies, rather than only models at-or-above the cutoff itself.
const FLOOR_TOLERANCE: f64 = 0.10;

/// The number of leading bytes of a `lattice.receipt.v1`-valid RFC 3339
/// timestamp (`YYYY-MM-DDTHH:MM:SS`) this module compares lexicographically
/// for a "most recent wins" tie-break. Every timestamp this crate mints or
/// accepts as fixture data uses `Z`-suffixed, whole-second precision (the
/// same convention `ll_cli::timeutil::now_rfc3339` emits), so byte-prefix
/// comparison agrees with true chronological order for this codebase's own
/// timestamps; a caller feeding in mixed UTC-offset or sub-second-precision
/// benchmark timestamps from outside this codebase would need a real
/// calendar-aware comparison instead — a disclosed, honest simplification,
/// not a hidden one.
const TIMESTAMP_COMPARISON_PREFIX_LEN: usize = 19;

const MAX_REGISTRY_OVERRIDE_BYTES: usize = 1024 * 1024;

/// The provider family a model belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProviderFamily {
    /// Anthropic (Claude family).
    Anthropic,
    /// `OpenAI` (GPT family).
    OpenAi,
    /// Google (Gemini family).
    Google,
    /// xAI (Grok family).
    Xai,
    /// A locally-hosted / self-hosted model, no cloud provider.
    Local,
}

impl ProviderFamily {
    /// Every declared variant, in declaration order.
    pub const ALL: [Self; 5] = [Self::Anthropic, Self::OpenAi, Self::Google, Self::Xai, Self::Local];

    /// Returns the canonical wire string for this provider family.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Google => "google",
            Self::Xai => "xai",
            Self::Local => "local",
        }
    }

    /// Parses a provider family from its canonical wire string
    /// (case-insensitive, surrounding whitespace trimmed).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::UnknownProviderFamily`] if `s` does not
    /// (case-insensitively) match one of the five canonical strings.
    pub fn parse(s: &str) -> Result<Self, RegistryError> {
        let trimmed = s.trim();
        match trimmed.to_lowercase().as_str() {
            "anthropic" => Ok(Self::Anthropic),
            "openai" => Ok(Self::OpenAi),
            "google" => Ok(Self::Google),
            "xai" => Ok(Self::Xai),
            "local" => Ok(Self::Local),
            _ => Err(RegistryError::UnknownProviderFamily(trimmed.to_string())),
        }
    }
}

impl fmt::Display for ProviderFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A coding-task category the router routes for. Deliberately distinct from
/// [`crate::eval_spec`]'s six *eval* task families (those grade whether a
/// model can operate the lattice CLI at all; these classify the kind of
/// coding work a routed request is asking a model to do).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TaskFamily {
    /// System/module design, cross-cutting structural decisions.
    Architecture,
    /// Direct source-code edits (implement, fix, refactor).
    RustEdit,
    /// Code review / critique of an existing change.
    Review,
    /// Documentation and dependency-graph work.
    DocsGraph,
    /// Shell/process debugging and diagnosis.
    ShellDebug,
    /// Work that must never leave the local machine (no external write).
    PrivacyLocal,
}

impl TaskFamily {
    /// Every declared variant, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Architecture,
        Self::RustEdit,
        Self::Review,
        Self::DocsGraph,
        Self::ShellDebug,
        Self::PrivacyLocal,
    ];

    /// Returns the canonical kebab-case wire string for this task family.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Architecture => "architecture",
            Self::RustEdit => "rust-edit",
            Self::Review => "review",
            Self::DocsGraph => "docs-graph",
            Self::ShellDebug => "shell-debug",
            Self::PrivacyLocal => "privacy-local",
        }
    }

    /// Parses a task family from its canonical kebab-case wire string
    /// (case-insensitive, surrounding whitespace trimmed).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::UnknownTaskFamily`] if `s` does not
    /// (case-insensitively) match one of the six canonical strings.
    pub fn parse(s: &str) -> Result<Self, RegistryError> {
        let trimmed = s.trim();
        match trimmed.to_lowercase().as_str() {
            "architecture" => Ok(Self::Architecture),
            "rust-edit" => Ok(Self::RustEdit),
            "review" => Ok(Self::Review),
            "docs-graph" => Ok(Self::DocsGraph),
            "shell-debug" => Ok(Self::ShellDebug),
            "privacy-local" => Ok(Self::PrivacyLocal),
            _ => Err(RegistryError::UnknownTaskFamily(trimmed.to_string())),
        }
    }
}

impl fmt::Display for TaskFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A capability score in the closed range `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CapabilityScore(f64);

impl CapabilityScore {
    /// Builds a validated capability score.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::ScoreOutOfRange`] if `value` is not finite or
    /// falls outside `[0.0, 1.0]`.
    pub fn new(value: f64) -> Result<Self, RegistryError> {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(RegistryError::ScoreOutOfRange(value));
        }
        Ok(Self(value))
    }

    /// Returns the raw score value.
    #[must_use]
    pub fn value(self) -> f64 {
        self.0
    }
}

impl fmt::Display for CapabilityScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.3}", self.0)
    }
}

/// One model registry entry: a model id, its provider family, its
/// per-[`TaskFamily`] capability scores, and the benchmark timestamp those
/// scores were measured at.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelEntry {
    model_id: String,
    family: ProviderFamily,
    scores: BTreeMap<TaskFamily, CapabilityScore>,
    benchmark_ts: String,
}

impl ModelEntry {
    /// Builds a new, validated registry entry.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::EmptyModelId`] if `model_id` is blank, or
    /// [`RegistryError::InvalidBenchmarkTimestamp`] if `benchmark_ts` is not
    /// a well-formed `lattice.receipt.v1` timestamp (an entry without a
    /// verifiable benchmark timestamp is invalid by construction — see the
    /// module docs).
    pub fn new(
        model_id: impl Into<String>,
        family: ProviderFamily,
        scores: BTreeMap<TaskFamily, CapabilityScore>,
        benchmark_ts: impl Into<String>,
    ) -> Result<Self, RegistryError> {
        let model_id = model_id.into();
        if model_id.trim().is_empty() {
            return Err(RegistryError::EmptyModelId);
        }
        let benchmark_ts = benchmark_ts.into();
        if !ll_core::is_valid_lattice_timestamp(&benchmark_ts) {
            return Err(RegistryError::InvalidBenchmarkTimestamp {
                model_id,
                ts: benchmark_ts,
            });
        }
        Ok(Self {
            model_id,
            family,
            scores,
            benchmark_ts,
        })
    }

    /// Returns this entry's model id.
    #[must_use]
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    /// Returns this entry's provider family.
    #[must_use]
    pub fn family(&self) -> ProviderFamily {
        self.family
    }

    /// Returns this entry's benchmark timestamp.
    #[must_use]
    pub fn benchmark_ts(&self) -> &str {
        &self.benchmark_ts
    }

    /// Returns this entry's score for `task_family`, if scored at all.
    #[must_use]
    pub fn score_for(&self, task_family: TaskFamily) -> Option<CapabilityScore> {
        self.scores.get(&task_family).copied()
    }

    /// Returns every task family this entry has been scored for, in
    /// ascending declaration order.
    #[must_use]
    pub fn scored_task_families(&self) -> Vec<TaskFamily> {
        self.scores.keys().copied().collect()
    }
}

/// Compares two `lattice.receipt.v1` timestamps by their leading
/// [`TIMESTAMP_COMPARISON_PREFIX_LEN`] bytes — see that constant's docs for
/// the disclosed scope of this comparison.
fn compare_benchmark_timestamps(a: &str, b: &str) -> std::cmp::Ordering {
    let a_prefix = a.get(0..TIMESTAMP_COMPARISON_PREFIX_LEN).unwrap_or(a);
    let b_prefix = b.get(0..TIMESTAMP_COMPARISON_PREFIX_LEN).unwrap_or(b);
    a_prefix.cmp(b_prefix)
}

/// The model registry: model → task-family → capability floor.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ModelRegistry {
    entries: Vec<ModelEntry>,
}

impl ModelRegistry {
    /// Builds a registry from `entries`.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::DuplicateModelId`] if two entries share the
    /// same `model_id` (ambiguous for routing).
    pub fn new(entries: Vec<ModelEntry>) -> Result<Self, RegistryError> {
        let mut seen: Vec<&str> = Vec::with_capacity(entries.len());
        for entry in &entries {
            if seen.contains(&entry.model_id()) {
                return Err(RegistryError::DuplicateModelId(entry.model_id().to_string()));
            }
            seen.push(entry.model_id());
        }
        Ok(Self { entries })
    }

    /// Builds an empty registry (no models scored for anything).
    #[must_use]
    pub fn empty() -> Self {
        Self { entries: Vec::new() }
    }

    /// Seeds an honest, disclosed set of illustrative fixture entries — one
    /// representative flagship model per current major provider family
    /// (`ProviderFamily::ALL`), each carrying distinct per-task-family scores
    /// so the floor/routing logic has real variation to work over.
    ///
    /// **This is fixture data, not live benchmark truth.** Every entry's
    /// `benchmark_ts` is a fixed illustrative epoch
    /// (`2026-01-01T00:00:00Z`); a real deployment overrides or replaces
    /// this via [`Self::merge_overrides`] with a freshly-benchmarked TOML
    /// document ([`model_entries_from_toml`] / [`load_overrides_from_path`]).
    ///
    /// If (only via a bug in this function's own hardcoded data) any entry
    /// failed to construct, this degrades honestly to [`Self::empty`] rather
    /// than panicking — see `tests::default_fixture_is_never_empty`, which
    /// pins that this fallback path is never actually exercised.
    #[must_use]
    pub fn default_fixture() -> Self {
        build_default_fixture().unwrap_or_else(|_| Self::empty())
    }

    /// Returns every entry in this registry, in insertion order.
    #[must_use]
    pub fn entries(&self) -> &[ModelEntry] {
        &self.entries
    }

    /// Finds an entry by exact `model_id`.
    #[must_use]
    pub fn find(&self, model_id: &str) -> Option<&ModelEntry> {
        self.entries.iter().find(|entry| entry.model_id() == model_id)
    }

    /// Folds `overrides` into this registry: an override entry whose
    /// `model_id` matches an existing entry REPLACES it; a novel `model_id`
    /// is appended. Never fails — ambiguity within `overrides` itself
    /// (duplicate `model_id`s in the same override batch) is caught earlier,
    /// by [`model_entries_from_toml`].
    #[must_use]
    pub fn merge_overrides(mut self, overrides: Vec<ModelEntry>) -> Self {
        for override_entry in overrides {
            if let Some(existing) = self.entries.iter_mut().find(|entry| entry.model_id() == override_entry.model_id()) {
                *existing = override_entry;
            } else {
                self.entries.push(override_entry);
            }
        }
        self
    }

    /// Computes the capability floor for `task_family`: sort every scored
    /// model's score descending, take the smallest score among the top 20%
    /// (rounded up, so at least one model always qualifies as "top 20%"),
    /// then apply a 10% downward tolerance
    /// (`floor = cutoff * (1.0 - `[`FLOOR_TOLERANCE`]`)`).
    ///
    /// Returns `None` if no model in this registry has been scored for
    /// `task_family` at all — an honest "no data" case, distinct from
    /// "every model failed the floor" (which cannot happen: the cutoff
    /// model itself always meets its own floor).
    #[must_use]
    pub fn capability_floor(&self, task_family: TaskFamily) -> Option<CapabilityScore> {
        let mut scores: Vec<f64> = self
            .entries
            .iter()
            .filter_map(|entry| entry.score_for(task_family))
            .map(CapabilityScore::value)
            .collect();
        if scores.is_empty() {
            return None;
        }
        scores.sort_by(|a, b| b.total_cmp(a));
        let top_count = top_percentile_count(scores.len());
        let cutoff = *scores.get(top_count.saturating_sub(1))?;
        let floor_value = (cutoff * (1.0 - FLOOR_TOLERANCE)).max(0.0);
        CapabilityScore::new(floor_value).ok()
    }

    /// Returns every entry whose score for `task_family` meets or exceeds
    /// [`Self::capability_floor`], sorted by score descending, then by
    /// [`ModelEntry::benchmark_ts`] descending (freshest first), then by
    /// `model_id` ascending — a fully deterministic order.
    ///
    /// Returns an empty `Vec` if no model has been scored for `task_family`
    /// at all (mirrors [`Self::capability_floor`]'s `None` case).
    #[must_use]
    pub fn qualifying(&self, task_family: TaskFamily) -> Vec<&ModelEntry> {
        let Some(floor) = self.capability_floor(task_family) else {
            return Vec::new();
        };
        let mut qualifying: Vec<&ModelEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.score_for(task_family).is_some_and(|score| score.value() >= floor.value()))
            .collect();
        qualifying.sort_by(|a, b| rank_cmp(task_family, a, b));
        qualifying
    }
}

/// Ranks two entries for `task_family`: score descending, then
/// `benchmark_ts` descending (freshest first), then `model_id` ascending.
/// Shared by [`ModelRegistry::qualifying`] and `crate::route`'s default
/// ranking so the two never silently diverge.
#[must_use]
pub fn rank_cmp(task_family: TaskFamily, a: &ModelEntry, b: &ModelEntry) -> std::cmp::Ordering {
    let score_a = a.score_for(task_family).map_or(0.0, CapabilityScore::value);
    let score_b = b.score_for(task_family).map_or(0.0, CapabilityScore::value);
    score_b
        .total_cmp(&score_a)
        .then_with(|| compare_benchmark_timestamps(b.benchmark_ts(), a.benchmark_ts()))
        .then_with(|| a.model_id().cmp(b.model_id()))
}

/// `ceil(len * 0.2)`, computed with integer arithmetic
/// (`(len + TOP_PERCENTILE_DIVISOR - 1) / TOP_PERCENTILE_DIVISOR`) so the
/// top-20% cutoff never needs a float-to-integer cast. Clamped to `[1,
/// len]` so a non-empty score list always yields at least one "top 20%"
/// entry, and never more entries than exist.
fn top_percentile_count(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    len.div_ceil(TOP_PERCENTILE_DIVISOR).clamp(1, len)
}

fn build_default_fixture() -> Result<ModelRegistry, RegistryError> {
    const FIXTURE_TS: &str = "2026-01-01T00:00:00Z";
    let entries = vec![
        fixture_entry("claude-fixture-flagship", ProviderFamily::Anthropic, [0.95, 0.93, 0.94, 0.90, 0.88, 0.55], FIXTURE_TS)?,
        fixture_entry("gpt-fixture-flagship", ProviderFamily::OpenAi, [0.90, 0.92, 0.89, 0.87, 0.90, 0.50], FIXTURE_TS)?,
        fixture_entry("gemini-fixture-flagship", ProviderFamily::Google, [0.88, 0.85, 0.87, 0.93, 0.82, 0.45], FIXTURE_TS)?,
        fixture_entry("grok-fixture-flagship", ProviderFamily::Xai, [0.80, 0.78, 0.79, 0.75, 0.77, 0.40], FIXTURE_TS)?,
        fixture_entry("local-fixture-oss", ProviderFamily::Local, [0.60, 0.65, 0.58, 0.55, 0.60, 0.95], FIXTURE_TS)?,
    ];
    ModelRegistry::new(entries)
}

/// Builds one fixture [`ModelEntry`] from a `[architecture, rust_edit,
/// review, docs_graph, shell_debug, privacy_local]` score sextuple, in
/// [`TaskFamily::ALL`]'s declared order.
fn fixture_entry(model_id: &str, family: ProviderFamily, scores: [f64; 6], ts: &str) -> Result<ModelEntry, RegistryError> {
    let mut map = BTreeMap::new();
    for (task_family, score) in TaskFamily::ALL.into_iter().zip(scores) {
        map.insert(task_family, CapabilityScore::new(score)?);
    }
    ModelEntry::new(model_id, family, map, ts)
}

/// The raw, unvalidated TOML document shape [`model_entries_from_toml`]
/// parses: `[[model]]` array-of-tables, each with a `[model.scores]`
/// sub-table keyed by [`TaskFamily::as_str`] name.
#[derive(Debug, Clone, Deserialize)]
struct RegistryDocument {
    #[serde(default)]
    model: Vec<ModelEntryDocument>,
}

#[derive(Debug, Clone, Deserialize)]
struct ModelEntryDocument {
    model_id: String,
    family: String,
    benchmark_ts: String,
    #[serde(default)]
    scores: BTreeMap<String, f64>,
}

/// Parses `text` as a registry-override TOML document (`[[model]]` tables)
/// into validated [`ModelEntry`] values, ready for
/// [`ModelRegistry::merge_overrides`].
///
/// # Errors
///
/// Returns [`RegistryError::TomlParse`] if `text` is not well-formed TOML
/// matching the expected shape, [`RegistryError::UnknownProviderFamily`] /
/// [`RegistryError::UnknownTaskFamily`] if a `family`/score key names
/// something this build does not recognize, [`RegistryError::ScoreOutOfRange`]
/// if a score is outside `[0.0, 1.0]`, any [`ModelEntry::new`] error, or
/// [`RegistryError::DuplicateModelId`] if the document itself declares the
/// same `model_id` twice.
pub fn model_entries_from_toml(text: &str) -> Result<Vec<ModelEntry>, RegistryError> {
    let document: RegistryDocument = toml::from_str(text).map_err(|err| RegistryError::TomlParse(err.to_string()))?;
    let mut entries = Vec::with_capacity(document.model.len());
    let mut seen: Vec<String> = Vec::with_capacity(document.model.len());
    for raw in document.model {
        if seen.contains(&raw.model_id) {
            return Err(RegistryError::DuplicateModelId(raw.model_id));
        }
        seen.push(raw.model_id.clone());
        entries.push(model_entry_from_document(raw)?);
    }
    Ok(entries)
}

fn model_entry_from_document(doc: ModelEntryDocument) -> Result<ModelEntry, RegistryError> {
    let family = ProviderFamily::parse(&doc.family)?;
    let mut scores = BTreeMap::new();
    for (raw_task_family, raw_score) in doc.scores {
        let task_family = TaskFamily::parse(&raw_task_family)?;
        let score = CapabilityScore::new(raw_score)?;
        scores.insert(task_family, score);
    }
    ModelEntry::new(doc.model_id, family, scores, doc.benchmark_ts)
}

/// Reads `path` and parses it via [`model_entries_from_toml`] — the same
/// "read then contract-check" precedent [`crate::eval_spec::eval_spec_contract`]
/// already established in this crate. No network access; `path` must be a
/// local file.
///
/// # Errors
///
/// Returns [`RegistryError::Io`] if `path` cannot be read, or any
/// [`model_entries_from_toml`] error if it can be read but fails to parse or
/// validate.
pub fn load_overrides_from_path(path: &Path) -> Result<Vec<ModelEntry>, RegistryError> {
    let text = crate::fsio::read_bounded_utf8(path, MAX_REGISTRY_OVERRIDE_BYTES).map_err(|source| RegistryError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    model_entries_from_toml(&text)
}

/// Errors from building or loading a [`ModelRegistry`].
#[derive(Debug, Error)]
pub enum RegistryError {
    /// A [`ModelEntry`]'s `model_id` was blank.
    #[error("model_id must not be empty")]
    EmptyModelId,
    /// A [`ModelEntry`]'s `benchmark_ts` was blank or not a well-formed
    /// `lattice.receipt.v1` timestamp.
    #[error("model '{model_id}' has an invalid or missing benchmark timestamp '{ts}' \
             (a staleness-aware registry entry must carry a verifiable benchmark timestamp)")]
    InvalidBenchmarkTimestamp {
        /// The offending entry's model id.
        model_id: String,
        /// The offending (invalid) timestamp text.
        ts: String,
    },
    /// A capability score was outside `[0.0, 1.0]` or non-finite.
    #[error("capability score {0} is out of the valid [0.0, 1.0] range")]
    ScoreOutOfRange(f64),
    /// A raw string did not name a known [`ProviderFamily`].
    #[error("unknown provider family '{0}' (expected one of: anthropic, openai, google, xai, local)")]
    UnknownProviderFamily(String),
    /// A raw string did not name a known [`TaskFamily`].
    #[error("unknown task family '{0}' (expected one of: architecture, rust-edit, review, \
             docs-graph, shell-debug, privacy-local)")]
    UnknownTaskFamily(String),
    /// Two entries in the same registry (or the same override document)
    /// shared a `model_id`.
    #[error("duplicate model_id '{0}'")]
    DuplicateModelId(String),
    /// A registry-override document was not well-formed TOML.
    #[error("failed to parse registry TOML: {0}")]
    TomlParse(String),
    /// A registry-override file could not be read.
    #[error("failed to read registry file '{}': {source}", path.display())]
    Io {
        /// The path that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

impl PartialEq for RegistryError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::EmptyModelId, Self::EmptyModelId) => true,
            (
                Self::InvalidBenchmarkTimestamp { model_id: a_id, ts: a_ts },
                Self::InvalidBenchmarkTimestamp { model_id: b_id, ts: b_ts },
            ) => a_id == b_id && a_ts == b_ts,
            (Self::ScoreOutOfRange(a), Self::ScoreOutOfRange(b)) => a.to_bits() == b.to_bits(),
            (Self::UnknownProviderFamily(a), Self::UnknownProviderFamily(b))
            | (Self::UnknownTaskFamily(a), Self::UnknownTaskFamily(b))
            | (Self::DuplicateModelId(a), Self::DuplicateModelId(b))
            | (Self::TomlParse(a), Self::TomlParse(b)) => a == b,
            (Self::Io { path: a_path, .. }, Self::Io { path: b_path, .. }) => a_path == b_path,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        build_default_fixture, compare_benchmark_timestamps, load_overrides_from_path, model_entries_from_toml,
        rank_cmp, top_percentile_count, CapabilityScore, ModelEntry, ModelRegistry, ProviderFamily, RegistryError,
        TaskFamily,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_path(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("ll-router-registry-test-{label}-{n}-{}.toml", std::process::id()))
    }

    fn score(v: f64) -> CapabilityScore {
        CapabilityScore::new(v).expect("valid score")
    }

    fn entry(model_id: &str, family: ProviderFamily, rust_edit_score: f64, ts: &str) -> ModelEntry {
        let mut scores = std::collections::BTreeMap::new();
        scores.insert(TaskFamily::RustEdit, score(rust_edit_score));
        ModelEntry::new(model_id, family, scores, ts).expect("valid entry")
    }

    // ---- ProviderFamily ---------------------------------------------------

    #[test]
    fn provider_family_as_str_matches_expected_wire_strings() {
        assert_eq!(ProviderFamily::Anthropic.as_str(), "anthropic");
        assert_eq!(ProviderFamily::OpenAi.as_str(), "openai");
        assert_eq!(ProviderFamily::Google.as_str(), "google");
        assert_eq!(ProviderFamily::Xai.as_str(), "xai");
        assert_eq!(ProviderFamily::Local.as_str(), "local");
    }

    #[test]
    fn provider_family_parse_roundtrips_every_variant() {
        for family in ProviderFamily::ALL {
            assert_eq!(ProviderFamily::parse(family.as_str()).expect("parses"), family);
        }
    }

    #[test]
    fn provider_family_parse_is_case_insensitive() {
        assert_eq!(ProviderFamily::parse("ANTHROPIC").expect("parses"), ProviderFamily::Anthropic);
        assert_eq!(ProviderFamily::parse("OpenAI").expect("parses"), ProviderFamily::OpenAi);
    }

    #[test]
    fn provider_family_parse_trims_whitespace() {
        assert_eq!(ProviderFamily::parse("  local  ").expect("parses"), ProviderFamily::Local);
    }

    #[test]
    fn provider_family_parse_rejects_unknown_string() {
        let err = ProviderFamily::parse("meta").expect_err("must fail");
        assert!(matches!(err, RegistryError::UnknownProviderFamily(s) if s == "meta"));
    }

    #[test]
    fn provider_family_display_matches_as_str() {
        assert_eq!(format!("{}", ProviderFamily::Xai), "xai");
    }

    #[test]
    fn provider_family_all_has_five_distinct_entries() {
        let mut seen = std::collections::HashSet::new();
        for family in ProviderFamily::ALL {
            assert!(seen.insert(family));
        }
        assert_eq!(seen.len(), 5);
    }

    // ---- TaskFamily ---------------------------------------------------------

    #[test]
    fn task_family_as_str_matches_expected_kebab_case() {
        assert_eq!(TaskFamily::Architecture.as_str(), "architecture");
        assert_eq!(TaskFamily::RustEdit.as_str(), "rust-edit");
        assert_eq!(TaskFamily::Review.as_str(), "review");
        assert_eq!(TaskFamily::DocsGraph.as_str(), "docs-graph");
        assert_eq!(TaskFamily::ShellDebug.as_str(), "shell-debug");
        assert_eq!(TaskFamily::PrivacyLocal.as_str(), "privacy-local");
    }

    #[test]
    fn task_family_parse_roundtrips_every_variant() {
        for family in TaskFamily::ALL {
            assert_eq!(TaskFamily::parse(family.as_str()).expect("parses"), family);
        }
    }

    #[test]
    fn task_family_parse_is_case_insensitive() {
        assert_eq!(TaskFamily::parse("REVIEW").expect("parses"), TaskFamily::Review);
    }

    #[test]
    fn task_family_parse_rejects_unknown_string() {
        let err = TaskFamily::parse("marketing").expect_err("must fail");
        assert!(matches!(err, RegistryError::UnknownTaskFamily(s) if s == "marketing"));
    }

    #[test]
    fn task_family_parse_rejects_snake_case_variant_of_a_kebab_name() {
        // rust_edit (underscore) is not the same wire string as rust-edit.
        assert!(TaskFamily::parse("rust_edit").is_err());
    }

    #[test]
    fn task_family_display_matches_as_str() {
        assert_eq!(format!("{}", TaskFamily::ShellDebug), "shell-debug");
    }

    #[test]
    fn task_family_all_has_six_distinct_entries() {
        let mut seen = std::collections::HashSet::new();
        for family in TaskFamily::ALL {
            assert!(seen.insert(family));
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn task_family_ord_is_declaration_order() {
        assert!(TaskFamily::Architecture < TaskFamily::RustEdit);
        assert!(TaskFamily::RustEdit < TaskFamily::Review);
        assert!(TaskFamily::PrivacyLocal > TaskFamily::ShellDebug);
    }

    // ---- CapabilityScore --------------------------------------------------

    #[test]
    fn capability_score_accepts_the_full_valid_range() {
        assert!(CapabilityScore::new(0.0).is_ok());
        assert!(CapabilityScore::new(1.0).is_ok());
        assert!(CapabilityScore::new(0.5).is_ok());
    }

    #[test]
    fn capability_score_rejects_negative() {
        assert!(CapabilityScore::new(-0.01).is_err());
    }

    #[test]
    fn capability_score_rejects_above_one() {
        assert!(CapabilityScore::new(1.01).is_err());
    }

    #[test]
    fn capability_score_rejects_nan() {
        assert!(CapabilityScore::new(f64::NAN).is_err());
    }

    #[test]
    fn capability_score_rejects_infinity() {
        assert!(CapabilityScore::new(f64::INFINITY).is_err());
        assert!(CapabilityScore::new(f64::NEG_INFINITY).is_err());
    }

    #[test]
    fn capability_score_value_roundtrips() {
        let s = CapabilityScore::new(0.73).expect("valid");
        assert!((s.value() - 0.73).abs() < f64::EPSILON);
    }

    #[test]
    fn capability_score_display_is_three_decimal_places() {
        let s = CapabilityScore::new(0.9).expect("valid");
        assert_eq!(format!("{s}"), "0.900");
    }

    // ---- ModelEntry ---------------------------------------------------------

    #[test]
    fn model_entry_new_rejects_empty_model_id() {
        let err = ModelEntry::new("", ProviderFamily::Local, std::collections::BTreeMap::new(), "2026-01-01T00:00:00Z")
            .expect_err("must fail");
        assert_eq!(err, RegistryError::EmptyModelId);
    }

    #[test]
    fn model_entry_new_rejects_whitespace_only_model_id() {
        assert!(ModelEntry::new("   ", ProviderFamily::Local, std::collections::BTreeMap::new(), "2026-01-01T00:00:00Z").is_err());
    }

    #[test]
    fn model_entry_new_rejects_blank_benchmark_timestamp() {
        let err = ModelEntry::new("m1", ProviderFamily::Local, std::collections::BTreeMap::new(), "").expect_err("must fail");
        assert!(matches!(err, RegistryError::InvalidBenchmarkTimestamp { .. }));
    }

    #[test]
    fn model_entry_new_rejects_malformed_benchmark_timestamp() {
        let err = ModelEntry::new("m1", ProviderFamily::Local, std::collections::BTreeMap::new(), "not-a-timestamp")
            .expect_err("must fail");
        assert!(matches!(err, RegistryError::InvalidBenchmarkTimestamp { model_id, .. } if model_id == "m1"));
    }

    #[test]
    fn model_entry_new_accepts_a_well_formed_entry() {
        let e = entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z");
        assert_eq!(e.model_id(), "m1");
        assert_eq!(e.family(), ProviderFamily::Anthropic);
        assert_eq!(e.benchmark_ts(), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn model_entry_score_for_returns_none_when_unscored() {
        let e = entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z");
        assert!(e.score_for(TaskFamily::DocsGraph).is_none());
    }

    #[test]
    fn model_entry_score_for_returns_some_when_scored() {
        let e = entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z");
        assert!((e.score_for(TaskFamily::RustEdit).expect("scored").value() - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn model_entry_scored_task_families_lists_only_scored_ones() {
        let e = entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z");
        assert_eq!(e.scored_task_families(), vec![TaskFamily::RustEdit]);
    }

    // ---- compare_benchmark_timestamps --------------------------------------

    #[test]
    fn compare_timestamps_orders_by_recency() {
        assert_eq!(
            compare_benchmark_timestamps("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z"),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn compare_timestamps_equal_is_equal() {
        assert_eq!(
            compare_benchmark_timestamps("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn compare_timestamps_handles_short_strings_without_panicking() {
        // Defensive: a malformed/too-short string must not panic the
        // comparison (a real ModelEntry can never carry one, but the
        // function itself stays total).
        assert_eq!(compare_benchmark_timestamps("x", "y"), std::cmp::Ordering::Less);
    }

    // ---- top_percentile_count -----------------------------------------------

    #[test]
    fn top_percentile_count_of_zero_is_zero() {
        assert_eq!(top_percentile_count(0), 0);
    }

    #[test]
    fn top_percentile_count_of_one_is_one() {
        assert_eq!(top_percentile_count(1), 1);
    }

    #[test]
    fn top_percentile_count_of_four_is_one() {
        assert_eq!(top_percentile_count(4), 1);
    }

    #[test]
    fn top_percentile_count_of_five_is_one() {
        assert_eq!(top_percentile_count(5), 1);
    }

    #[test]
    fn top_percentile_count_of_six_is_two() {
        assert_eq!(top_percentile_count(6), 2);
    }

    #[test]
    fn top_percentile_count_of_ten_is_two() {
        assert_eq!(top_percentile_count(10), 2);
    }

    #[test]
    fn top_percentile_count_of_eleven_is_three() {
        assert_eq!(top_percentile_count(11), 3);
    }

    #[test]
    fn top_percentile_count_never_exceeds_len() {
        for len in 1..=50usize {
            assert!(top_percentile_count(len) <= len, "len={len}");
        }
    }

    #[test]
    fn top_percentile_count_is_always_at_least_one_for_nonzero_len() {
        for len in 1..=50usize {
            assert!(top_percentile_count(len) >= 1, "len={len}");
        }
    }

    // ---- ModelRegistry::new / duplicate detection --------------------------

    #[test]
    fn registry_new_accepts_unique_model_ids() {
        let entries = vec![
            entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z"),
            entry("m2", ProviderFamily::OpenAi, 0.8, "2026-01-01T00:00:00Z"),
        ];
        assert!(ModelRegistry::new(entries).is_ok());
    }

    #[test]
    fn registry_new_rejects_duplicate_model_id() {
        let entries = vec![
            entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z"),
            entry("m1", ProviderFamily::OpenAi, 0.8, "2026-01-01T00:00:00Z"),
        ];
        let err = ModelRegistry::new(entries).expect_err("must fail");
        assert_eq!(err, RegistryError::DuplicateModelId("m1".to_string()));
    }

    #[test]
    fn registry_empty_has_no_entries() {
        assert!(ModelRegistry::empty().entries().is_empty());
    }

    #[test]
    fn registry_find_locates_by_model_id() {
        let registry = ModelRegistry::new(vec![entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z")]).expect("valid");
        assert!(registry.find("m1").is_some());
    }

    #[test]
    fn registry_find_returns_none_for_unknown_id() {
        let registry = ModelRegistry::new(vec![entry("m1", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z")]).expect("valid");
        assert!(registry.find("ghost").is_none());
    }

    // ---- default_fixture ------------------------------------------------------

    #[test]
    fn default_fixture_is_never_empty() {
        // Pins that build_default_fixture()'s hardcoded data is well-formed
        // -- the honest-degrade-to-empty fallback in `default_fixture` is
        // never actually exercised.
        assert!(!ModelRegistry::default_fixture().entries().is_empty());
    }

    #[test]
    fn build_default_fixture_succeeds() {
        assert!(build_default_fixture().is_ok());
    }

    #[test]
    fn default_fixture_has_five_entries_one_per_provider_family() {
        let registry = ModelRegistry::default_fixture();
        assert_eq!(registry.entries().len(), 5);
        let mut families: Vec<ProviderFamily> = registry.entries().iter().map(ModelEntry::family).collect();
        families.sort();
        let mut expected = ProviderFamily::ALL.to_vec();
        expected.sort();
        assert_eq!(families, expected);
    }

    #[test]
    fn default_fixture_every_entry_is_scored_for_every_task_family() {
        let registry = ModelRegistry::default_fixture();
        for entry in registry.entries() {
            for task_family in TaskFamily::ALL {
                assert!(entry.score_for(task_family).is_some(), "model {} missing score for {task_family}", entry.model_id());
            }
        }
    }

    #[test]
    fn default_fixture_every_entry_has_a_valid_benchmark_timestamp() {
        let registry = ModelRegistry::default_fixture();
        for entry in registry.entries() {
            assert!(ll_core::is_valid_lattice_timestamp(entry.benchmark_ts()));
        }
    }

    // ---- capability_floor ---------------------------------------------------

    #[test]
    fn capability_floor_is_none_for_an_unscored_task_family() {
        let registry = ModelRegistry::empty();
        assert!(registry.capability_floor(TaskFamily::RustEdit).is_none());
    }

    #[test]
    fn capability_floor_is_some_for_a_scored_task_family() {
        let registry = ModelRegistry::default_fixture();
        assert!(registry.capability_floor(TaskFamily::RustEdit).is_some());
    }

    #[test]
    fn capability_floor_single_model_registry_floor_is_ninety_percent_of_its_own_score() {
        let registry = ModelRegistry::new(vec![entry("solo", ProviderFamily::Local, 0.80, "2026-01-01T00:00:00Z")]).expect("valid");
        let floor = registry.capability_floor(TaskFamily::RustEdit).expect("some");
        assert!((floor.value() - 0.72).abs() < 1e-9, "floor={}", floor.value());
    }

    #[test]
    fn capability_floor_two_model_registry_top_20_percent_is_the_single_best_model() {
        let registry = ModelRegistry::new(vec![
            entry("best", ProviderFamily::Anthropic, 0.90, "2026-01-01T00:00:00Z"),
            entry("worst", ProviderFamily::Local, 0.10, "2026-01-01T00:00:00Z"),
        ])
        .expect("valid");
        let floor = registry.capability_floor(TaskFamily::RustEdit).expect("some");
        assert!((floor.value() - 0.81).abs() < 1e-9, "floor={}", floor.value());
    }

    #[test]
    fn capability_floor_never_exceeds_the_top_score() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            if let Some(floor) = registry.capability_floor(task_family) {
                let max_score = registry
                    .entries()
                    .iter()
                    .filter_map(|e| e.score_for(task_family))
                    .map(CapabilityScore::value)
                    .fold(0.0_f64, f64::max);
                assert!(floor.value() <= max_score + 1e-9, "task={task_family} floor={} max={max_score}", floor.value());
            }
        }
    }

    #[test]
    fn capability_floor_the_cutoff_model_always_meets_its_own_floor() {
        // Guarantees `qualifying` is never empty when `capability_floor` is
        // `Some` (see qualifying_is_never_empty_when_floor_is_some).
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            if let Some(floor) = registry.capability_floor(task_family) {
                let any_meets = registry.entries().iter().any(|e| e.score_for(task_family).is_some_and(|s| s.value() >= floor.value()));
                assert!(any_meets, "task={task_family}");
            }
        }
    }

    // ---- qualifying ---------------------------------------------------------

    #[test]
    fn qualifying_is_empty_when_no_model_is_scored() {
        let registry = ModelRegistry::empty();
        assert!(registry.qualifying(TaskFamily::RustEdit).is_empty());
    }

    #[test]
    fn qualifying_is_never_empty_when_floor_is_some() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            if registry.capability_floor(task_family).is_some() {
                assert!(!registry.qualifying(task_family).is_empty(), "task={task_family}");
            }
        }
    }

    #[test]
    fn qualifying_excludes_a_model_below_the_floor() {
        let registry = ModelRegistry::new(vec![
            entry("best", ProviderFamily::Anthropic, 0.90, "2026-01-01T00:00:00Z"),
            entry("worst", ProviderFamily::Local, 0.10, "2026-01-01T00:00:00Z"),
        ])
        .expect("valid");
        let qualifying = registry.qualifying(TaskFamily::RustEdit);
        assert_eq!(qualifying.len(), 1);
        assert_eq!(qualifying[0].model_id(), "best");
    }

    #[test]
    fn qualifying_is_sorted_score_descending() {
        let registry = ModelRegistry::default_fixture();
        let qualifying = registry.qualifying(TaskFamily::Architecture);
        let scores: Vec<f64> = qualifying.iter().filter_map(|e| e.score_for(TaskFamily::Architecture)).map(CapabilityScore::value).collect();
        let mut sorted = scores.clone();
        sorted.sort_by(|a, b| b.total_cmp(a));
        assert_eq!(scores, sorted);
    }

    #[test]
    fn qualifying_tie_break_prefers_the_more_recent_benchmark() {
        let registry = ModelRegistry::new(vec![
            entry("older", ProviderFamily::Anthropic, 0.90, "2026-01-01T00:00:00Z"),
            entry("newer", ProviderFamily::OpenAi, 0.90, "2026-06-01T00:00:00Z"),
        ])
        .expect("valid");
        let qualifying = registry.qualifying(TaskFamily::RustEdit);
        assert_eq!(qualifying[0].model_id(), "newer");
    }

    #[test]
    fn qualifying_final_tie_break_is_model_id_ascending() {
        let registry = ModelRegistry::new(vec![
            entry("zulu", ProviderFamily::Anthropic, 0.90, "2026-01-01T00:00:00Z"),
            entry("alpha", ProviderFamily::OpenAi, 0.90, "2026-01-01T00:00:00Z"),
        ])
        .expect("valid");
        let qualifying = registry.qualifying(TaskFamily::RustEdit);
        assert_eq!(qualifying[0].model_id(), "alpha");
    }

    // ---- rank_cmp -------------------------------------------------------------

    #[test]
    fn rank_cmp_higher_score_sorts_first() {
        let a = entry("a", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z");
        let b = entry("b", ProviderFamily::OpenAi, 0.5, "2026-01-01T00:00:00Z");
        assert_eq!(rank_cmp(TaskFamily::RustEdit, &a, &b), std::cmp::Ordering::Less);
    }

    #[test]
    fn rank_cmp_is_antisymmetric() {
        let a = entry("a", ProviderFamily::Anthropic, 0.9, "2026-01-01T00:00:00Z");
        let b = entry("b", ProviderFamily::OpenAi, 0.5, "2026-01-01T00:00:00Z");
        assert_eq!(rank_cmp(TaskFamily::RustEdit, &a, &b).reverse(), rank_cmp(TaskFamily::RustEdit, &b, &a));
    }

    #[test]
    fn rank_cmp_unscored_entry_ranks_as_zero() {
        let scored = entry("scored", ProviderFamily::Anthropic, 0.01, "2026-01-01T00:00:00Z");
        let unscored = ModelEntry::new("unscored", ProviderFamily::Local, std::collections::BTreeMap::new(), "2026-01-01T00:00:00Z").expect("valid");
        assert_eq!(rank_cmp(TaskFamily::RustEdit, &scored, &unscored), std::cmp::Ordering::Less);
    }

    // ---- merge_overrides ------------------------------------------------------

    #[test]
    fn merge_overrides_replaces_a_matching_model_id() {
        let registry = ModelRegistry::new(vec![entry("m1", ProviderFamily::Anthropic, 0.50, "2026-01-01T00:00:00Z")]).expect("valid");
        let overridden = registry.merge_overrides(vec![entry("m1", ProviderFamily::Anthropic, 0.99, "2026-06-01T00:00:00Z")]);
        let e = overridden.find("m1").expect("present");
        assert!((e.score_for(TaskFamily::RustEdit).expect("scored").value() - 0.99).abs() < 1e-9);
    }

    #[test]
    fn merge_overrides_appends_a_novel_model_id() {
        let registry = ModelRegistry::new(vec![entry("m1", ProviderFamily::Anthropic, 0.50, "2026-01-01T00:00:00Z")]).expect("valid");
        let merged = registry.merge_overrides(vec![entry("m2", ProviderFamily::OpenAi, 0.60, "2026-01-01T00:00:00Z")]);
        assert_eq!(merged.entries().len(), 2);
        assert!(merged.find("m2").is_some());
    }

    #[test]
    fn merge_overrides_over_an_empty_registry_just_adds_entries() {
        let merged = ModelRegistry::empty().merge_overrides(vec![entry("m1", ProviderFamily::Local, 0.5, "2026-01-01T00:00:00Z")]);
        assert_eq!(merged.entries().len(), 1);
    }

    #[test]
    fn merge_overrides_with_an_empty_override_list_is_a_no_op() {
        let registry = ModelRegistry::new(vec![entry("m1", ProviderFamily::Anthropic, 0.50, "2026-01-01T00:00:00Z")]).expect("valid");
        let merged = registry.clone().merge_overrides(Vec::new());
        assert_eq!(merged, registry);
    }

    // ---- model_entries_from_toml --------------------------------------------

    const SAMPLE_TOML: &str = r#"
        [[model]]
        model_id = "custom-model"
        family = "anthropic"
        benchmark_ts = "2026-05-01T00:00:00Z"

        [model.scores]
        rust-edit = 0.91
        review = 0.88
    "#;

    #[test]
    fn model_entries_from_toml_parses_a_well_formed_document() {
        let entries = model_entries_from_toml(SAMPLE_TOML).expect("parses");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].model_id(), "custom-model");
    }

    #[test]
    fn model_entries_from_toml_parses_scores_correctly() {
        let entries = model_entries_from_toml(SAMPLE_TOML).expect("parses");
        let score = entries[0].score_for(TaskFamily::RustEdit).expect("scored");
        assert!((score.value() - 0.91).abs() < 1e-9);
    }

    #[test]
    fn model_entries_from_toml_parses_an_empty_model_list() {
        let entries = model_entries_from_toml("").expect("parses");
        assert!(entries.is_empty());
    }

    #[test]
    fn model_entries_from_toml_rejects_malformed_toml() {
        assert!(model_entries_from_toml("not [ valid toml").is_err());
    }

    #[test]
    fn model_entries_from_toml_rejects_unknown_family() {
        let text = SAMPLE_TOML.replace("anthropic", "meta");
        let err = model_entries_from_toml(&text).expect_err("must fail");
        assert!(matches!(err, RegistryError::UnknownProviderFamily(_)));
    }

    #[test]
    fn model_entries_from_toml_rejects_unknown_task_family_key() {
        let text = SAMPLE_TOML.replace("rust-edit", "underwater-basket-weaving");
        let err = model_entries_from_toml(&text).expect_err("must fail");
        assert!(matches!(err, RegistryError::UnknownTaskFamily(_)));
    }

    #[test]
    fn model_entries_from_toml_rejects_score_out_of_range() {
        let text = SAMPLE_TOML.replace("0.91", "1.5");
        let err = model_entries_from_toml(&text).expect_err("must fail");
        assert!(matches!(err, RegistryError::ScoreOutOfRange(_)));
    }

    #[test]
    fn model_entries_from_toml_rejects_duplicate_model_id_within_the_document() {
        let text = format!("{SAMPLE_TOML}\n[[model]]\nmodel_id = \"custom-model\"\nfamily = \"local\"\nbenchmark_ts = \"2026-05-01T00:00:00Z\"\n");
        let err = model_entries_from_toml(&text).expect_err("must fail");
        assert_eq!(err, RegistryError::DuplicateModelId("custom-model".to_string()));
    }

    #[test]
    fn model_entries_from_toml_rejects_a_missing_model_id_field() {
        let text = "[[model]]\nfamily = \"local\"\nbenchmark_ts = \"2026-05-01T00:00:00Z\"\n";
        assert!(model_entries_from_toml(text).is_err());
    }

    #[test]
    fn model_entries_from_toml_rejects_a_blank_benchmark_timestamp() {
        let text = SAMPLE_TOML.replace("2026-05-01T00:00:00Z", "");
        assert!(model_entries_from_toml(&text).is_err());
    }

    // ---- load_overrides_from_path -------------------------------------------

    #[test]
    fn load_overrides_from_path_reads_and_parses_a_real_file() {
        let path = scratch_path("load-ok");
        std::fs::write(&path, SAMPLE_TOML).expect("write fixture");
        let entries = load_overrides_from_path(&path).expect("loads");
        assert_eq!(entries.len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_overrides_from_path_fails_for_a_missing_file() {
        let path = scratch_path("load-missing");
        let err = load_overrides_from_path(&path).expect_err("must fail");
        assert!(matches!(err, RegistryError::Io { .. }));
    }

    #[test]
    fn load_overrides_from_path_propagates_a_parse_error() {
        let path = scratch_path("load-malformed");
        std::fs::write(&path, "not [ valid").expect("write fixture");
        let err = load_overrides_from_path(&path).expect_err("must fail");
        assert!(matches!(err, RegistryError::TomlParse(_)));
        let _ = std::fs::remove_file(&path);
    }

    // ---- RegistryError Display / PartialEq ----------------------------------

    #[test]
    fn registry_error_empty_model_id_message() {
        assert!(RegistryError::EmptyModelId.to_string().contains("model_id"));
    }

    #[test]
    fn registry_error_invalid_benchmark_timestamp_message_names_the_model() {
        let err = RegistryError::InvalidBenchmarkTimestamp {
            model_id: "m1".to_string(),
            ts: "bad".to_string(),
        };
        assert!(err.to_string().contains("m1"));
    }

    #[test]
    fn registry_error_score_out_of_range_message_includes_value() {
        assert!(RegistryError::ScoreOutOfRange(2.5).to_string().contains("2.5"));
    }

    #[test]
    fn registry_error_duplicate_model_id_message_includes_id() {
        assert!(RegistryError::DuplicateModelId("dup".to_string()).to_string().contains("dup"));
    }

    #[test]
    fn registry_error_partial_eq_distinguishes_variants() {
        assert_ne!(RegistryError::EmptyModelId, RegistryError::DuplicateModelId("x".to_string()));
    }

    #[test]
    fn registry_error_partial_eq_nan_score_is_reflexive() {
        // f64::to_bits makes NaN comparisons reflexive for this error type
        // (unlike raw f64 equality), so the same malformed input always
        // reports as "the same error".
        let a = RegistryError::ScoreOutOfRange(f64::NAN);
        let b = RegistryError::ScoreOutOfRange(f64::NAN);
        assert_eq!(a, b);
    }
}
