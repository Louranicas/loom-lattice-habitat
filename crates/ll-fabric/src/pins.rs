//! Pin-set: the `.lattice/fabric/patterns/pins.toml` content-hash registry
//! (`pattern name -> content-hash`), and the [`resolve`] function every
//! fabric run consults before it may proceed.
//!
//! `pins.toml` is deliberately one small TOML table (`[pins] name = "hash"`)
//! rather than a per-pattern sidecar file: one file is one atomic unit to
//! read, diff, and review in a PR, and it is the shape the ratified P5.4
//! design (seq 3040) names explicitly.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::fsio::{read_bounded, write_atomic, ReadError};
use crate::hashutil::is_well_formed_hash;
use crate::pattern::Pattern;

/// The largest `pins.toml` file [`PinSet::load`] will even attempt to read,
/// in bytes, checked on the already-open descriptor BEFORE the file is ever
/// read to a string (P3-ratified "cap sizes" law: an oversized hostile/corrupted pins
/// file must never force an unbounded read or TOML-parser amplification
/// work). `pins.toml` is one small `pattern -> content-hash` table (the
/// live registry is well under 1 KiB); `262_144` (256 KiB, matching the
/// `ll-agent` manifest cap's scale) leaves generous headroom for legitimate
/// growth while keeping the worst case attacker-bounded, not
/// attacker-sized.
const MAX_PINS_FILE_BYTES: u64 = 262_144;

/// A pin-set filesystem, parse, or format failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PinError {
    /// Reading the pins file failed (permissions, missing parent
    /// directory, ...).
    #[error("failed to read pins file '{path}': {reason}")]
    Read {
        /// The pins file path.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// The pins file exceeded [`MAX_PINS_FILE_BYTES`] — refused before it
    /// was ever read to a string, so an oversized file can never force an
    /// unbounded read or TOML-parser amplification work.
    #[error("pins file '{path}' is {bytes} bytes, exceeding the {max}-byte cap")]
    TooLarge {
        /// The pins file path.
        path: String,
        /// The file's actual size in bytes.
        bytes: u64,
        /// The cap that was exceeded ([`MAX_PINS_FILE_BYTES`]).
        max: u64,
    },
    /// Writing the pins file failed.
    #[error("failed to write pins file '{path}': {reason}")]
    Write {
        /// The pins file path.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// The pins file's contents were not well-formed TOML matching the
    /// `[pins]` table shape.
    #[error("pins file '{path}' contains malformed TOML: {reason}")]
    Corrupt {
        /// The pins file path.
        path: String,
        /// A human-readable parse-failure reason.
        reason: String,
    },
    /// A pin entry's hash was not a well-formed 64-character lowercase hex
    /// digest — a malformed pin is refused outright rather than silently
    /// treated as "no pin" (that would let a truncated/corrupted pins file
    /// masquerade as an honest unpinned state instead of surfacing loudly).
    #[error("pin entry for pattern '{pattern}' has a malformed hash '{hash}' (must be 64 lowercase hex characters)")]
    MalformedHash {
        /// The pattern name the malformed entry belongs to.
        pattern: String,
        /// The malformed hash value found.
        hash: String,
    },
}

/// The on-disk `pins.toml` shape: one `[pins]` table mapping pattern name to
/// content-hash.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PinsFile {
    #[serde(default)]
    pins: BTreeMap<String, String>,
}

/// A loaded (or freshly built) set of pattern content-hash pins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinSet {
    pins: BTreeMap<String, String>,
}

impl PinSet {
    /// Builds an empty pin set (every pattern resolves as
    /// [`PinStatus::Unpinned`] against it).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a pin set from `(pattern_name, hash)` pairs, validating every
    /// hash's shape.
    ///
    /// # Errors
    ///
    /// Returns [`PinError::MalformedHash`] if any hash is not a well-formed
    /// 64-character lowercase hex digest.
    pub fn from_pairs<I, K, V>(pairs: I) -> Result<Self, PinError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut pins = BTreeMap::new();
        for (pattern, hash) in pairs {
            let pattern = pattern.into();
            let hash = hash.into();
            if !is_well_formed_hash(&hash) {
                return Err(PinError::MalformedHash { pattern, hash });
            }
            pins.insert(pattern, hash);
        }
        Ok(Self { pins })
    }

    /// Loads a pin set from `path` (the on-disk `pins.toml`). If `path` does
    /// not exist, returns an empty pin set (a missing pins file is an
    /// honest "nothing pinned yet" state, not an error).
    ///
    /// # Errors
    ///
    /// Returns [`PinError::Read`] if the file exists but cannot be read,
    /// [`PinError::TooLarge`] if it exceeds [`MAX_PINS_FILE_BYTES`] (checked
    /// on the already-open descriptor BEFORE any read is attempted),
    /// [`PinError::Corrupt`] if its contents are not well-formed TOML
    /// matching the `[pins]` table shape, or [`PinError::MalformedHash`] if
    /// any entry's hash is not a well-formed digest.
    pub fn load(path: &Path) -> Result<Self, PinError> {
        let bytes = match read_bounded(path, usize::try_from(MAX_PINS_FILE_BYTES).unwrap_or(usize::MAX)) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(Self::default()),
            Err(ReadError::TooLarge { bytes, .. }) => {
                return Err(PinError::TooLarge {
                    path: path.display().to_string(),
                    bytes,
                    max: MAX_PINS_FILE_BYTES,
                });
            }
            Err(ReadError::Other(reason)) => {
                return Err(PinError::Read {
                    path: path.display().to_string(),
                    reason,
                });
            }
        };
        let raw = String::from_utf8(bytes).map_err(|e| PinError::Read {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        let file: PinsFile = toml::from_str(&raw).map_err(|e| PinError::Corrupt {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        Self::from_pairs(file.pins)
    }

    /// Persists this pin set to `path` as `pins.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`PinError::Write`] if serialization or the filesystem write
    /// fails.
    pub fn save(&self, path: &Path) -> Result<(), PinError> {
        let file = PinsFile { pins: self.pins.clone() };
        let raw = toml::to_string_pretty(&file).map_err(|e| PinError::Write {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        write_atomic(path, raw.as_bytes()).map_err(|reason| PinError::Write {
            path: path.display().to_string(),
            reason,
        })
    }

    /// Records (or replaces) the pin for `pattern`.
    ///
    /// # Errors
    ///
    /// Returns [`PinError::MalformedHash`] if `hash` is not a well-formed
    /// 64-character lowercase hex digest.
    pub fn insert(&mut self, pattern: impl Into<String>, hash: impl Into<String>) -> Result<(), PinError> {
        let pattern = pattern.into();
        let hash = hash.into();
        if !is_well_formed_hash(&hash) {
            return Err(PinError::MalformedHash { pattern, hash });
        }
        self.pins.insert(pattern, hash);
        Ok(())
    }

    /// Returns the pinned hash for `pattern`, if any.
    #[must_use]
    pub fn get(&self, pattern: &str) -> Option<&str> {
        self.pins.get(pattern).map(String::as_str)
    }

    /// Returns the number of patterns this set pins.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// Returns `true` if this set pins no patterns.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    /// Returns an iterator over `(pattern_name, hash)` pairs, in name order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pins.iter().map(|(name, hash)| (name.as_str(), hash.as_str()))
    }
}

/// The outcome of resolving a [`Pattern`] against a [`PinSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinStatus {
    /// The pattern's current content-hash matches its recorded pin.
    Pinned {
        /// The matching hash (recorded pin == current content hash).
        hash: String,
    },
    /// No pin is recorded for this pattern at all.
    Unpinned {
        /// The pattern's current content-hash (nothing to compare it to).
        computed_hash: String,
    },
    /// A pin IS recorded for this pattern, but its content-hash no longer
    /// matches — the pattern's body changed since it was pinned. Treated as
    /// strictly more dangerous than plain [`PinStatus::Unpinned`] (someone
    /// once vouched for this content and it has since silently changed), so
    /// it is refused in a gate context exactly like `Unpinned` — see
    /// [`crate::runner::gate_check`].
    Drifted {
        /// The hash recorded in the pin set.
        pinned_hash: String,
        /// The pattern's current (different) content-hash.
        actual_hash: String,
    },
}

impl PinStatus {
    /// Returns `true` only for [`PinStatus::Pinned`].
    #[must_use]
    pub fn is_pinned(&self) -> bool {
        matches!(self, Self::Pinned { .. })
    }

    /// Returns the hash relevant to this run: the matching pin for
    /// `Pinned`, the freshly computed hash for `Unpinned`, or the pattern's
    /// current (drifted-away-from-pin) hash for `Drifted`.
    #[must_use]
    pub fn hash(&self) -> &str {
        match self {
            Self::Pinned { hash } => hash,
            Self::Unpinned { computed_hash } => computed_hash,
            Self::Drifted { actual_hash, .. } => actual_hash,
        }
    }

    /// The receipt-facing coarse provenance label: `"pinned"` once
    /// source-verified, `"advisory"` otherwise — the P5
    /// advisory-until-source-verified law's two-state vocabulary. A
    /// pattern's receipt is never silently upgraded to look pinned just
    /// because it once was.
    #[must_use]
    pub fn provenance_label(&self) -> &'static str {
        if self.is_pinned() {
            "pinned"
        } else {
            "advisory"
        }
    }

    /// A finer-grained diagnostic label distinguishing "never pinned" from
    /// "pinned once, content has since drifted" — always recorded as a
    /// SEPARATE evidence entry from [`Self::provenance_label`], so a
    /// drifted pattern's receipt carries both the honest coarse
    /// `provenance = advisory` and the sharper `pin_state = drifted` signal
    /// for auditors.
    #[must_use]
    pub fn pin_state(&self) -> &'static str {
        match self {
            Self::Pinned { .. } => "pinned",
            Self::Unpinned { .. } => "unpinned",
            Self::Drifted { .. } => "drifted",
        }
    }
}

/// Resolves `pattern` against `pins`: computes the pattern's current
/// content-hash and compares it against any recorded pin.
#[must_use]
pub fn resolve(pattern: &Pattern, pins: &PinSet) -> PinStatus {
    let actual = pattern.content_hash();
    match pins.get(pattern.name()) {
        Some(pinned) if pinned == actual => PinStatus::Pinned { hash: actual },
        Some(pinned) => PinStatus::Drifted {
            pinned_hash: pinned.to_string(),
            actual_hash: actual,
        },
        None => PinStatus::Unpinned { computed_hash: actual },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{resolve, PinError, PinSet, PinStatus};
    use crate::pattern::Pattern;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_path(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("ll-fabric-pins-test-{label}-{n}-{}.toml", std::process::id()))
    }

    fn cleanup(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn new_pin_set_is_empty() {
        let pins = PinSet::new();
        assert!(pins.is_empty());
        assert_eq!(pins.len(), 0);
    }

    #[test]
    fn from_pairs_accepts_well_formed_hashes() {
        let hash = "a".repeat(64);
        let pins = PinSet::from_pairs([("summarize", hash.clone())]).expect("valid");
        assert_eq!(pins.get("summarize"), Some(hash.as_str()));
        assert_eq!(pins.len(), 1);
    }

    #[test]
    fn from_pairs_rejects_malformed_hash() {
        let err = PinSet::from_pairs([("summarize", "not-a-hash")]).expect_err("must fail");
        assert_eq!(
            err,
            PinError::MalformedHash {
                pattern: "summarize".to_string(),
                hash: "not-a-hash".to_string()
            }
        );
    }

    #[test]
    fn insert_records_a_new_pin() {
        let mut pins = PinSet::new();
        pins.insert("summarize", "b".repeat(64)).expect("valid hash");
        assert_eq!(pins.get("summarize"), Some("b".repeat(64).as_str()));
    }

    #[test]
    fn insert_rejects_malformed_hash() {
        let mut pins = PinSet::new();
        let err = pins.insert("summarize", "short").expect_err("must fail");
        assert_eq!(
            err,
            PinError::MalformedHash {
                pattern: "summarize".to_string(),
                hash: "short".to_string()
            }
        );
    }

    #[test]
    fn insert_replaces_an_existing_pin() {
        let mut pins = PinSet::new();
        pins.insert("summarize", "a".repeat(64)).expect("valid");
        pins.insert("summarize", "b".repeat(64)).expect("valid");
        assert_eq!(pins.get("summarize"), Some("b".repeat(64).as_str()));
        assert_eq!(pins.len(), 1);
    }

    #[test]
    fn get_returns_none_for_unknown_pattern() {
        let pins = PinSet::new();
        assert_eq!(pins.get("nope"), None);
    }

    #[test]
    fn iter_yields_pairs_in_name_order() {
        let mut pins = PinSet::new();
        pins.insert("zeta", "a".repeat(64)).expect("valid");
        pins.insert("alpha", "b".repeat(64)).expect("valid");
        let names: Vec<&str> = pins.iter().map(|(name, _)| name).collect();
        assert_eq!(names, vec!["alpha", "zeta"]);
    }

    #[test]
    fn load_of_missing_file_returns_empty_set() {
        let path = unique_path("missing");
        let pins = PinSet::load(&path).expect("missing file is not an error");
        assert!(pins.is_empty());
    }

    #[test]
    fn save_then_load_round_trips() {
        let path = unique_path("roundtrip");
        let mut pins = PinSet::new();
        pins.insert("summarize", "c".repeat(64)).expect("valid");
        pins.insert("extract_wisdom", "d".repeat(64)).expect("valid");
        pins.save(&path).expect("save succeeds");
        let loaded = PinSet::load(&path).expect("load succeeds");
        cleanup(&path);
        assert_eq!(loaded, pins);
    }

    #[test]
    fn load_rejects_malformed_toml() {
        let path = unique_path("corrupt");
        std::fs::write(&path, "not valid toml {{{").expect("writes garbage");
        let err = PinSet::load(&path).expect_err("must fail");
        cleanup(&path);
        assert!(matches!(err, PinError::Corrupt { .. }));
    }

    #[test]
    fn load_rejects_malformed_hash_entry() {
        let path = unique_path("badhash");
        std::fs::write(&path, "[pins]\nsummarize = \"too-short\"\n").expect("writes file");
        let err = PinSet::load(&path).expect_err("must fail");
        cleanup(&path);
        assert!(matches!(err, PinError::MalformedHash { .. }));
    }

    #[test]
    fn load_rejects_a_file_exceeding_the_byte_cap_before_ever_reading_it() {
        // P3-ratified "cap sizes" law: an oversized pins.toml is refused via
        // the already-open descriptor's metadata, before any bounded read or
        // TOML parse is attempted.
        let path = unique_path("oversize");
        let oversized = "#".repeat(usize::try_from(super::MAX_PINS_FILE_BYTES).expect("fits usize") + 1);
        std::fs::write(&path, &oversized).expect("writes oversized file");
        let err = PinSet::load(&path).expect_err("must fail");
        cleanup(&path);
        match err {
            PinError::TooLarge { bytes, max, .. } => {
                assert_eq!(max, super::MAX_PINS_FILE_BYTES);
                assert!(bytes > max, "bytes={bytes} max={max}");
            }
            other => panic!("expected PinError::TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn load_accepts_a_file_exactly_at_the_byte_cap() {
        // Proves the cap is `>`, not `>=`: a pins file exactly at
        // MAX_PINS_FILE_BYTES must still load normally.
        let path = unique_path("exactcap");
        let mut body = "[pins]\n".to_string();
        let target = usize::try_from(super::MAX_PINS_FILE_BYTES).expect("fits usize");
        while body.len() < target {
            body.push('#');
            body.push('\n');
        }
        body.truncate(target);
        std::fs::write(&path, &body).expect("writes file at exactly the cap");
        assert_eq!(std::fs::metadata(&path).expect("metadata").len(), super::MAX_PINS_FILE_BYTES);
        let result = PinSet::load(&path);
        cleanup(&path);
        assert!(!matches!(result, Err(PinError::TooLarge { .. })), "a file exactly at the cap must not be refused as too-large: {result:?}");
    }

    #[test]
    fn load_accepts_empty_pins_table() {
        let path = unique_path("emptytable");
        std::fs::write(&path, "[pins]\n").expect("writes file");
        let pins = PinSet::load(&path).expect("loads");
        cleanup(&path);
        assert!(pins.is_empty());
    }

    #[test]
    fn load_accepts_file_with_no_pins_key_at_all() {
        let path = unique_path("nokey");
        std::fs::write(&path, "# empty document\n").expect("writes file");
        let pins = PinSet::load(&path).expect("loads (default empty table)");
        cleanup(&path);
        assert!(pins.is_empty());
    }

    #[test]
    fn resolve_reports_pinned_when_hash_matches() {
        let pattern = Pattern::new("summarize", "the body").expect("valid");
        let mut pins = PinSet::new();
        pins.insert("summarize", pattern.content_hash()).expect("valid");
        let status = resolve(&pattern, &pins);
        assert!(status.is_pinned());
        assert_eq!(status.hash(), pattern.content_hash());
        assert_eq!(status.provenance_label(), "pinned");
        assert_eq!(status.pin_state(), "pinned");
    }

    #[test]
    fn resolve_reports_unpinned_when_no_entry_exists() {
        let pattern = Pattern::new("summarize", "the body").expect("valid");
        let pins = PinSet::new();
        let status = resolve(&pattern, &pins);
        assert!(!status.is_pinned());
        assert_eq!(status.hash(), pattern.content_hash());
        assert_eq!(status.provenance_label(), "advisory");
        assert_eq!(status.pin_state(), "unpinned");
    }

    #[test]
    fn resolve_reports_drifted_when_pin_no_longer_matches() {
        let pattern = Pattern::new("summarize", "new body").expect("valid");
        let mut pins = PinSet::new();
        pins.insert("summarize", "f".repeat(64)).expect("valid");
        let status = resolve(&pattern, &pins);
        assert!(!status.is_pinned());
        assert_eq!(status.provenance_label(), "advisory");
        assert_eq!(status.pin_state(), "drifted");
        match status {
            PinStatus::Drifted { pinned_hash, actual_hash } => {
                assert_eq!(pinned_hash, "f".repeat(64));
                assert_eq!(actual_hash, pattern.content_hash());
            }
            other => panic!("expected Drifted, got {other:?}"),
        }
    }

    #[test]
    fn resolve_is_deterministic() {
        let pattern = Pattern::new("summarize", "the body").expect("valid");
        let pins = PinSet::new();
        assert_eq!(resolve(&pattern, &pins), resolve(&pattern, &pins));
    }

    #[test]
    fn pin_set_equality_is_structural() {
        let mut a = PinSet::new();
        a.insert("x", "1".repeat(64)).expect("valid");
        let mut b = PinSet::new();
        b.insert("x", "1".repeat(64)).expect("valid");
        assert_eq!(a, b);
    }
}
