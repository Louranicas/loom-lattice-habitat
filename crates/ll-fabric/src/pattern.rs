//! A [`Pattern`]: one named prompt template loaded from
//! `.lattice/fabric/patterns` (or supplied in-memory for hermetic tests).
//!
//! A pattern's identity is its `name` (the stable key a caller asks for and
//! a `pins.toml` entry pins); its content-hash ([`Pattern::content_hash`])
//! is computed over its `body` bytes via [`crate::hashutil::content_hash`],
//! never a second hash implementation.

use thiserror::Error;

use crate::hashutil::content_hash;

/// Maximum pattern name length. Pattern names are a fabric-local concept
/// (not a cross-lattice `ll_core::BayId`/`LoomId`), so this crate defines
/// its own small identifier discipline rather than depending on `ll-core`'s
/// typed-identifier machinery for a name that never leaves this crate's
/// boundary.
pub const MAX_PATTERN_NAME_LEN: usize = 128;

/// A malformed [`Pattern`] name or body.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PatternError {
    /// The pattern name was empty.
    #[error("pattern name must not be empty")]
    EmptyName,
    /// The pattern name exceeded [`MAX_PATTERN_NAME_LEN`].
    #[error("pattern name '{value}' exceeds max length {max} (got {len})")]
    NameTooLong {
        /// The offending raw name.
        value: String,
        /// The name's actual length in bytes.
        len: usize,
        /// The maximum permitted length.
        max: usize,
    },
    /// The pattern name's first character was not ASCII alphanumeric.
    #[error("pattern name '{0}' must start with an ASCII alphanumeric character")]
    InvalidNameStart(String),
    /// The pattern name contained a character outside the allowed charset
    /// (ASCII alphanumeric, `-`, `_`).
    #[error("pattern name '{value}' contains disallowed character '{ch}' at byte offset {pos}")]
    InvalidNameChar {
        /// The offending raw name.
        value: String,
        /// The disallowed character.
        ch: char,
        /// Byte offset of the disallowed character within `value`.
        pos: usize,
    },
    /// The pattern body was empty or whitespace-only.
    #[error("pattern '{0}' has an empty (or whitespace-only) body")]
    EmptyBody(String),
}

/// Validates the `ll-fabric` pattern-name charset rule: 1-128 bytes,
/// starting with an ASCII alphanumeric character, containing only ASCII
/// alphanumerics plus `-`/`_`.
///
/// # Errors
///
/// Returns [`PatternError`] if `raw` is empty, exceeds
/// [`MAX_PATTERN_NAME_LEN`], starts with a non-alphanumeric character, or
/// contains a character outside the allowed charset.
pub fn validate_pattern_name(raw: &str) -> Result<(), PatternError> {
    if raw.is_empty() {
        return Err(PatternError::EmptyName);
    }
    if raw.len() > MAX_PATTERN_NAME_LEN {
        return Err(PatternError::NameTooLong {
            value: raw.to_string(),
            len: raw.len(),
            max: MAX_PATTERN_NAME_LEN,
        });
    }
    let starts_alnum = raw.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    if !starts_alnum {
        return Err(PatternError::InvalidNameStart(raw.to_string()));
    }
    if let Some((pos, ch)) = raw.char_indices().find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
    {
        return Err(PatternError::InvalidNameChar {
            value: raw.to_string(),
            ch,
            pos,
        });
    }
    Ok(())
}

/// One named fabric prompt template: a `name` (its stable pinning key) and a
/// `body` (the template text a [`crate::model::ModelInvoker`] renders
/// against caller input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    name: String,
    body: String,
}

impl Pattern {
    /// Builds a new pattern, validating the name charset and rejecting an
    /// empty/whitespace-only body.
    ///
    /// # Errors
    ///
    /// Returns [`PatternError`] if `name` fails
    /// [`validate_pattern_name`], or if `body` is empty or whitespace-only.
    pub fn new(name: impl Into<String>, body: impl Into<String>) -> Result<Self, PatternError> {
        let name = name.into();
        validate_pattern_name(&name)?;
        let body = body.into();
        if body.trim().is_empty() {
            return Err(PatternError::EmptyBody(name));
        }
        Ok(Self { name, body })
    }

    /// Returns this pattern's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns this pattern's body text.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Returns this pattern's content-hash: the canonical [`content_hash`]
    /// of its `body`'s UTF-8 bytes.
    #[must_use]
    pub fn content_hash(&self) -> String {
        content_hash(self.body.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{validate_pattern_name, Pattern, PatternError, MAX_PATTERN_NAME_LEN};

    #[test]
    fn new_accepts_simple_name_and_body() {
        let p = Pattern::new("summarize", "You are a summarizer.").expect("valid pattern");
        assert_eq!(p.name(), "summarize");
        assert_eq!(p.body(), "You are a summarizer.");
    }

    #[test]
    fn new_accepts_hyphen_and_underscore_in_name() {
        assert!(Pattern::new("extract-wisdom", "body").is_ok());
        assert!(Pattern::new("extract_wisdom", "body").is_ok());
    }

    #[test]
    fn new_rejects_empty_name() {
        let err = Pattern::new("", "body").expect_err("must fail");
        assert_eq!(err, PatternError::EmptyName);
    }

    #[test]
    fn new_rejects_name_too_long() {
        let raw = "a".repeat(MAX_PATTERN_NAME_LEN + 1);
        let err = Pattern::new(raw.clone(), "body").expect_err("must fail");
        assert_eq!(
            err,
            PatternError::NameTooLong {
                value: raw.clone(),
                len: raw.len(),
                max: MAX_PATTERN_NAME_LEN
            }
        );
    }

    #[test]
    fn new_accepts_max_length_name() {
        let raw = "a".repeat(MAX_PATTERN_NAME_LEN);
        assert!(Pattern::new(raw, "body").is_ok());
    }

    #[test]
    fn new_rejects_name_starting_with_hyphen() {
        let err = Pattern::new("-bad", "body").expect_err("must fail");
        assert_eq!(err, PatternError::InvalidNameStart("-bad".to_string()));
    }

    #[test]
    fn new_rejects_name_with_whitespace() {
        let err = Pattern::new("bad name", "body").expect_err("must fail");
        assert_eq!(
            err,
            PatternError::InvalidNameChar {
                value: "bad name".to_string(),
                ch: ' ',
                pos: 3
            }
        );
    }

    #[test]
    fn new_rejects_name_with_slash() {
        let err = Pattern::new("bad/name", "body").expect_err("must fail");
        assert_eq!(
            err,
            PatternError::InvalidNameChar {
                value: "bad/name".to_string(),
                ch: '/',
                pos: 3
            }
        );
    }

    #[test]
    fn new_rejects_name_with_dot() {
        // Deliberately stricter than ll_core's identifier charset (which
        // allows `.`): a pattern name doubles as a filename stem
        // (`<name>.pattern.md`), and allowing `.` would let a crafted name
        // collide with the file-extension boundary `scan_dir` parses on.
        assert!(Pattern::new("bad.name", "body").is_err());
    }

    #[test]
    fn new_rejects_empty_body() {
        let err = Pattern::new("name", "").expect_err("must fail");
        assert_eq!(err, PatternError::EmptyBody("name".to_string()));
    }

    #[test]
    fn new_rejects_whitespace_only_body() {
        let err = Pattern::new("name", "   \n\t  ").expect_err("must fail");
        assert_eq!(err, PatternError::EmptyBody("name".to_string()));
    }

    #[test]
    fn content_hash_is_deterministic() {
        let p = Pattern::new("name", "body text").expect("valid");
        assert_eq!(p.content_hash(), p.content_hash());
    }

    #[test]
    fn content_hash_differs_for_different_body() {
        let a = Pattern::new("name", "body a").expect("valid");
        let b = Pattern::new("name", "body b").expect("valid");
        assert_ne!(a.content_hash(), b.content_hash());
    }

    #[test]
    fn content_hash_is_independent_of_name() {
        // Same body, different name: the content-hash is over the BODY
        // only, so two differently-named patterns sharing identical prompt
        // text hash identically (a legitimate "alias" case, not a bug).
        let a = Pattern::new("name-a", "identical body").expect("valid");
        let b = Pattern::new("name-b", "identical body").expect("valid");
        assert_eq!(a.content_hash(), b.content_hash());
    }

    #[test]
    fn content_hash_is_64_lowercase_hex_chars() {
        let p = Pattern::new("name", "body").expect("valid");
        let h = p.content_hash();
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
    }

    #[test]
    fn validate_pattern_name_accepts_all_digits() {
        assert!(validate_pattern_name("123").is_ok());
    }

    #[test]
    fn validate_pattern_name_reports_first_offending_char() {
        let err = validate_pattern_name("ok-ok!bad").expect_err("must fail");
        assert_eq!(
            err,
            PatternError::InvalidNameChar {
                value: "ok-ok!bad".to_string(),
                ch: '!',
                pos: 5
            }
        );
    }

    #[test]
    fn patterns_with_same_name_and_body_are_equal() {
        let a = Pattern::new("name", "body").expect("valid");
        let b = Pattern::new("name", "body").expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn patterns_with_different_bodies_are_not_equal() {
        let a = Pattern::new("name", "body a").expect("valid");
        let b = Pattern::new("name", "body b").expect("valid");
        assert_ne!(a, b);
    }
}
