//! Unified error type for `ll-just`: `just --dump` JSON parsing,
//! `provenance.toml` (de)serialization, classifier lookups, and run-path
//! failures (composing [`ll_core::CoreError`] rather than re-deriving a
//! second receipt-validation error family, per P5 law 1).

use thiserror::Error;

/// The single error type returned by every fallible `ll-just` operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JustError {
    /// The supplied `just --dump --dump-format json` text exceeded
    /// `dump::MAX_DUMP_JSON_BYTES` — refused before the JSON parser ever
    /// ran, so an oversized/hostile dump cannot force parser/memory
    /// amplification work (P3-ratified "cap sizes" law).
    #[error("just --dump JSON is {bytes} bytes, exceeding the {max}-byte cap")]
    TooLarge {
        /// The offending text's actual byte length.
        bytes: usize,
        /// The cap that was exceeded.
        max: usize,
    },
    /// The supplied text was not well-formed JSON at all.
    #[error("failed to parse just --dump JSON: {0}")]
    InvalidJson(String),
    /// The parsed JSON was missing a field this crate requires.
    #[error("just --dump JSON is missing required field '{0}'")]
    MissingField(&'static str),
    /// The parsed JSON had a field present but shaped differently than any
    /// `just --dump --dump-format json` output this crate has observed.
    #[error("just --dump JSON has an unexpected shape: {0}")]
    UnexpectedShape(String),
    /// The supplied text was not well-formed `provenance.toml`.
    #[error("failed to parse provenance TOML: {0}")]
    InvalidToml(String),
    /// A [`crate::provenance::DumpProvenance`] failed to serialize back to
    /// TOML (only possible for pathological inputs the `toml` crate itself
    /// rejects).
    #[error("failed to serialize provenance TOML: {0}")]
    TomlSerialize(String),
    /// A caller asked to classify or run a recipe name absent from the
    /// dump.
    #[error("recipe '{0}' is not present in this justfile dump")]
    UnknownRecipe(String),
    /// A raw string did not match any of the six canonical class wire
    /// strings.
    #[error("invalid ll-just class '{0}'")]
    InvalidClass(String),
    /// A [`crate::classify::Class::Unknown`] recipe was asked for a run
    /// path — structurally forbidden (fail-closed): an unknown recipe never
    /// runs.
    #[error("recipe '{recipe}' classified unknown: no run path exists for it (fail-closed)")]
    UnknownNeverRuns {
        /// The recipe that was refused a run path.
        recipe: String,
    },
    /// A [`crate::classify::Class::Mutating`] or
    /// [`crate::classify::Class::Armed`] recipe's run was attempted through
    /// an [`crate::run::AdmissionGate`] that refused it.
    #[error("recipe '{recipe}' (class {class}) was refused by the admission gate")]
    RefusedByAdmission {
        /// The recipe whose run was refused.
        recipe: String,
        /// The recipe's classified class.
        class: crate::classify::Class,
    },
    /// Composing [`ll_core::ReceiptChain::append`] or
    /// [`ll_core::LatticeReceipt::new`] failed.
    #[error("receipt error: {0}")]
    Receipt(#[from] ll_core::CoreError),
    /// A recipe name contained a Unicode control character (CR/LF/NUL/ESC/
    /// etc.) and was refused before it could be embedded verbatim into a
    /// receipt `action` string (Finding 4: a caller-derived component must
    /// never be able to forge a fake log/receipt line or corrupt downstream
    /// rendering of the hash-chained receipt stream).
    #[error("recipe name '{recipe_name}' contains a control character and cannot be embedded in a receipt action")]
    InvalidRecipeName {
        /// The offending recipe name (may itself contain the control
        /// character(s) being reported; this is a diagnostic message only,
        /// never re-embedded into a receipt).
        recipe_name: String,
    },
}
