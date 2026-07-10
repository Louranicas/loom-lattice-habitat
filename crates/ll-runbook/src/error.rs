//! The single error type returned by every fallible `ll-runbook` operation:
//! TOML parse failures, indexer filesystem errors, [`ll_core::CoreError`]
//! propagated from a composed [`ll_core::ReceiptChain`]/[`ll_core::LatticeReceipt`]
//! call, and arm-evidence construction failures.
//!
//! `ll-runbook` deliberately has no dependency on `thiserror` (the P5 build
//! contract restricts this crate to `std` + `serde`/`serde_json`/`toml` +
//! intra-workspace crates) — [`std::fmt::Display`] and [`std::error::Error`]
//! are implemented by hand below.

/// The single error type returned by every fallible `ll-runbook` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunbookError {
    /// The input text exceeded `parse::MAX_RUNBOOK_BYTES` — refused before
    /// the TOML parser ever ran, so an oversized hostile document cannot
    /// force parser/memory amplification work (P3-ratified "cap sizes"
    /// law).
    TooLarge {
        /// The source this document came from (a file path or a caller
        /// label such as `"inline-fixture"`).
        source: String,
        /// The offending text's actual byte length.
        bytes: usize,
        /// The cap that was exceeded.
        max: usize,
    },
    /// The input text was not well-formed TOML at all (the document could
    /// not even be parsed into a value tree, let alone checked field by
    /// field). Distinct from a missing-field finding, which requires a
    /// parseable document.
    TomlSyntax {
        /// The source this document came from (a file path or a caller
        /// label such as `"inline-fixture"`).
        source: String,
        /// The underlying `toml` crate's error message.
        message: String,
    },
    /// A filesystem operation the indexer performed (reading a directory or
    /// a file) failed.
    Io {
        /// The path the operation was attempted against.
        path: String,
        /// The underlying [`std::io::Error`]'s message.
        message: String,
    },
    /// An error propagated from a composed `ll-core` call (receipt
    /// construction, chain append, or timestamp validation).
    Core(ll_core::CoreError),
    /// An [`crate::fsm::ArmEvidence`] constructor argument was blank or, for
    /// the `ts` field, not a well-formed `lattice.receipt.v1` timestamp.
    InvalidArmEvidence {
        /// The offending field name (`"step_id"`, `"approver"`,
        /// `"arming_ref"`, or `"ts"`).
        field: &'static str,
    },
    /// A runbook's declared `receipt.action` contained a Unicode control
    /// character (CR/LF/NUL/ESC/etc.) and was refused before it could be
    /// passed through verbatim to [`ll_core::LatticeReceipt::new`] (Finding
    /// 4: a document-author-derived component must never be able to forge
    /// a fake log/receipt line or corrupt downstream rendering of the
    /// hash-chained receipt stream).
    InvalidReceiptAction {
        /// The offending `receipt.action` value (may itself contain the
        /// control character(s) being reported; this is a diagnostic
        /// message only, never re-embedded into a receipt).
        action: String,
    },
}

impl std::fmt::Display for RunbookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { source, bytes, max } => {
                write!(f, "'{source}' is {bytes} bytes, exceeding the {max}-byte cap")
            }
            Self::TomlSyntax { source, message } => {
                write!(f, "'{source}' is not well-formed TOML: {message}")
            }
            Self::Io { path, message } => write!(f, "IO error at '{path}': {message}"),
            Self::Core(inner) => write!(f, "ll-core error: {inner}"),
            Self::InvalidArmEvidence { field } => {
                write!(f, "arm evidence field '{field}' is blank or malformed")
            }
            Self::InvalidReceiptAction { action } => {
                write!(f, "receipt action '{action}' contains a control character and cannot be embedded in a receipt")
            }
        }
    }
}

impl std::error::Error for RunbookError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(inner) => Some(inner),
            Self::TooLarge { .. }
            | Self::TomlSyntax { .. }
            | Self::Io { .. }
            | Self::InvalidArmEvidence { .. }
            | Self::InvalidReceiptAction { .. } => None,
        }
    }
}

impl From<ll_core::CoreError> for RunbookError {
    fn from(value: ll_core::CoreError) -> Self {
        Self::Core(value)
    }
}

#[cfg(test)]
mod tests {
    use super::RunbookError;
    use ll_core::CoreError;

    #[test]
    fn too_large_display_includes_source_bytes_and_cap() {
        let err = RunbookError::TooLarge {
            source: "huge.toml".to_string(),
            bytes: 999_999,
            max: 262_144,
        };
        let text = err.to_string();
        assert!(text.contains("huge.toml"));
        assert!(text.contains("999999"));
        assert!(text.contains("262144"));
    }

    #[test]
    fn source_is_none_for_too_large_variant() {
        use std::error::Error as _;
        let err = RunbookError::TooLarge {
            source: "x".to_string(),
            bytes: 1,
            max: 1,
        };
        assert!(err.source().is_none());
    }

    #[test]
    fn toml_syntax_display_includes_source_and_message() {
        let err = RunbookError::TomlSyntax {
            source: "stack-recover.toml".to_string(),
            message: "expected an equals sign".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("stack-recover.toml"));
        assert!(text.contains("expected an equals sign"));
    }

    #[test]
    fn io_display_includes_path_and_message() {
        let err = RunbookError::Io {
            path: "/runbooks".to_string(),
            message: "permission denied".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("/runbooks"));
        assert!(text.contains("permission denied"));
    }

    #[test]
    fn core_display_wraps_inner_message() {
        let err = RunbookError::Core(CoreError::MissingField { field: "actor" });
        assert!(err.to_string().contains("actor"));
    }

    #[test]
    fn invalid_arm_evidence_display_names_field() {
        let err = RunbookError::InvalidArmEvidence { field: "ts" };
        assert!(err.to_string().contains("ts"));
    }

    #[test]
    fn from_core_error_wraps_variant() {
        let core_err = CoreError::EmptyChain;
        let wrapped: RunbookError = core_err.clone().into();
        assert_eq!(wrapped, RunbookError::Core(core_err));
    }

    #[test]
    fn source_returns_inner_core_error_for_core_variant() {
        use std::error::Error as _;
        let err = RunbookError::Core(CoreError::EmptyChain);
        assert!(err.source().is_some());
    }

    #[test]
    fn source_is_none_for_toml_syntax_variant() {
        use std::error::Error as _;
        let err = RunbookError::TomlSyntax {
            source: "x".to_string(),
            message: "y".to_string(),
        };
        assert!(err.source().is_none());
    }

    #[test]
    fn source_is_none_for_io_variant() {
        use std::error::Error as _;
        let err = RunbookError::Io {
            path: "x".to_string(),
            message: "y".to_string(),
        };
        assert!(err.source().is_none());
    }

    #[test]
    fn source_is_none_for_invalid_arm_evidence_variant() {
        use std::error::Error as _;
        let err = RunbookError::InvalidArmEvidence { field: "ts" };
        assert!(err.source().is_none());
    }

    #[test]
    fn errors_are_cloneable_and_comparable() {
        let a = RunbookError::InvalidArmEvidence { field: "ts" };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn distinct_variants_are_not_equal() {
        let a = RunbookError::InvalidArmEvidence { field: "ts" };
        let b = RunbookError::InvalidArmEvidence { field: "step_id" };
        assert_ne!(a, b);
    }
}
