//! [`ProfileError`] — the single error type for [`crate::profiles`]'s pack
//! resolution ([`crate::profiles::resolve`]), editor lookup
//! ([`crate::profiles::editor`]), and apply/revert local-file store
//! ([`crate::profiles::store`]).

use thiserror::Error;

/// The single error type every fallible [`crate::profiles`] operation
/// returns.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfileError {
    /// `pack_id` does not name one of the five known packs.
    #[error("unknown keymap pack id '{0}' (known packs: lattice-gold, zellij-native, tmux-compat, vim-first, mouse-first)")]
    UnknownPack(String),
    /// `editor` does not name one of the three known editors.
    #[error("unknown editor '{0}' (known editors: nvim, lazygit, tmux)")]
    UnknownEditor(String),
    /// A file under `.lattice/keymap/` exists but could not be read (a
    /// missing file is never this variant — an absent config file falls
    /// through the resolution precedence instead; see
    /// [`crate::profiles::resolve`]'s module docs).
    #[error("failed to read '{path}': {reason}")]
    Read {
        /// The path that failed to read.
        path: String,
        /// The underlying I/O failure, rendered for a human.
        reason: String,
    },
    /// A file under `.lattice/keymap/` was read but did not parse as
    /// well-formed TOML matching its expected shape.
    #[error("failed to parse '{path}' as TOML: {reason}")]
    Parse {
        /// The path that failed to parse.
        path: String,
        /// The underlying parse failure, rendered for a human.
        reason: String,
    },
    /// A file under `.lattice/keymap/` could not be written.
    #[error("failed to write '{path}': {reason}")]
    Write {
        /// The path that failed to write.
        path: String,
        /// The underlying I/O failure, rendered for a human.
        reason: String,
    },
    /// `lattice keymap revert` was called with no captured prior state
    /// (either no `apply` has ever run under this `base_dir`, or a prior
    /// `revert` already consumed the captured state — [`crate::profiles::store`]'s
    /// single-level-undo law).
    #[error("no prior keymap state recorded -- nothing to revert (run 'lattice keymap apply <pack>' first)")]
    NoPriorState,
    /// A `.lattice/keymap/` write target (`active.toml`/`prior.toml`) is a
    /// symlink rather than a regular file or an absent path. Refused rather
    /// than followed: a hostile repo could pre-place the symlink to redirect
    /// the write outside `.lattice/keymap/` (e.g. onto `~/.ssh/config`).
    #[error("refusing to write '{path}': target is a symlink, not a regular file")]
    UnsafeTarget {
        /// The path whose existing entry is a symlink.
        path: String,
    },
    /// Minting or appending the apply/revert receipt failed at the
    /// `ll-core` layer.
    #[error(transparent)]
    Core(#[from] ll_core::CoreError),
}

#[cfg(test)]
mod tests {
    use super::ProfileError;

    #[test]
    fn unknown_pack_display_names_the_offending_value() {
        let err = ProfileError::UnknownPack("ghost-pack".to_string());
        let text = err.to_string();
        assert!(text.contains("ghost-pack"));
        assert!(text.contains("lattice-gold"));
    }

    #[test]
    fn unknown_editor_display_names_the_offending_value() {
        let err = ProfileError::UnknownEditor("emacs".to_string());
        let text = err.to_string();
        assert!(text.contains("emacs"));
        assert!(text.contains("nvim"));
    }

    #[test]
    fn read_error_names_path_and_reason() {
        let err = ProfileError::Read {
            path: "/tmp/x".to_string(),
            reason: "permission denied".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("/tmp/x"));
        assert!(text.contains("permission denied"));
    }

    #[test]
    fn parse_error_names_path_and_reason() {
        let err = ProfileError::Parse {
            path: "config.toml".to_string(),
            reason: "unexpected token".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("config.toml"));
        assert!(text.contains("unexpected token"));
    }

    #[test]
    fn write_error_names_path_and_reason() {
        let err = ProfileError::Write {
            path: "active.toml".to_string(),
            reason: "disk full".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("active.toml"));
        assert!(text.contains("disk full"));
    }

    #[test]
    fn no_prior_state_display_names_the_remedy() {
        let text = ProfileError::NoPriorState.to_string();
        assert!(text.contains("nothing to revert"));
        assert!(text.contains("apply"));
    }

    #[test]
    fn unsafe_target_display_names_the_path_and_refuses() {
        let err = ProfileError::UnsafeTarget {
            path: "active.toml".to_string(),
        };
        let text = err.to_string();
        assert!(text.contains("active.toml"));
        assert!(text.contains("refusing"));
        assert!(text.contains("symlink"));
    }

    #[test]
    fn core_error_converts_via_from() {
        let source = ll_core::CoreError::EmptyChain;
        let err: ProfileError = source.clone().into();
        assert_eq!(err, ProfileError::Core(source));
    }

    #[test]
    fn distinct_variants_are_not_equal() {
        let a = ProfileError::UnknownPack("x".to_string());
        let b = ProfileError::UnknownEditor("x".to_string());
        assert_ne!(a, b);
    }

    #[test]
    fn same_variant_same_payload_is_equal() {
        assert_eq!(ProfileError::NoPriorState, ProfileError::NoPriorState);
    }
}
