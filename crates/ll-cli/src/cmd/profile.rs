//! `lattice profile <verb>` — the P6/T6.1 keymap-pack resolution noun
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §2: `lattice profile detect`).
//!
//! Like `cmd::just`/`cmd::runbook`/`cmd::fabric`, this noun never touches
//! the daemon socket: it composes [`crate::profiles::resolve::resolve`]
//! (the keymap SSOT's pure resolution core, [`crate::profiles`]) directly
//! over `<cwd>/.lattice/keymap/config.toml` + the `LATTICE_KEYMAP_PACK`
//! environment variable. This leaf is a thin positive-delegation wrapper
//! (the P5-3 carry-forward law, `SPEC` §4): every branch below reaches the
//! real resolver, never a canned/stub response — see this module's own
//! tests, which vary purely by real filesystem fixtures.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;

use crate::profiles::resolve::{resolve, RealEnv};

/// Exit code for a resolution failure (an explicitly-set env var or config
/// value that does not name a known pack, or an unreadable/malformed
/// config file) — the same usage/IO-error convention `cmd::just`/
/// `cmd::fabric`/`cmd::runbook` already established.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// `lattice profile <verb>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum ProfileAction {
    /// Resolve the active keymap pack from `LATTICE_KEYMAP_PACK` /
    /// `.lattice/keymap/config.toml` / the built-in default, and report
    /// which source decided it.
    Detect,
}

/// Runs `lattice profile <verb>` against the current working directory.
#[must_use]
pub fn run(action: ProfileAction) -> ExitCode {
    run_with_dir(Path::new("."), action)
}

/// The base-directory-parameterized implementation (mirrors
/// `cmd::fabric::run_with_dir`'s "no global chdir" law) this module's own
/// hermetic tests drive directly.
fn run_with_dir(base_dir: &Path, action: ProfileAction) -> ExitCode {
    match action {
        ProfileAction::Detect => run_detect(base_dir),
    }
}

fn run_detect(base_dir: &Path) -> ExitCode {
    match resolve(base_dir, &RealEnv) {
        Ok(resolved) => {
            println!("pack={} source={}", resolved.pack_id().as_str(), resolved.source());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice profile detect: {err}");
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{run_with_dir, ProfileAction, USAGE_ERROR_EXIT_CODE};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-profile-test-{label}-{n}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn write_config(root: &std::path::Path, pack: &str) {
        let dir = root.join(".lattice").join("keymap");
        fs::create_dir_all(&dir).expect("create config dir");
        fs::write(dir.join("config.toml"), format!("[keymap]\npack = \"{pack}\"\n")).expect("write config");
    }

    fn code_str(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(std::process::ExitCode::SUCCESS)
    }

    fn usage_error() -> String {
        code_str(std::process::ExitCode::from(USAGE_ERROR_EXIT_CODE))
    }

    // ---- proof of real (non-stub) delegation: behavior varies with real
    // filesystem fixtures, which a `not_implemented`-style stub could not
    // produce (the P5-3 carry-forward law, SPEC §4). ---------------------

    #[test]
    fn detect_succeeds_over_an_empty_directory_default_resolution() {
        let dir = scratch_dir("detect-default");
        let code = run_with_dir(&dir, ProfileAction::Detect);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn detect_succeeds_when_a_valid_config_file_names_a_known_pack() {
        let dir = scratch_dir("detect-valid-config");
        write_config(&dir, "vim-first");
        let code = run_with_dir(&dir, ProfileAction::Detect);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn detect_fails_when_the_config_file_names_an_unknown_pack() {
        let dir = scratch_dir("detect-unknown-pack");
        write_config(&dir, "ghost-pack");
        let code = run_with_dir(&dir, ProfileAction::Detect);
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn detect_fails_when_the_config_file_is_malformed_toml() {
        let dir = scratch_dir("detect-malformed-config");
        let config_dir = dir.join(".lattice").join("keymap");
        fs::create_dir_all(&config_dir).expect("mkdir");
        fs::write(config_dir.join("config.toml"), "not valid toml [[[").expect("write");
        let code = run_with_dir(&dir, ProfileAction::Detect);
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn detect_succeeds_for_every_known_pack_named_by_the_config_file() {
        for id in crate::profiles::pack::PackId::ALL {
            let dir = scratch_dir(&format!("detect-roundtrip-{}", id.as_str()));
            write_config(&dir, id.as_str());
            let code = run_with_dir(&dir, ProfileAction::Detect);
            assert_eq!(code_str(code), success(), "pack {}", id.as_str());
        }
    }

    // ---- ProfileAction plumbing ------------------------------------------------

    #[test]
    fn profile_action_variants_are_equatable() {
        assert_eq!(ProfileAction::Detect, ProfileAction::Detect);
    }

    #[test]
    fn profile_action_is_copy() {
        let action = ProfileAction::Detect;
        let copied = action;
        assert_eq!(action, copied);
    }
}
