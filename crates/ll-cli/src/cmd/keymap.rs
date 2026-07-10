//! `lattice keymap <verb>` — the P6/T6.1 keymap SSOT's conflict/apply/
//! revert noun (`SPEC_p6-nav-and-profiles_LL20260708.md` §2: `lattice
//! keymap conflicts --editor <nvim|lazygit|tmux> | apply <pack> | revert`).
//!
//! Like `cmd::just`/`cmd::runbook`/`cmd::fabric`/`cmd::profile`, this noun
//! never touches the daemon socket: `conflicts` composes
//! [`crate::profiles::resolve::resolve`] + [`crate::profiles::conflict::find_conflicts`]
//! directly; `apply`/`revert` compose [`crate::profiles::store::apply`]/
//! [`crate::profiles::store::revert`] directly, minting each receipt into
//! a fresh, one-shot [`ll_core::ReceiptChain`] exactly like `cmd::just`'s
//! own `run --receipt` path. Every branch below reaches the real
//! [`crate::profiles`] implementation, never a canned/stub response (the
//! P5-3 carry-forward law, `SPEC` §4) — this module's own tests prove it
//! by driving real filesystem fixtures and asserting the resulting files/
//! receipts a stub could not produce.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::ReceiptChain;

use crate::profiles::conflict::find_conflicts;
use crate::profiles::editor::Editor;
use crate::profiles::pack::PackId;
use crate::profiles::resolve::{resolve, RealEnv};
use crate::profiles::store;
use crate::timeutil::now_rfc3339;

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot,
/// single-receipt chains use (large enough that no Merkle-checkpoint
/// receipt is ever minted at this volume — mirrors `cmd::just`/
/// `cmd::runbook`/`cmd::fabric`'s own constant).
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error (an unknown `--editor`/pack name, an
/// unreadable/malformed local-file, or `revert` with nothing to revert) —
/// the same convention `cmd::just`/`cmd::fabric`/`cmd::runbook` already
/// established.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// `lattice keymap <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum KeymapAction {
    /// Diff the active keymap pack against `--editor`'s known default
    /// chords, naming every exact colliding chord.
    Conflicts {
        /// The editor to diff against (`nvim`, `lazygit`, or `tmux`).
        #[arg(long)]
        editor: String,
    },
    /// Apply `<pack>` as the active keymap pack: writes
    /// `.lattice/keymap/active.toml` (capturing the prior state for
    /// `revert`) and mints a receipt.
    Apply {
        /// The pack id to apply (`lattice-gold`, `zellij-native`,
        /// `tmux-compat`, `vim-first`, or `mouse-first`).
        pack: String,
    },
    /// Restore the keymap state captured by the most recent `apply`, and
    /// mint a receipt.
    Revert,
}

/// Runs `lattice keymap <verb>` against the current working directory.
#[must_use]
pub fn run(action: KeymapAction) -> ExitCode {
    run_with_dir(Path::new("."), action)
}

/// The base-directory-parameterized implementation (mirrors
/// `cmd::fabric::run_with_dir`'s "no global chdir" law) this module's own
/// hermetic tests drive directly.
fn run_with_dir(base_dir: &Path, action: KeymapAction) -> ExitCode {
    match action {
        KeymapAction::Conflicts { editor } => run_conflicts(base_dir, &editor),
        KeymapAction::Apply { pack } => run_apply(base_dir, &pack),
        KeymapAction::Revert => run_revert(base_dir),
    }
}

fn run_conflicts(base_dir: &Path, editor_raw: &str) -> ExitCode {
    let editor = match Editor::parse(editor_raw) {
        Ok(editor) => editor,
        Err(err) => {
            eprintln!("lattice keymap conflicts: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let resolved = match resolve(base_dir, &RealEnv) {
        Ok(resolved) => resolved,
        Err(err) => {
            eprintln!("lattice keymap conflicts: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let conflicts = find_conflicts(resolved.pack(), editor);
    for conflict in &conflicts {
        println!("CONFLICT {conflict}");
    }
    println!("{} conflict(s) between pack '{}' and editor '{editor}'", conflicts.len(), resolved.pack_id());
    if conflicts.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_apply(base_dir: &Path, pack_raw: &str) -> ExitCode {
    let pack_id = match PackId::parse(pack_raw) {
        Ok(pack_id) => pack_id,
        Err(err) => {
            eprintln!("lattice keymap apply: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let ts = now_rfc3339();
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!("lattice keymap apply: internal: failed to build a receipt chain: {err}");
            return ExitCode::FAILURE;
        }
    };
    match store::apply(base_dir, pack_id, &ts, CLI_ACTOR, &mut chain) {
        Ok(outcome) => {
            let receipt_id = chain.receipts()[outcome.index].id.as_str().to_string();
            let prior = outcome.prior_pack.map_or_else(|| "none".to_string(), |p| p.as_str().to_string());
            println!("APPLIED pack={} prior_pack={prior} receipt_id={receipt_id}", pack_id.as_str());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice keymap apply: {err}");
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

fn run_revert(base_dir: &Path) -> ExitCode {
    let ts = now_rfc3339();
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!("lattice keymap revert: internal: failed to build a receipt chain: {err}");
            return ExitCode::FAILURE;
        }
    };
    match store::revert(base_dir, &ts, CLI_ACTOR, &mut chain) {
        Ok(outcome) => {
            let receipt_id = chain.receipts()[outcome.index].id.as_str().to_string();
            let restored = outcome.restored_pack.map_or_else(|| "none".to_string(), |p| p.as_str().to_string());
            println!("REVERTED restored_pack={restored} receipt_id={receipt_id}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice keymap revert: {err}");
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{run_with_dir, KeymapAction, USAGE_ERROR_EXIT_CODE};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-keymap-test-{label}-{n}-{}", std::process::id()));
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

    fn failure() -> String {
        code_str(std::process::ExitCode::FAILURE)
    }

    fn usage_error() -> String {
        code_str(std::process::ExitCode::from(USAGE_ERROR_EXIT_CODE))
    }

    // ---- conflicts: real delegation, varying by real fixtures ----------------------

    #[test]
    fn conflicts_succeeds_for_the_default_pack_against_nvim_zero_conflicts() {
        let dir = scratch_dir("conflicts-default-nvim");
        let code = run_with_dir(&dir, KeymapAction::Conflicts { editor: "nvim".to_string() });
        // lattice-gold (the default) is designed conflict-free against
        // every studied editor -- see `profiles::pack`'s module docs.
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn conflicts_reports_failure_when_the_active_pack_collides_with_nvim() {
        let dir = scratch_dir("conflicts-vim-first-nvim");
        write_config(&dir, "vim-first");
        let code = run_with_dir(&dir, KeymapAction::Conflicts { editor: "nvim".to_string() });
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn conflicts_succeeds_when_the_active_pack_has_no_collision_with_the_editor() {
        let dir = scratch_dir("conflicts-vim-first-tmux");
        write_config(&dir, "vim-first");
        let code = run_with_dir(&dir, KeymapAction::Conflicts { editor: "tmux".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn conflicts_fails_for_an_unknown_editor() {
        let dir = scratch_dir("conflicts-unknown-editor");
        let code = run_with_dir(&dir, KeymapAction::Conflicts { editor: "emacs".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn conflicts_fails_when_pack_resolution_itself_fails() {
        let dir = scratch_dir("conflicts-bad-resolution");
        write_config(&dir, "ghost-pack");
        let code = run_with_dir(&dir, KeymapAction::Conflicts { editor: "nvim".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn conflicts_against_zellij_native_pack_via_lazygit_has_no_collisions() {
        let dir = scratch_dir("conflicts-zellij-lazygit");
        write_config(&dir, "zellij-native");
        let code = run_with_dir(&dir, KeymapAction::Conflicts { editor: "lazygit".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn conflicts_against_zellij_native_pack_via_tmux_reports_the_prefix_collision() {
        let dir = scratch_dir("conflicts-zellij-tmux");
        write_config(&dir, "zellij-native");
        let code = run_with_dir(&dir, KeymapAction::Conflicts { editor: "tmux".to_string() });
        assert_eq!(code_str(code), failure());
    }

    // ---- apply: real filesystem side effects a stub could not produce --------------

    #[test]
    fn apply_succeeds_for_a_known_pack() {
        let dir = scratch_dir("apply-known-pack");
        let code = run_with_dir(&dir, KeymapAction::Apply { pack: "vim-first".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn apply_actually_writes_active_toml_to_disk() {
        let dir = scratch_dir("apply-writes-disk");
        run_with_dir(&dir, KeymapAction::Apply { pack: "mouse-first".to_string() });
        let text = fs::read_to_string(dir.join(".lattice").join("keymap").join("active.toml")).expect("active.toml exists");
        assert!(text.contains("mouse-first"));
    }

    #[test]
    fn apply_fails_for_an_unknown_pack() {
        let dir = scratch_dir("apply-unknown-pack");
        let code = run_with_dir(&dir, KeymapAction::Apply { pack: "ghost-pack".to_string() });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn apply_unknown_pack_writes_nothing_to_disk() {
        let dir = scratch_dir("apply-unknown-pack-no-write");
        run_with_dir(&dir, KeymapAction::Apply { pack: "ghost-pack".to_string() });
        assert!(!dir.join(".lattice").join("keymap").join("active.toml").exists());
    }

    #[test]
    fn applying_twice_in_a_row_both_succeed() {
        let dir = scratch_dir("apply-twice");
        let first = run_with_dir(&dir, KeymapAction::Apply { pack: "lattice-gold".to_string() });
        let second = run_with_dir(&dir, KeymapAction::Apply { pack: "tmux-compat".to_string() });
        assert_eq!(code_str(first), success());
        assert_eq!(code_str(second), success());
        let text = fs::read_to_string(dir.join(".lattice").join("keymap").join("active.toml")).expect("active.toml exists");
        assert!(text.contains("tmux-compat"));
    }

    // ---- revert: real filesystem side effects a stub could not produce -------------

    #[test]
    fn revert_with_no_prior_apply_fails() {
        let dir = scratch_dir("revert-no-prior");
        let code = run_with_dir(&dir, KeymapAction::Revert);
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn revert_after_apply_succeeds_and_removes_active_toml() {
        let dir = scratch_dir("revert-after-apply");
        run_with_dir(&dir, KeymapAction::Apply { pack: "lattice-gold".to_string() });
        let code = run_with_dir(&dir, KeymapAction::Revert);
        assert_eq!(code_str(code), success());
        assert!(!dir.join(".lattice").join("keymap").join("active.toml").exists());
    }

    #[test]
    fn revert_twice_in_a_row_the_second_fails() {
        let dir = scratch_dir("revert-twice");
        run_with_dir(&dir, KeymapAction::Apply { pack: "lattice-gold".to_string() });
        let first = run_with_dir(&dir, KeymapAction::Revert);
        let second = run_with_dir(&dir, KeymapAction::Revert);
        assert_eq!(code_str(first), success());
        assert_eq!(code_str(second), usage_error());
    }

    #[test]
    fn apply_revert_apply_round_trip_through_the_cli_surface() {
        let dir = scratch_dir("apply-revert-apply-cli");
        run_with_dir(&dir, KeymapAction::Apply { pack: "zellij-native".to_string() });
        run_with_dir(&dir, KeymapAction::Revert);
        let code = run_with_dir(&dir, KeymapAction::Apply { pack: "vim-first".to_string() });
        assert_eq!(code_str(code), success());
        let text = fs::read_to_string(dir.join(".lattice").join("keymap").join("active.toml")).expect("active.toml exists");
        assert!(text.contains("vim-first"));
    }

    // ---- KeymapAction plumbing -----------------------------------------------------

    #[test]
    fn keymap_action_variants_are_equatable() {
        assert_eq!(KeymapAction::Revert, KeymapAction::Revert);
        assert_ne!(
            KeymapAction::Apply { pack: "a".to_string() },
            KeymapAction::Apply { pack: "b".to_string() }
        );
    }

    #[test]
    fn keymap_action_conflicts_carries_its_editor_field() {
        let action = KeymapAction::Conflicts { editor: "nvim".to_string() };
        let KeymapAction::Conflicts { editor } = action else { panic!("expected Conflicts") };
        assert_eq!(editor, "nvim");
    }

    #[test]
    fn keymap_action_apply_carries_its_pack_field() {
        let action = KeymapAction::Apply { pack: "vim-first".to_string() };
        let KeymapAction::Apply { pack } = action else { panic!("expected Apply") };
        assert_eq!(pack, "vim-first");
    }

    #[test]
    fn keymap_action_is_cloneable() {
        let action = KeymapAction::Revert;
        let cloned = action.clone();
        assert_eq!(action, cloned);
    }
}
