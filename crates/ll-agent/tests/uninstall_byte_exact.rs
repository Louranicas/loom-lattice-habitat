//! Integration proof (T3.2, `GATE-LL-3`): `authority::installer::uninstall`
//! restores a config file's pre-`install` content byte-for-byte, for
//! literally any pre-existing content -- non-existent, empty, arbitrary
//! JSON, or arbitrary non-JSON garbage -- and the security refusals
//! (symlink / containment) hold across the full `install`/`uninstall`
//! round trip.
//!
//! See `src/authority/installer.rs`'s own module docs ("byte-exact
//! uninstall, by construction") for why this holds unconditionally: the
//! pre-image is fence-wrapped and stashed verbatim (never round-tripped
//! through a JSON re-serialization step), so restoring it is a pure
//! lookup-and-write-back, not a reconstruction.
//!
//! Every fallible call in this file panics via `unwrap_or_else` (never
//! `.unwrap()`/`.expect()`) -- the workspace lint wall's
//! `unwrap_used`/`expect_used` denial applies to integration test crates
//! under `tests/`, not just inline `#[cfg(test)]` modules (mirroring
//! `tests/manifest_corpus.rs`'s own convention).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ll_agent::authority::{install, uninstall, HookContext, InstallError};
use ll_core::ReceiptChain;
use proptest::prelude::{ProptestConfig, Strategy};
use proptest::{prop_assert, prop_assert_eq, proptest};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One throwaway directory per test, disambiguated by pid + a monotonic
/// counter (parallel `cargo test` threads never collide) -- the same
/// convention `ll_cli::cmd::skill`/`ll_daemon::bay_authority` use.
fn unique_test_dir(label: &str) -> PathBuf {
    let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ll-agent-uninstall-byte-exact-{label}-{}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("create unique test dir: {err}"));
    dir
}

fn ctx() -> HookContext {
    HookContext::new("pane-fixture", "bay-fixture", "loom-fixture")
}

fn new_chain() -> ReceiptChain {
    ReceiptChain::new(1000).unwrap_or_else(|err| panic!("valid chain: {err}"))
}

/// Runs the full `install` then `uninstall` round trip over `target`
/// (whose parent must already exist), returning the file's final content
/// (or `None` if it ends up not existing).
fn round_trip(dir: &Path, target: &Path) -> Option<String> {
    let mut chain = new_chain();
    install(target, dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain)
        .unwrap_or_else(|err| panic!("install must succeed: {err}"));
    uninstall(target, dir, "2026-07-06T00:00:01Z", &mut chain)
        .unwrap_or_else(|err| panic!("uninstall must succeed: {err}"));
    if target.exists() {
        Some(
            std::fs::read_to_string(target)
                .unwrap_or_else(|err| panic!("read back restored content: {err}")),
        )
    } else {
        None
    }
}

// ---- byte-exact restore: fixed scenarios ---------------------------------

#[test]
fn round_trip_over_a_nonexistent_target_leaves_it_nonexistent_again() {
    let dir = unique_test_dir("nonexistent");
    let target = dir.join("settings.json");
    assert!(!target.exists());
    let result = round_trip(&dir, &target);
    assert_eq!(result, None);
}

#[test]
fn round_trip_over_an_empty_preexisting_file_restores_empty() {
    let dir = unique_test_dir("empty-file");
    let target = dir.join("settings.json");
    std::fs::write(&target, "").unwrap_or_else(|err| panic!("seed empty file: {err}"));
    let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after restore"));
    assert_eq!(result, "");
}

#[test]
fn round_trip_over_valid_preexisting_json_restores_it_byte_exact() {
    let dir = unique_test_dir("valid-json");
    let target = dir.join("settings.json");
    let original = "{\n  \"model\": \"opus\",\n  \"other\": [1, 2, 3]\n}\n";
    std::fs::write(&target, original).unwrap_or_else(|err| panic!("seed pre-existing JSON: {err}"));
    let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after restore"));
    assert_eq!(result, original);
}

#[test]
fn round_trip_preserves_unusual_whitespace_and_key_order_exactly() {
    // A naive "parse as JSON, mutate, re-serialize" implementation would
    // normalize this file's odd spacing/tab indentation; a truly
    // byte-exact restore must not.
    let dir = unique_test_dir("unusual-whitespace");
    let target = dir.join("settings.json");
    let original = "{\"z\":1,   \"a\"  :2,\n\t\"m\":3}";
    std::fs::write(&target, original).unwrap_or_else(|err| panic!("seed pre-existing JSON: {err}"));
    let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after restore"));
    assert_eq!(result, original);
}

#[test]
fn round_trip_over_non_json_garbage_restores_it_byte_exact() {
    let dir = unique_test_dir("garbage");
    let target = dir.join("settings.json");
    let original = "not-json {{{ ]]] \0 weird bytes ---";
    std::fs::write(&target, original).unwrap_or_else(|err| panic!("seed pre-existing garbage: {err}"));
    let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after restore"));
    assert_eq!(result, original);
}

#[test]
fn round_trip_over_content_ending_without_a_trailing_newline_restores_it_exact() {
    let dir = unique_test_dir("no-trailing-newline");
    let target = dir.join("settings.json");
    let original = "{\"a\": 1}";
    assert!(!original.ends_with('\n'));
    std::fs::write(&target, original)
        .unwrap_or_else(|err| panic!("seed content with no trailing newline: {err}"));
    let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after restore"));
    assert_eq!(result, original);
}

#[test]
fn round_trip_over_content_with_multiple_trailing_newlines_restores_it_exact() {
    let dir = unique_test_dir("multi-trailing-newline");
    let target = dir.join("settings.json");
    let original = "{\"a\": 1}\n\n\n";
    std::fs::write(&target, original)
        .unwrap_or_else(|err| panic!("seed content with extra trailing newlines: {err}"));
    let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after restore"));
    assert_eq!(result, original);
}

#[test]
fn round_trip_over_content_containing_lattice_looking_text_restores_it_exact() {
    // Pre-existing content that itself mentions "hooks"/"lattice" (as if a
    // previous, unrelated tool had already written something plausible-
    // looking) must not confuse the fence's own length-prefixed encoding.
    let dir = unique_test_dir("lattice-looking-content");
    let target = dir.join("settings.json");
    let original = "{\"hooks\": {\"lattice\": \"not really installed\"}}";
    std::fs::write(&target, original).unwrap_or_else(|err| panic!("seed lattice-looking content: {err}"));
    let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after restore"));
    assert_eq!(result, original);
}

#[test]
fn multiple_sequential_install_uninstall_cycles_each_restore_byte_exact() {
    let dir = unique_test_dir("repeated-cycles");
    let target = dir.join("settings.json");
    let original = "{\"cycle\": \"original\"}";
    std::fs::write(&target, original).unwrap_or_else(|err| panic!("seed original: {err}"));
    for _ in 0..3 {
        let result = round_trip(&dir, &target).unwrap_or_else(|| panic!("file exists after each restore"));
        assert_eq!(result, original);
    }
}

// ---- receipts across the round trip --------------------------------------

#[test]
fn install_then_uninstall_mints_exactly_two_receipts_and_the_chain_verifies() {
    let dir = unique_test_dir("two-receipts");
    let target = dir.join("settings.json");
    let mut chain = new_chain();
    let install_receipt = install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain)
        .unwrap_or_else(|err| panic!("installs: {err}"));
    let uninstall_receipt = uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain)
        .unwrap_or_else(|err| panic!("uninstalls: {err}"));
    assert_eq!(chain.len(), 2);
    assert_ne!(install_receipt.id, uninstall_receipt.id);
    assert!(chain.verify_full().is_ok());
}

// ---- security refusals hold across the round trip -------------------------

#[test]
fn uninstall_refuses_a_target_that_became_a_symlink_after_install() {
    let dir = unique_test_dir("post-install-symlink");
    let outside = unique_test_dir("post-install-symlink-outside");
    let target = dir.join("settings.json");
    let mut chain = new_chain();
    install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain)
        .unwrap_or_else(|err| panic!("installs: {err}"));

    // Simulate an attacker replacing the installed file with a symlink
    // between install and uninstall.
    std::fs::remove_file(&target).unwrap_or_else(|err| panic!("remove installed file: {err}"));
    let decoy = outside.join("decoy.json");
    std::fs::write(&decoy, "must not be touched").unwrap_or_else(|err| panic!("seed decoy: {err}"));
    std::os::unix::fs::symlink(&decoy, &target)
        .unwrap_or_else(|err| panic!("seed attacker symlink: {err}"));

    let result = uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain);
    assert!(matches!(result, Err(InstallError::SymlinkRefused { .. })));
    let on_disk =
        std::fs::read_to_string(&decoy).unwrap_or_else(|err| panic!("decoy still readable: {err}"));
    assert_eq!(on_disk, "must not be touched");
}

#[test]
fn install_refuses_when_allowed_root_itself_does_not_exist() {
    // `target`'s own parent (`dir`) already exists, so `install` never
    // needs to create anything on the containment-root side -- this
    // isolates the "allowed_root itself cannot be resolved" failure mode
    // from the (legitimate, separately-tested) "install bootstraps a
    // missing target directory" behaviour.
    let dir = unique_test_dir("missing-root-parent");
    let missing_root = dir.join("does-not-exist-root");
    let target = dir.join("settings.json");
    let mut chain = new_chain();
    let result = install(&target, &missing_root, &ctx(), "2026-07-06T00:00:00Z", &mut chain);
    assert!(result.is_err());
    assert!(!target.exists());
}

#[test]
fn uninstall_never_partially_writes_on_a_containment_refusal() {
    let root = unique_test_dir("uninstall-containment-root");
    let outside = unique_test_dir("uninstall-containment-outside");
    let target = outside.join("settings.json");
    // Seed a pre-existing, already lattice-shaped file at `target` (as if
    // installed under a different, wider root previously), then try to
    // uninstall it against a narrower `root` that does not contain it.
    let mut wide_chain = new_chain();
    install(&target, &outside, &ctx(), "2026-07-06T00:00:00Z", &mut wide_chain)
        .unwrap_or_else(|err| panic!("installs under wide root: {err}"));
    let before =
        std::fs::read_to_string(&target).unwrap_or_else(|err| panic!("read installed content: {err}"));

    let mut chain = new_chain();
    let result = uninstall(&target, &root, "2026-07-06T00:00:01Z", &mut chain);
    assert!(matches!(result, Err(InstallError::PathEscapesRoot { .. })));
    let after =
        std::fs::read_to_string(&target).unwrap_or_else(|err| panic!("read unchanged content: {err}"));
    assert_eq!(before, after, "a refused uninstall must never modify the target");
    assert_eq!(chain.len(), 0);
}

// ---- proptest: byte-exact round trip over arbitrary pre-existing content --

fn plain_text() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 .,!?_:-]{0,120}"
}

fn identity_fragment() -> impl Strategy<Value = String> {
    "[a-z0-9-]{1,24}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn round_trip_is_byte_exact_for_arbitrary_preexisting_content(
        original in plain_text(),
        pane_id in identity_fragment(),
        bay_id in identity_fragment(),
        loom_id in identity_fragment(),
    ) {
        let dir = unique_test_dir("proptest-arbitrary-content");
        let target = dir.join("settings.json");
        std::fs::write(&target, &original)
            .unwrap_or_else(|err| panic!("seed arbitrary pre-existing content: {err}"));

        let mut chain = new_chain();
        let hook_ctx = HookContext::new(pane_id, bay_id, loom_id);
        install(&target, &dir, &hook_ctx, "2026-07-06T00:00:00Z", &mut chain)
            .unwrap_or_else(|err| panic!("install must succeed: {err}"));
        uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain)
            .unwrap_or_else(|err| panic!("uninstall must succeed: {err}"));

        let restored = std::fs::read_to_string(&target)
            .unwrap_or_else(|err| panic!("read back restored content: {err}"));
        prop_assert_eq!(restored, original);
    }

    #[test]
    fn round_trip_is_byte_exact_when_no_preexisting_file_exists(
        pane_id in identity_fragment(),
        bay_id in identity_fragment(),
        loom_id in identity_fragment(),
    ) {
        let dir = unique_test_dir("proptest-no-preexisting-file");
        let target = dir.join("settings.json");
        assert!(!target.exists());

        let mut chain = new_chain();
        let hook_ctx = HookContext::new(pane_id, bay_id, loom_id);
        install(&target, &dir, &hook_ctx, "2026-07-06T00:00:00Z", &mut chain)
            .unwrap_or_else(|err| panic!("install must succeed: {err}"));
        uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain)
            .unwrap_or_else(|err| panic!("uninstall must succeed: {err}"));

        prop_assert!(!target.exists());
    }
}
