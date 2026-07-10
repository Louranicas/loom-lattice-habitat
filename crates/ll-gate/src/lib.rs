//! `ll-gate` — 4-stage gate runner, anti-pattern scanners (silent-swallow,
//! focus-next, unpinned-pattern), receipt writers. Boundary: no provider
//! calls.
//!
//! T0.6 (this crate's current implementation) delivers the anti-pattern
//! scanner v0: six banned shapes across the `LoomLattice` Habitat tree, wired
//! into `just gate` as failing tests — `.unwrap(`/`.expect(` outside test
//! code, silent-swallow (`.ok()`/`let _ =`/`.unwrap_or(<success sentinel>)`),
//! the banned `focus-next-pane` zellij action, unpinned `fabric`
//! invocations, `curl -sf`/`curl -fs`, and stringly-typed IDs at a `pub fn`
//! boundary. See [`engine::scan_path`] for the entry point and
//! `src/bin/scan.rs` for the `ll-gate-scan` CLI the justfile calls. The
//! 4-stage gate runner and receipt writers named above are a later phase
//! (P0-P1 per the census); this crate does not fabricate them ahead of time.
//!
//! LL-GENESIS-20260705 · Census: this package is a canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law). Module surfaces
//! and boundary laws per `specs/ARCHITECTURE_CRATES.md` sections 1-2
//! (binding).
#![forbid(unsafe_code)]

/// Detects `#[cfg(test)]` block spans so test fixtures are exempt from
/// every pattern below (see [`engine`] for how this is applied).
pub mod context;
/// Orchestrates all six pattern detectors over a filesystem tree.
pub mod engine;
/// Comment/string masking that keeps every detector from matching prose.
pub mod mask;
/// The six individual anti-pattern detectors.
pub mod patterns;
/// Human-readable rendering of a [`ScanReport`] for the CLI.
pub mod report;
/// `GATE-LL-9` (T8.1): the STRIDE security pass over the five named
/// surfaces (glass/installer/socket/bridges/dispatch) plus the tree-wide
/// secrets scan. See [`stride::run_stride_pass`] and
/// [`stride::run_secrets_scan`].
pub mod stride;
/// Char-indexed substring search shared by every detector.
pub mod text;
/// [`Violation`] / [`ScanReport`] / [`PatternId`] — the shared result types.
pub mod violation;
/// Recursive filesystem walker with VCS/build-directory skip rules.
pub mod walker;

pub use engine::{scan_path, scan_paths};
pub use report::render_text;
pub use violation::{PatternId, ScanReport, Violation};

#[cfg(test)]
mod tests {
    use super::{render_text, scan_path, PatternId};
    use std::fs;
    use std::io::Write as _;
    use std::path::PathBuf;

    fn scratch_dir(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("ll-gate-lib-tests")
            .join(name);
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create scratch dir");
        base
    }

    fn write_file(path: &std::path::Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        let mut f = fs::File::create(path).expect("create file");
        f.write_all(contents.as_bytes()).expect("write file");
    }

    #[test]
    fn public_api_round_trip_clean_tree() {
        let dir = scratch_dir("public_api_clean");
        write_file(&dir.join("lib.rs"), "pub fn ping() -> u32 {\n    1\n}\n");
        let report = scan_path(&dir).expect("scan");
        assert!(report.is_clean());
        let text = render_text(&report);
        assert!(text.contains("clean"));
    }

    #[test]
    fn public_api_round_trip_dirty_tree() {
        let dir = scratch_dir("public_api_dirty");
        write_file(&dir.join("lib.rs"), "fn f(x: Option<i32>) -> i32 { x.unwrap() }\n");
        let report = scan_path(&dir).expect("scan");
        assert!(!report.is_clean());
        assert_eq!(report.count_for(PatternId::UnwrapExpectInProd), 1);
        let text = render_text(&report);
        assert!(text.contains("unwrap-expect-in-prod"));
    }
}
