//! Recursive filesystem walker with skip rules for VCS/build directories.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Directory names never descended into (build artifacts, VCS metadata).
const SKIP_DIRS: [&str; 4] = [".git", "target", "node_modules", ".jj"];

/// Recursively collects every regular file under `root` (or, when `root` is
/// itself a file, just that one file), skipping [`SKIP_DIRS`] and any
/// dot-directory.
///
/// # Errors
///
/// Returns an [`io::Error`] if `root` cannot be read (missing path, wrong
/// permissions). Errors from *inside* the tree during recursion propagate
/// the same way.
pub fn collect_files(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(out);
    }
    walk_into(root, &mut out)?;
    out.sort();
    Ok(out)
}

fn is_skippable_dir(name: &str) -> bool {
    SKIP_DIRS.contains(&name) || (name.starts_with('.') && name != "." && name != "..")
}

fn walk_into(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if is_skippable_dir(name) {
                continue;
            }
            walk_into(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::collect_files;
    use std::fs;
    use std::io::Write as _;
    use std::path::PathBuf;

    /// Creates a fresh scratch directory under `target/ll-gate-walker-tests`
    /// (never touching anything outside the crate's own build output).
    fn scratch_dir(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("ll-gate-walker-tests")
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
    fn collects_a_single_file_root() {
        let dir = scratch_dir("single_file_root");
        let file = dir.join("only.rs");
        write_file(&file, "fn main() {}");
        let files = collect_files(&file).expect("collect");
        assert_eq!(files, vec![file]);
    }

    #[test]
    fn collects_files_in_flat_directory() {
        let dir = scratch_dir("flat_directory");
        write_file(&dir.join("a.rs"), "");
        write_file(&dir.join("b.rs"), "");
        let files = collect_files(&dir).expect("collect");
        assert_eq!(files.len(), 2);
    }

    #[test]
    fn recurses_into_nested_subdirectories() {
        let dir = scratch_dir("nested_subdirectories");
        write_file(&dir.join("top.rs"), "");
        write_file(&dir.join("nested/deep.rs"), "");
        write_file(&dir.join("nested/deeper/deepest.rs"), "");
        let files = collect_files(&dir).expect("collect");
        assert_eq!(files.len(), 3);
    }

    #[test]
    fn skips_dot_git_directory() {
        let dir = scratch_dir("skips_dot_git");
        write_file(&dir.join("kept.rs"), "");
        write_file(&dir.join(".git/config"), "");
        let files = collect_files(&dir).expect("collect");
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("kept.rs"));
    }

    #[test]
    fn skips_target_directory() {
        let dir = scratch_dir("skips_target");
        write_file(&dir.join("kept.rs"), "");
        write_file(&dir.join("target/build_artifact.rs"), "");
        let files = collect_files(&dir).expect("collect");
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("kept.rs"));
    }

    #[test]
    fn skips_arbitrary_hidden_directories() {
        let dir = scratch_dir("skips_hidden_dirs");
        write_file(&dir.join("kept.rs"), "");
        write_file(&dir.join(".hidden/secret.rs"), "");
        let files = collect_files(&dir).expect("collect");
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("kept.rs"));
    }

    #[test]
    fn empty_directory_yields_no_files() {
        let dir = scratch_dir("empty_directory");
        let files = collect_files(&dir).expect("collect");
        assert!(files.is_empty());
    }

    #[test]
    fn results_are_sorted() {
        let dir = scratch_dir("sorted_results");
        write_file(&dir.join("z.rs"), "");
        write_file(&dir.join("a.rs"), "");
        write_file(&dir.join("m.rs"), "");
        let files = collect_files(&dir).expect("collect");
        let mut expected = files.clone();
        expected.sort();
        assert_eq!(files, expected);
    }

    #[test]
    fn missing_root_returns_error() {
        let dir = scratch_dir("missing_root_parent");
        let missing = dir.join("does-not-exist");
        assert!(collect_files(&missing).is_err());
    }

    #[test]
    fn mixed_files_and_directories_all_files_collected() {
        let dir = scratch_dir("mixed_files_and_dirs");
        write_file(&dir.join("root.rs"), "");
        write_file(&dir.join("sub/one.rs"), "");
        write_file(&dir.join("sub/two.sh"), "");
        write_file(&dir.join("sub/deep/three.kdl"), "");
        let files = collect_files(&dir).expect("collect");
        assert_eq!(files.len(), 4);
    }
}
