//! [`resolve`] — resolves the ACTIVE keymap pack into one
//! [`ResolvedKeymap`] from documented env/config precedence
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §2). This is `lattice profile
//! detect`'s pure core, and the seam `lattice keymap conflicts`/`apply`
//! (preview) build on to find "the pack currently in effect".
//!
//! # Precedence (highest to lowest)
//!
//! 1. The [`KEYMAP_PACK_ENV_VAR`] environment variable.
//! 2. `<base_dir>/`[`KEYMAP_CONFIG_PATH`]'s `[keymap] pack = "..."` field
//!    (the same fixed, `base_dir`-relative-never-global-`chdir` convention
//!    `cmd::fabric`'s `.lattice/fabric/patterns` already established).
//! 3. [`PackId::default_pack`] (`lattice-gold`).
//!
//! An env var or config value that IS present but names a pack id that
//! does not parse is a hard, fail-closed [`ProfileError`] — never a silent
//! fallback past a value an operator or a config file actually set. A
//! *wholly absent* (or all-whitespace) env var, or an absent config file,
//! falls through to the next source instead.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{open, openat, Mode, OFlags};
use rustix::io::Errno;
use serde::Deserialize;

use crate::profiles::error::ProfileError;
use crate::profiles::pack::{Pack, PackId};

/// The `.lattice` directory name, immediate child of `base_dir` — the first
/// hop of the fd-relative [`read_config_pack`] walk.
const LATTICE_DIR: &str = ".lattice";

/// The `keymap` directory name, immediate child of `.lattice`.
const KEYMAP_DIR: &str = "keymap";

/// The config file name [`read_config_pack`] reads inside `.lattice/keymap`.
const CONFIG_FILE: &str = "config.toml";

/// The environment variable [`resolve`] checks first (highest
/// precedence).
pub const KEYMAP_PACK_ENV_VAR: &str = "LATTICE_KEYMAP_PACK";

/// The fixed config file [`resolve`] checks second, relative to a base
/// directory.
pub const KEYMAP_CONFIG_PATH: &str = ".lattice/keymap/config.toml";

/// The `<base_dir>/.lattice/keymap/config.toml` shape [`resolve`] parses.
#[derive(Debug, Clone, Deserialize)]
struct ConfigFile {
    keymap: KeymapSection,
}

/// The `[keymap]` table inside [`ConfigFile`].
#[derive(Debug, Clone, Deserialize)]
struct KeymapSection {
    pack: String,
}

/// Where a [`ResolvedKeymap`]'s active pack was decided from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionSource {
    /// [`KEYMAP_PACK_ENV_VAR`] was set (non-blank) and named a known pack.
    EnvironmentVariable,
    /// [`KEYMAP_CONFIG_PATH`] named a known pack.
    ConfigFile,
    /// Neither source was present; [`PackId::default_pack`] applied.
    Default,
}

impl ResolutionSource {
    /// Returns a stable label for this resolution source.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnvironmentVariable => "environment-variable",
            Self::ConfigFile => "config-file",
            Self::Default => "default",
        }
    }
}

impl std::fmt::Display for ResolutionSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Abstracts reading an environment variable, injected so [`resolve`]'s
/// hermetic tests never depend on (or are perturbed by) the real process
/// environment (mirrors `cmd::just::DumpSource`'s injected-IO-seam idiom).
pub trait EnvReader {
    /// Returns the value of environment variable `key`, if set.
    fn get(&self, key: &str) -> Option<String>;
}

/// The real [`EnvReader`]: reads the process environment via
/// [`std::env::var`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RealEnv;

impl EnvReader for RealEnv {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// One fully-resolved keymap: the active [`PackId`] plus how it was
/// chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedKeymap {
    pack_id: PackId,
    source: ResolutionSource,
}

impl ResolvedKeymap {
    /// The resolved active pack id.
    #[must_use]
    pub fn pack_id(&self) -> PackId {
        self.pack_id
    }

    /// Which source decided [`Self::pack_id`].
    #[must_use]
    pub fn source(&self) -> ResolutionSource {
        self.source
    }

    /// The resolved active pack's static data.
    #[must_use]
    pub fn pack(&self) -> &'static Pack {
        self.pack_id.pack()
    }
}

/// Reads `<base_dir>/.lattice/keymap/config.toml`'s `[keymap] pack` field,
/// if the file exists.
///
/// # Security (LLBUG-020: fd-relative, symlink-refusing read)
///
/// This is the READ side of the very `.lattice/keymap/` directory
/// `profiles::store.rs` hardened fd-relative for its `active.toml`/
/// `prior.toml` writes. The previous implementation read the config with a
/// plain, path-based `std::fs::read_to_string`, which follows a symlink at
/// any component of `.lattice/keymap/config.toml`; a hostile actor with
/// write access to `base_dir` could point `config.toml` (or a parent) at an
/// arbitrary file and have `resolve` read *its* contents as the operator's
/// keymap-pack config. Walking each component with `openat(.., O_NOFOLLOW)`
/// refuses a symlinked component ([`ProfileError::UnsafeTarget`]) rather
/// than following it.
///
/// Unlike `store.rs`'s write-side `open_keymap_dir`, this read NEVER creates
/// a missing directory: a wholly-absent `.lattice`, `keymap`, or
/// `config.toml` is simply "no config file present" and returns `Ok(None)`
/// so `resolve` falls through to its next precedence source.
///
/// # Errors
///
/// Returns [`ProfileError::UnsafeTarget`] if any path component exists as a
/// symlink, [`ProfileError::Read`] if the file exists but cannot be read
/// (any I/O error other than "not found"), or [`ProfileError::Parse`] if it
/// exists but does not parse as the expected TOML shape. Returns `Ok(None)`
/// (never an error) if the file (or any ancestor) simply does not exist.
fn read_config_pack(base_dir: &Path) -> Result<Option<String>, ProfileError> {
    let display = base_dir.join(KEYMAP_CONFIG_PATH);
    // `base_dir` itself is the caller-supplied working directory and is
    // trusted the same way `store.rs` trusts it — followed if it is a
    // symlink; only the components BELOW it (which an attacker could swap)
    // are `O_NOFOLLOW`-guarded.
    let base_fd = match open(base_dir, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(errno) => {
            return Err(ProfileError::Read {
                path: display.display().to_string(),
                reason: std::io::Error::from(errno).to_string(),
            })
        }
    };
    let Some(lattice_fd) = open_subdir_no_follow(&base_fd, LATTICE_DIR, &display)? else {
        return Ok(None);
    };
    let Some(keymap_fd) = open_subdir_no_follow(&lattice_fd, KEYMAP_DIR, &display)? else {
        return Ok(None);
    };
    let Some(text) = read_file_no_follow(&keymap_fd, CONFIG_FILE, &display)? else {
        return Ok(None);
    };
    let parsed: ConfigFile = toml::from_str(&text).map_err(|err| ProfileError::Parse {
        path: display.display().to_string(),
        reason: err.to_string(),
    })?;
    Ok(Some(parsed.keymap.pack))
}

/// Opens `name` as a subdirectory of `parent_fd` read-only, refusing a
/// symlink at `name` with [`ProfileError::UnsafeTarget`] rather than
/// following it. Returns `Ok(None)` when the component is absent (`ENOENT`)
/// — a read never creates it. `display` is the full config path, used only
/// for error messages.
///
/// The `O_DIRECTORY | O_NOFOLLOW` errno nuance (a refused symlink reports
/// `ENOTDIR`, not `ELOOP`, once the kernel declines to follow it) is handled
/// identically to `store.rs::open_dir_component`.
fn open_subdir_no_follow(parent_fd: &OwnedFd, name: &str, display: &Path) -> Result<Option<OwnedFd>, ProfileError> {
    let oflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent_fd, name, oflags, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(ProfileError::UnsafeTarget {
            path: display.display().to_string(),
        }),
        Err(errno) => Err(ProfileError::Read {
            path: display.display().to_string(),
            reason: std::io::Error::from(errno).to_string(),
        }),
    }
}

/// Reads `name` (relative to the pinned `dir_fd`) to a `String`, refusing a
/// symlinked `name` with [`ProfileError::UnsafeTarget`] (`O_NOFOLLOW` →
/// `ELOOP`). Returns `Ok(None)` when the file is absent (`ENOENT`).
fn read_file_no_follow(dir_fd: &OwnedFd, name: &str, display: &Path) -> Result<Option<String>, ProfileError> {
    let oflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(dir_fd, name, oflags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(ProfileError::UnsafeTarget {
                path: display.display().to_string(),
            })
        }
        Err(errno) => {
            return Err(ProfileError::Read {
                path: display.display().to_string(),
                reason: std::io::Error::from(errno).to_string(),
            })
        }
    };
    let mut text = String::new();
    std::fs::File::from(fd).read_to_string(&mut text).map_err(|err| ProfileError::Read {
        path: display.display().to_string(),
        reason: err.to_string(),
    })?;
    Ok(Some(text))
}

/// Resolves the active keymap pack under `base_dir`, using `env` for the
/// environment-variable source (see the module docs' precedence order).
///
/// # Errors
///
/// Returns [`ProfileError::UnknownPack`] if the env var or config file IS
/// present (non-blank) but names a pack id that does not parse, or the
/// [`read_config_pack`] error if the config file exists but cannot be
/// read/parsed.
pub fn resolve<E: EnvReader>(base_dir: &Path, env: &E) -> Result<ResolvedKeymap, ProfileError> {
    if let Some(raw) = env.get(KEYMAP_PACK_ENV_VAR) {
        if !raw.trim().is_empty() {
            let pack_id = PackId::parse(raw.trim())?;
            return Ok(ResolvedKeymap {
                pack_id,
                source: ResolutionSource::EnvironmentVariable,
            });
        }
    }
    if let Some(raw) = read_config_pack(base_dir)? {
        let pack_id = PackId::parse(raw.trim())?;
        return Ok(ResolvedKeymap {
            pack_id,
            source: ResolutionSource::ConfigFile,
        });
    }
    Ok(ResolvedKeymap {
        pack_id: PackId::default_pack(),
        source: ResolutionSource::Default,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{read_config_pack, resolve, EnvReader, ResolutionSource, CONFIG_FILE, KEYMAP_CONFIG_PATH, KEYMAP_PACK_ENV_VAR};
    use crate::profiles::error::ProfileError;
    use crate::profiles::pack::PackId;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-cli-profiles-resolve-test-{label}-{n}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn write_config(root: &std::path::Path, pack: &str) {
        let path = root.join(KEYMAP_CONFIG_PATH);
        fs::create_dir_all(path.parent().expect("has parent")).expect("create config dir");
        fs::write(path, format!("[keymap]\npack = \"{pack}\"\n")).expect("write config");
    }

    struct FixedEnv(HashMap<String, String>);
    impl FixedEnv {
        fn empty() -> Self {
            Self(HashMap::new())
        }
        fn with(key: &str, value: &str) -> Self {
            let mut map = HashMap::new();
            map.insert(key.to_string(), value.to_string());
            Self(map)
        }
    }
    impl EnvReader for FixedEnv {
        fn get(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
    }

    // ---- read_config_pack -------------------------------------------------------

    #[test]
    fn read_config_pack_returns_none_when_file_is_absent() {
        let dir = scratch_dir("absent");
        assert_eq!(read_config_pack(&dir).expect("ok"), None);
    }

    #[test]
    fn read_config_pack_returns_the_pack_field() {
        let dir = scratch_dir("present");
        write_config(&dir, "vim-first");
        assert_eq!(read_config_pack(&dir).expect("ok"), Some("vim-first".to_string()));
    }

    #[test]
    fn read_config_pack_fails_on_malformed_toml() {
        let dir = scratch_dir("malformed");
        let path = dir.join(KEYMAP_CONFIG_PATH);
        fs::create_dir_all(path.parent().expect("has parent")).expect("create config dir");
        fs::write(&path, "not valid toml [[[").expect("write");
        let err = read_config_pack(&dir).expect_err("must fail");
        assert!(matches!(err, ProfileError::Parse { .. }));
    }

    #[test]
    fn read_config_pack_fails_when_the_keymap_table_is_missing() {
        let dir = scratch_dir("missing-table");
        let path = dir.join(KEYMAP_CONFIG_PATH);
        fs::create_dir_all(path.parent().expect("has parent")).expect("create config dir");
        fs::write(&path, "other = \"stuff\"\n").expect("write");
        assert!(read_config_pack(&dir).is_err());
    }

    // ---- read_config_pack: LLBUG-020 (symlink-refusing fd-relative read) ---------

    #[test]
    fn read_config_pack_refuses_a_symlinked_config_file_and_never_reads_its_target() {
        let dir = scratch_dir("symlink-config");
        let outside = scratch_dir("symlink-config-outside");
        let decoy = outside.join("decoy.toml");
        fs::write(&decoy, "[keymap]\npack = \"vim-first\"\n").expect("seed decoy");
        // Build .lattice/keymap/ as real dirs, then plant config.toml as a
        // symlink pointing at the outside decoy.
        let keymap_dir = dir.join(".lattice").join("keymap");
        fs::create_dir_all(&keymap_dir).expect("create keymap dir");
        std::os::unix::fs::symlink(&decoy, keymap_dir.join(CONFIG_FILE)).expect("seed attacker symlink");
        let err = read_config_pack(&dir).expect_err("must refuse a symlinked config file");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn read_config_pack_refuses_a_symlinked_keymap_ancestor_directory() {
        let dir = scratch_dir("symlink-ancestor");
        let outside = scratch_dir("symlink-ancestor-outside");
        fs::write(outside.join(CONFIG_FILE), "[keymap]\npack = \"vim-first\"\n").expect("seed decoy config");
        // .lattice exists as a real dir; its `keymap` child is a symlink to
        // the outside dir that holds a decoy config.toml.
        let lattice = dir.join(".lattice");
        fs::create_dir_all(&lattice).expect("create .lattice");
        std::os::unix::fs::symlink(&outside, lattice.join("keymap")).expect("seed attacker ancestor symlink");
        let err = read_config_pack(&dir).expect_err("must refuse a symlinked ancestor");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn read_config_pack_still_reads_a_plain_regular_config_after_the_hardening() {
        // The fd-relative walk must not regress the normal case.
        let dir = scratch_dir("plain-regular");
        write_config(&dir, "mouse-first");
        assert_eq!(read_config_pack(&dir).expect("ok"), Some("mouse-first".to_string()));
    }

    // ---- resolve: precedence -----------------------------------------------------

    #[test]
    fn resolve_falls_back_to_default_when_nothing_is_set() {
        let dir = scratch_dir("default");
        let resolved = resolve(&dir, &FixedEnv::empty()).expect("resolves");
        assert_eq!(resolved.pack_id(), PackId::default_pack());
        assert_eq!(resolved.source(), ResolutionSource::Default);
    }

    #[test]
    fn resolve_uses_the_config_file_when_env_is_absent() {
        let dir = scratch_dir("config-only");
        write_config(&dir, "zellij-native");
        let resolved = resolve(&dir, &FixedEnv::empty()).expect("resolves");
        assert_eq!(resolved.pack_id(), PackId::ZellijNative);
        assert_eq!(resolved.source(), ResolutionSource::ConfigFile);
    }

    #[test]
    fn resolve_prefers_env_over_config_file() {
        let dir = scratch_dir("env-over-config");
        write_config(&dir, "zellij-native");
        let resolved = resolve(&dir, &FixedEnv::with(KEYMAP_PACK_ENV_VAR, "mouse-first")).expect("resolves");
        assert_eq!(resolved.pack_id(), PackId::MouseFirst);
        assert_eq!(resolved.source(), ResolutionSource::EnvironmentVariable);
    }

    #[test]
    fn resolve_env_var_alone_with_no_config_file() {
        let dir = scratch_dir("env-only");
        let resolved = resolve(&dir, &FixedEnv::with(KEYMAP_PACK_ENV_VAR, "tmux-compat")).expect("resolves");
        assert_eq!(resolved.pack_id(), PackId::TmuxCompat);
        assert_eq!(resolved.source(), ResolutionSource::EnvironmentVariable);
    }

    #[test]
    fn resolve_blank_env_var_falls_through_to_config_file() {
        let dir = scratch_dir("blank-env-falls-through");
        write_config(&dir, "vim-first");
        let resolved = resolve(&dir, &FixedEnv::with(KEYMAP_PACK_ENV_VAR, "   ")).expect("resolves");
        assert_eq!(resolved.pack_id(), PackId::VimFirst);
        assert_eq!(resolved.source(), ResolutionSource::ConfigFile);
    }

    #[test]
    fn resolve_empty_env_var_falls_through_to_default() {
        let dir = scratch_dir("empty-env-falls-through-default");
        let resolved = resolve(&dir, &FixedEnv::with(KEYMAP_PACK_ENV_VAR, "")).expect("resolves");
        assert_eq!(resolved.source(), ResolutionSource::Default);
    }

    #[test]
    fn resolve_rejects_unknown_pack_named_by_env_var() {
        let dir = scratch_dir("bad-env");
        let err = resolve(&dir, &FixedEnv::with(KEYMAP_PACK_ENV_VAR, "not-a-pack")).expect_err("must fail");
        assert!(matches!(err, ProfileError::UnknownPack(ref s) if s == "not-a-pack"));
    }

    #[test]
    fn resolve_rejects_unknown_pack_named_by_config_file() {
        let dir = scratch_dir("bad-config");
        write_config(&dir, "not-a-pack");
        let err = resolve(&dir, &FixedEnv::empty()).expect_err("must fail");
        assert!(matches!(err, ProfileError::UnknownPack(ref s) if s == "not-a-pack"));
    }

    #[test]
    fn resolve_propagates_a_malformed_config_file_as_an_error() {
        let dir = scratch_dir("bad-config-toml");
        let path = dir.join(KEYMAP_CONFIG_PATH);
        fs::create_dir_all(path.parent().expect("has parent")).expect("create config dir");
        fs::write(&path, "[[[").expect("write");
        assert!(resolve(&dir, &FixedEnv::empty()).is_err());
    }

    #[test]
    fn resolve_env_var_value_is_trimmed() {
        let dir = scratch_dir("env-trimmed");
        let resolved = resolve(&dir, &FixedEnv::with(KEYMAP_PACK_ENV_VAR, "  lattice-gold  ")).expect("resolves");
        assert_eq!(resolved.pack_id(), PackId::LatticeGold);
    }

    #[test]
    fn resolve_every_pack_id_roundtrips_through_the_config_file() {
        for id in PackId::ALL {
            let dir = scratch_dir(&format!("roundtrip-{}", id.as_str()));
            write_config(&dir, id.as_str());
            let resolved = resolve(&dir, &FixedEnv::empty()).expect("resolves");
            assert_eq!(resolved.pack_id(), id);
        }
    }

    // ---- ResolvedKeymap accessors -------------------------------------------------

    #[test]
    fn resolved_keymap_pack_matches_pack_id() {
        let dir = scratch_dir("pack-accessor");
        let resolved = resolve(&dir, &FixedEnv::empty()).expect("resolves");
        assert_eq!(resolved.pack().id(), resolved.pack_id());
    }

    // ---- ResolutionSource ----------------------------------------------------------

    #[test]
    fn resolution_source_as_str_values_are_distinct() {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for source in [ResolutionSource::EnvironmentVariable, ResolutionSource::ConfigFile, ResolutionSource::Default] {
            assert!(seen.insert(source.as_str()));
        }
    }

    #[test]
    fn resolution_source_display_matches_as_str() {
        assert_eq!(format!("{}", ResolutionSource::ConfigFile), "config-file");
    }

    // ---- RealEnv -------------------------------------------------------------------

    #[test]
    fn real_env_reads_a_variable_this_test_process_sets() {
        // std::env::set_var is legitimate here: this is exactly RealEnv's
        // own contract test (mirrors `cmd::skill`/`client`'s own real-env
        // fixture tests elsewhere in this crate), not a hermeticity
        // violation of any OTHER test -- every OTHER test in this module
        // drives FixedEnv instead, confined to a key namespaced to this
        // one test.
        let key = "LL_CLI_PROFILES_RESOLVE_TEST_VAR";
        std::env::set_var(key, "probe-value");
        assert_eq!(super::RealEnv.get(key), Some("probe-value".to_string()));
        std::env::remove_var(key);
        assert_eq!(super::RealEnv.get(key), None);
    }
}
