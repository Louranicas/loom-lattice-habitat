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

use std::path::Path;

use serde::Deserialize;

use crate::profiles::error::ProfileError;
use crate::profiles::pack::{Pack, PackId};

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
/// # Errors
///
/// Returns [`ProfileError::Read`] if the file exists but cannot be read
/// (any I/O error other than "not found"), or [`ProfileError::Parse`] if
/// it exists but does not parse as the expected TOML shape. Returns
/// `Ok(None)` (never an error) if the file simply does not exist.
fn read_config_pack(base_dir: &Path) -> Result<Option<String>, ProfileError> {
    let path = base_dir.join(KEYMAP_CONFIG_PATH);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ProfileError::Read {
                path: path.display().to_string(),
                reason: err.to_string(),
            })
        }
    };
    let parsed: ConfigFile = toml::from_str(&text).map_err(|err| ProfileError::Parse {
        path: path.display().to_string(),
        reason: err.to_string(),
    })?;
    Ok(Some(parsed.keymap.pack))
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

    use super::{read_config_pack, resolve, EnvReader, ResolutionSource, KEYMAP_CONFIG_PATH, KEYMAP_PACK_ENV_VAR};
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
