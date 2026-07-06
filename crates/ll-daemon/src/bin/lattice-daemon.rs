//! `lattice-daemon` — the `LoomLattice` Habitat daemon process (T2.d): the
//! first real process this workspace stands up. Binds `lattice.sock`,
//! serves the topic hub + the T2.3 Socket API v1 dispatch table, runs the
//! honest-degraded probe sweep, and shuts down cleanly (socket unlinked) on
//! `SIGTERM`/`SIGINT`.
//!
//! Resolves its runtime directory strictly from `XDG_RUNTIME_DIR`
//! ([`ll_daemon::socket::default_runtime_dir_strict`] — never a `/tmp`
//! fallback for this security-sensitive socket, matching the SHO P2
//! carry-over `ll_daemon::socket::bind_secure` already enforces) and its
//! log file from `LATTICE_DAEMON_LOG` (defaulting to
//! `<runtime_dir>/lattice-daemon.log`).
//!
//! Logs are ALWAYS a file, never this process's own stderr — a daemon's
//! stderr dying to `SIGPIPE` once its launching terminal disconnects is a
//! known scar (`feedback_devenv_daemon_stderr_sigpipe_death.md`); the two
//! `eprintln!` calls in this file are both pre-bind/fatal-startup paths,
//! deliberately the only messages this process ever sends to its inherited
//! stderr (there is no log file to write to yet at that point — nothing
//! bound, nothing running, nothing else to lose).
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use ll_daemon::api::BayAuthority;
use ll_daemon::bay_authority::load_bay_authority_dir;
use ll_daemon::runtime::{bind_and_serve, DaemonConfig};
use ll_daemon::socket::default_runtime_dir_strict;

/// How often `main`'s own idle wait checks whether the runtime has been
/// asked to shut down. The runtime's accept/probe loops react on their own,
/// tighter cadence (`DaemonConfig::accept_poll_interval`); this is just the
/// parent thread's wait so it does not spin.
const MAIN_LOOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// The log file name used under the runtime directory when
/// `LATTICE_DAEMON_LOG` is not set.
const DEFAULT_LOG_FILE_NAME: &str = "lattice-daemon.log";

/// The environment variable naming the `bays/` directory this process
/// loads its authoritative bay-envelope registry from at startup (HIGH-1
/// fix: `loom.seat` never trusts a caller-supplied envelope claim). Never a
/// hardcoded absolute path default (the same "explicit flag/env only" law
/// `ll_cli::cmd::skill::SKILL_TARGET_DIR_ENV` follows) — unset, blank, or a
/// directory that fails to load is never fatal and never silently trusted
/// either: this process starts with an EMPTY (fail-closed) registry, so
/// every `loom.seat` call is refused until a real directory is supplied,
/// while every other Socket API v1 method stays fully usable.
const BAYS_DIR_ENV: &str = "LATTICE_BAYS_DIR";

/// Resolves the log path this process logs to: `LATTICE_DAEMON_LOG` if set
/// and non-blank, else `<runtime_dir>/lattice-daemon.log`.
fn resolve_log_path(runtime_dir: &std::path::Path) -> PathBuf {
    match std::env::var("LATTICE_DAEMON_LOG") {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => runtime_dir.join(DEFAULT_LOG_FILE_NAME),
    }
}

/// Resolves the authoritative bay-envelope registry this process serves,
/// from [`BAYS_DIR_ENV`]'s value (`None`/blank if the env var itself is
/// unset/blank). Returns the registry plus an advisory message describing
/// why it is empty, if it is — `None` only when a real directory loaded
/// cleanly.
///
/// # Errors
///
/// Never returns an `Err`: an unset env var, a blank value, or
/// [`load_bay_authority_dir`] failing are all reported as an advisory
/// message alongside an empty registry, never a startup abort — this
/// process's other Socket API v1 methods have nothing to do with bays and
/// must keep working even when this registry could not be loaded.
fn resolve_bay_authority(bays_dir_env: Option<&str>) -> (BayAuthority, Option<String>) {
    match bays_dir_env {
        Some(value) if !value.trim().is_empty() => match load_bay_authority_dir(Path::new(value)) {
            Ok(authority) => (authority, None),
            Err(err) => (
                BayAuthority::new(),
                Some(format!(
                    "failed to load {BAYS_DIR_ENV}='{value}': {err}; starting with an empty \
                     (fail-closed) bay authority — every loom.seat call will be refused"
                )),
            ),
        },
        _ => (
            BayAuthority::new(),
            Some(format!(
                "{BAYS_DIR_ENV} is not set; starting with an empty (fail-closed) bay authority \
                 — every loom.seat call will be refused until one is supplied"
            )),
        ),
    }
}

fn main() -> ExitCode {
    let runtime_dir = match default_runtime_dir_strict() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("lattice-daemon: {err}");
            return ExitCode::FAILURE;
        }
    };
    let log_path = resolve_log_path(&runtime_dir);
    let (bay_authority, bay_authority_warning) =
        resolve_bay_authority(std::env::var(BAYS_DIR_ENV).ok().as_deref());
    if let Some(warning) = &bay_authority_warning {
        // Advisory only, pre-bind: no log file exists yet at this point in
        // startup (this module's own docs: the daemon's RUNNING lifecycle
        // never logs to stderr, but nothing has bound or started running
        // yet here).
        eprintln!("lattice-daemon: {warning}");
    }
    let config = DaemonConfig::new(runtime_dir, log_path).with_bay_authority(bay_authority);

    match bind_and_serve(&config) {
        Ok(handle) => {
            while !handle.is_shutdown_requested() {
                std::thread::sleep(MAIN_LOOP_POLL_INTERVAL);
            }
            handle.shutdown();
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice-daemon: failed to start: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{resolve_bay_authority, resolve_log_path, BAYS_DIR_ENV, DEFAULT_LOG_FILE_NAME, MAIN_LOOP_POLL_INTERVAL};

    /// Serializes every test in this module that touches
    /// `LATTICE_DAEMON_LOG` (a process-global env var) so parallel `cargo
    /// test` execution never lets one test observe another's in-flight
    /// mutation.
    static ENV_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_env_var<T>(value: Option<&str>, body: impl FnOnce() -> T) -> T {
        let _guard = ENV_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::env::var("LATTICE_DAEMON_LOG").ok();
        match value {
            Some(v) => std::env::set_var("LATTICE_DAEMON_LOG", v),
            None => std::env::remove_var("LATTICE_DAEMON_LOG"),
        }
        let result = body();
        match previous {
            Some(v) => std::env::set_var("LATTICE_DAEMON_LOG", v),
            None => std::env::remove_var("LATTICE_DAEMON_LOG"),
        }
        result
    }

    #[test]
    fn resolve_log_path_defaults_under_the_runtime_dir_when_unset() {
        with_env_var(None, || {
            let dir = PathBuf::from("/run/user/1000");
            assert_eq!(resolve_log_path(&dir), dir.join(DEFAULT_LOG_FILE_NAME));
        });
    }

    #[test]
    fn resolve_log_path_defaults_when_the_env_var_is_blank() {
        with_env_var(Some("   "), || {
            let dir = PathBuf::from("/run/user/1000");
            assert_eq!(resolve_log_path(&dir), dir.join(DEFAULT_LOG_FILE_NAME));
        });
    }

    #[test]
    fn resolve_log_path_defaults_when_the_env_var_is_empty() {
        with_env_var(Some(""), || {
            let dir = PathBuf::from("/run/user/1000");
            assert_eq!(resolve_log_path(&dir), dir.join(DEFAULT_LOG_FILE_NAME));
        });
    }

    #[test]
    fn resolve_log_path_honors_an_explicit_env_var() {
        with_env_var(Some("/var/log/lattice-daemon.log"), || {
            let dir = PathBuf::from("/run/user/1000");
            assert_eq!(resolve_log_path(&dir), PathBuf::from("/var/log/lattice-daemon.log"));
        });
    }

    #[test]
    fn resolve_log_path_honors_a_relative_env_var_verbatim() {
        with_env_var(Some("relative/lattice-daemon.log"), || {
            let dir = PathBuf::from("/run/user/1000");
            assert_eq!(resolve_log_path(&dir), PathBuf::from("relative/lattice-daemon.log"));
        });
    }

    #[test]
    fn default_log_file_name_is_stable() {
        assert_eq!(DEFAULT_LOG_FILE_NAME, "lattice-daemon.log");
    }

    #[test]
    fn main_loop_poll_interval_is_short_enough_to_be_responsive() {
        assert!(MAIN_LOOP_POLL_INTERVAL <= std::time::Duration::from_secs(1));
    }

    #[test]
    fn main_loop_poll_interval_is_not_zero() {
        assert!(MAIN_LOOP_POLL_INTERVAL > std::time::Duration::ZERO);
    }

    // ---- resolve_bay_authority (HIGH-1) ------------------------------------

    static TEST_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let counter = TEST_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-daemon-bin-bays-authority-test-{}-{counter}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    #[test]
    fn resolve_bay_authority_is_empty_with_a_warning_when_unset() {
        let (authority, warning) = resolve_bay_authority(None);
        assert!(authority.is_empty());
        let warning = warning.expect("must warn when unset");
        assert!(warning.contains(BAYS_DIR_ENV));
    }

    #[test]
    fn resolve_bay_authority_is_empty_with_a_warning_when_blank() {
        let (authority, warning) = resolve_bay_authority(Some("   "));
        assert!(authority.is_empty());
        assert!(warning.is_some());
    }

    #[test]
    fn resolve_bay_authority_loads_a_real_directory_without_a_warning() {
        let dir = unique_test_dir();
        std::fs::write(
            dir.join("zen.toml"),
            "id = \"zen\"\npermission_envelope = \"read\"\n",
        )
        .expect("write fixture manifest");
        let (authority, warning) = resolve_bay_authority(Some(dir.to_str().expect("valid utf8 path")));
        assert!(warning.is_none(), "a clean load must not warn");
        assert_eq!(authority.len(), 1);
        assert_eq!(authority.get("zen"), Some(&ll_loom::LoomEnvelope::Read));
    }

    #[test]
    fn resolve_bay_authority_falls_back_to_empty_with_a_warning_on_a_load_failure() {
        let dir = unique_test_dir().join("does-not-exist");
        let (authority, warning) = resolve_bay_authority(Some(dir.to_str().expect("valid utf8 path")));
        assert!(authority.is_empty());
        let warning = warning.expect("must warn on load failure");
        assert!(warning.contains("failed to load"));
    }
}
