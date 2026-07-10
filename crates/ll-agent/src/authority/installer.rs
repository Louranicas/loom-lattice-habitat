//! T3.2's integrations installer -- the ONLY filesystem-IO surface in this
//! crate. Performs FENCED config edits (see [`super::fence`]) that wire
//! claude-code's `settings.json` lifecycle hooks, injecting
//! [`LATTICE_PANE_ID_ENV`]/[`LATTICE_BAY_ID_ENV`]/[`LATTICE_LOOM_ID_ENV`]
//! into the wired hook commands' environment.
//!
//! ## Byte-exact uninstall, by construction
//!
//! [`install`] never attempts to semantically merge into (or reformat) a
//! pre-existing `target` file. Instead it reads whatever raw bytes are
//! already there (or notes that nothing was there at all), fence-wraps
//! that EXACT content via [`fence::insert`], and stashes the wrapper as
//! the value of a dedicated JSON key ([`STASH_KEY`]) alongside the real,
//! functional `"hooks"` key claude-code reads. [`uninstall`] does the
//! reverse: it reads that stash back out via [`fence::extract`] and writes
//! it back verbatim (or deletes `target` entirely, if [`STASH_EXISTED_KEY`]
//! records that it never existed before `install` ran). Because the
//! pre-image is never round-tripped through a JSON re-serialization step,
//! this holds for ANY pre-existing `target` content -- valid JSON,
//! malformed JSON, or no file at all -- not just a happy-path shape (see
//! `tests/uninstall_byte_exact.rs`).
//!
//! ## Wired hook events
//!
//! Two claude-code lifecycle hook events are wired ([`WIRED_HOOK_EVENTS`]):
//! `"Stop"` (a turn finished -- the `Idle`/`Done` signal) and
//! `"Notification"` (the agent needs the operator -- the
//! `AwaitingInput`/`Blocked` signal). Each wired hook's `command` text is
//! INERT: it is spliced into `target` as plain JSON string data and is
//! NEVER executed by this installer itself (SHO law) -- only claude-code's
//! own hook runner, later, ever invokes it.
//!
//! ## Optional ORAC forward (feature-gated, default off, fail-soft)
//!
//! [`HookContext::orac_forward`] defaults to `false`. When a caller opts
//! in, the wired command additionally forwards each event to ORAC
//! (`:8133`) with a shell-level `|| true` fail-soft suffix, so a forwarding
//! failure can never fail (or fabricate a false green for) the primary
//! hook command.
//!
//! ## Security (SHO focus, conduction A3)
//!
//! Before touching `target` (or the directory [`install`] creates for it),
//! this module: refuses a `target`/parent that already exists as a symlink
//! ([`ensure_not_symlink`], never followed); refuses a `target`/parent
//! already owned by a different uid ([`ensure_owned_by_process`]); enforces
//! canonical-root containment against a caller-supplied `allowed_root`
//! ([`ensure_within_root`], mirroring `ll_daemon`'s `bay_authority`
//! caller-controlled-containment fix and `ll_cli::cmd::skill`'s
//! `ensure_within_target`); and never calls `std::process::Command` or
//! anything like it -- this module only ever reads and writes text.

use std::fs;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use serde_json::{json, Map, Value};
use thiserror::Error;

use super::fence::{self, FenceMarker};

/// Environment variable name injected with the pane id into every wired
/// hook's environment.
pub const LATTICE_PANE_ID_ENV: &str = "LATTICE_PANE_ID";
/// Environment variable name injected with the bay id into every wired
/// hook's environment.
pub const LATTICE_BAY_ID_ENV: &str = "LATTICE_BAY_ID";
/// Environment variable name injected with the loom id into every wired
/// hook's environment.
pub const LATTICE_LOOM_ID_ENV: &str = "LATTICE_LOOM_ID";

/// The `lattice.receipt.v1` `action` minted by [`install`].
pub const INSTALL_ACTION: &str = "lattice.hook.install";
/// The `lattice.receipt.v1` `action` minted by [`uninstall`].
pub const UNINSTALL_ACTION: &str = "lattice.hook.uninstall";

/// This installer's fence-format version marker (bumped if the stash
/// envelope's shape ever changes incompatibly).
const FENCE_VERSION: &str = "1";

/// The claude-code lifecycle hook events this installer wires (see the
/// module docs' "wired hook events" section).
const WIRED_HOOK_EVENTS: [&str; 2] = ["Stop", "Notification"];

/// The JSON key under which the exact pre-install file content (or its
/// absence) is fence-wrapped and stashed, so [`uninstall`] can restore it
/// byte-exact.
const STASH_KEY: &str = "_lattice_fence_v1";
/// The JSON key recording whether `target` existed at all before
/// [`install`] ran.
const STASH_EXISTED_KEY: &str = "_lattice_fence_existed_v1";

/// The fence marker this installer's stash envelope uses.
fn lattice_fence_marker() -> FenceMarker {
    FenceMarker::new("### LATTICE-HOOKS-BEGIN", "### LATTICE-HOOKS-END", FENCE_VERSION)
}

/// The lattice identity injected into every hook this installer wires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookContext {
    /// The pane this hook fires from (`LATTICE_PANE_ID`).
    pub pane_id: String,
    /// The bay this pane sits in (`LATTICE_BAY_ID`).
    pub bay_id: String,
    /// The loom seated at this pane (`LATTICE_LOOM_ID`).
    pub loom_id: String,
    /// Whether the wired hook command also forwards each event to ORAC
    /// (`:8133`), fail-soft. Defaults to `false` -- opt-in, per the
    /// habitat's feature-gated-default-off law.
    pub orac_forward: bool,
}

impl HookContext {
    /// Builds a new hook context with `orac_forward` off by default.
    #[must_use]
    pub fn new(pane_id: impl Into<String>, bay_id: impl Into<String>, loom_id: impl Into<String>) -> Self {
        Self {
            pane_id: pane_id.into(),
            bay_id: bay_id.into(),
            loom_id: loom_id.into(),
            orac_forward: false,
        }
    }

    /// Returns a copy of this context with ORAC event-forwarding set to
    /// `enabled`.
    #[must_use]
    pub fn with_orac_forward(mut self, enabled: bool) -> Self {
        self.orac_forward = enabled;
        self
    }
}

/// Failure modes for [`install`]/[`uninstall`].
#[derive(Debug, Error)]
pub enum InstallError {
    /// `target` (or its parent directory) already exists as a symlink --
    /// refused outright, never followed, since writing through it could
    /// land bytes anywhere the symlink points, entirely outside
    /// `allowed_root`.
    #[error("refusing to operate on `{}`: it already exists as a symlink", path.display())]
    SymlinkRefused {
        /// The offending path.
        path: PathBuf,
    },
    /// Checking whether `path` is a symlink failed for a reason other than
    /// the path simply not existing (e.g. a permission error, or a
    /// concurrent rename/unlink race mid-check). Fails CLOSED rather than
    /// treating an unreadable result as "not a symlink" -- an attacker who
    /// can make `symlink_metadata` error (racing a rename/unlink, or an
    /// EACCES-inducing permission change) must never widen the very
    /// symlink race this check exists to narrow.
    #[error("failed to check whether `{}` is a symlink: {source}", path.display())]
    SymlinkCheckFailed {
        /// The path whose symlink-check failed.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `target` (or its parent) already exists but is owned by a different
    /// uid than this process.
    #[error(
        "refusing to operate on `{}`: owned by uid {found_uid}, this process runs as uid {process_uid}",
        path.display()
    )]
    UnownedTarget {
        /// The offending path.
        path: PathBuf,
        /// The uid that actually owns `path`.
        found_uid: u32,
        /// This process's own uid.
        process_uid: u32,
    },
    /// This process's own uid could not be determined (reading
    /// `/proc/self`'s metadata failed).
    #[error("failed to determine this process's own uid: {0}")]
    ProcessUidUnavailable(std::io::Error),
    /// Canonicalizing a path (for root-containment checking) failed.
    #[error("failed to resolve `{}`: {source}", path.display())]
    Canonicalize {
        /// The path that failed to canonicalize.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The canonicalized candidate escaped `allowed_root`'s own
    /// canonicalized form -- refused outright (path-traversal /
    /// escaping-symlink defect).
    #[error(
        "refusing to operate: `{}` resolves outside the allowed root `{}`",
        path.display(), root.display()
    )]
    PathEscapesRoot {
        /// The canonicalized allowed root.
        root: PathBuf,
        /// The canonicalized candidate path that escaped it.
        path: PathBuf,
    },
    /// `target`'s parent directory could not be created.
    #[error("failed to create directory `{}`: {source}", path.display())]
    CreateDir {
        /// The directory that failed to create.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `target` could not be read.
    #[error("failed to read `{}`: {source}", path.display())]
    Read {
        /// The path that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `target` could not be written.
    #[error("failed to write `{}`: {source}", path.display())]
    Write {
        /// The path that failed to write.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `target` could not be removed while restoring a pre-install "did
    /// not exist" state.
    #[error("failed to remove `{}`: {source}", path.display())]
    Remove {
        /// The path that failed to remove.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The write to `target` did not byte-verify on read-back.
    #[error("byte-verify mismatch writing `{}`", path.display())]
    VerifyMismatch {
        /// The path whose read-back mismatched.
        path: PathBuf,
    },
    /// `target`'s content was not valid JSON (checked by [`uninstall`]
    /// before it trusts the file as one of its own installs).
    #[error("`{}` is not valid JSON: {source}", path.display())]
    JsonParse {
        /// The path that failed to parse.
        path: PathBuf,
        /// The underlying parse error.
        #[source]
        source: serde_json::Error,
    },
    /// This installer's own output failed to serialize to JSON (structural
    /// -- should not occur for well-formed inputs).
    #[error("failed to serialize the installed document: {0}")]
    JsonSerialize(serde_json::Error),
    /// No lattice fence was found in `target`'s current content --
    /// [`uninstall`] refuses rather than guessing at a restore.
    #[error("no lattice fence found in `{}`; nothing to uninstall", path.display())]
    NoFenceFound {
        /// The path with no recognisable fence.
        path: PathBuf,
    },
    /// Minting the operation's receipt failed.
    #[error("failed to mint receipt: {0}")]
    Receipt(#[from] CoreError),
}

/// Refuses outright if `path` already exists as a symlink (checked via
/// `symlink_metadata`, which -- unlike `metadata` -- never follows the
/// link). A path that does not exist at all, or exists as a real
/// file/directory, passes; only an existing symlink is refused, regardless
/// of what it resolves to.
///
/// Fails CLOSED on any `symlink_metadata` error other than the path simply
/// not existing (`NotFound`): a permission error or a concurrent
/// rename/unlink race must never be silently treated as "not a symlink" --
/// see [`InstallError::SymlinkCheckFailed`].
fn ensure_not_symlink(path: &Path) -> Result<(), InstallError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(InstallError::SymlinkRefused {
            path: path.to_path_buf(),
        }),
        Ok(_) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(InstallError::SymlinkCheckFailed {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Returns this process's own effective uid, read from `/proc/self`'s
/// owning uid (a pure-`std` technique on Linux: `/proc/self` is always
/// owned by the calling process's own effective uid, so no additional
/// `libc`/`nix`-style dependency is needed for this crate's one uid check).
#[cfg(unix)]
fn current_process_uid() -> Result<u32, InstallError> {
    let metadata = fs::metadata("/proc/self").map_err(InstallError::ProcessUidUnavailable)?;
    Ok(metadata.uid())
}

/// Non-unix twin (e.g. the wasm32 plugin build graph, where this crate sits
/// in `glass-spine`'s dependency closure): a process uid is not readable, so
/// the ownership check FAILS CLOSED rather than passing unverified. This
/// module is only ever *executed* on the unix host; this twin exists solely
/// so the crate compiles for non-unix targets without weakening the check.
#[cfg(not(unix))]
fn current_process_uid() -> Result<u32, InstallError> {
    Err(InstallError::ProcessUidUnavailable(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "process uid is only readable on unix targets; ownership checks refuse fail-closed here",
    )))
}

/// Refuses outright if `path` already exists and is owned by a uid other
/// than this process's own. A path that does not exist at all passes --
/// there is nothing to own-check yet.
#[cfg(unix)]
fn ensure_owned_by_process(path: &Path) -> Result<(), InstallError> {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    let found_uid = metadata.uid();
    let process_uid = current_process_uid()?;
    if found_uid == process_uid {
        Ok(())
    } else {
        Err(InstallError::UnownedTarget {
            path: path.to_path_buf(),
            found_uid,
            process_uid,
        })
    }
}

/// Non-unix twin: an existing path's owner cannot be verified without a
/// readable uid, so it FAILS CLOSED (absent paths still pass -- there is
/// nothing to own-check yet). See `current_process_uid`'s non-unix twin.
#[cfg(not(unix))]
fn ensure_owned_by_process(path: &Path) -> Result<(), InstallError> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    current_process_uid().map(|_| ())
}

/// Asserts `candidate` (which MUST already exist) resolves, once every
/// symlink in its path is followed, to somewhere inside `allowed_root`'s
/// own canonicalized form -- the caller-controlled-containment check
/// mirroring `ll_daemon::bay_authority`'s authoritative-registry fix and
/// `ll_cli::cmd::skill::install_self_skill`'s own `ensure_within_target`.
fn ensure_within_root(allowed_root: &Path, candidate: &Path) -> Result<(), InstallError> {
    let canonical_root = fs::canonicalize(allowed_root).map_err(|source| InstallError::Canonicalize {
        path: allowed_root.to_path_buf(),
        source,
    })?;
    let canonical_candidate = fs::canonicalize(candidate).map_err(|source| InstallError::Canonicalize {
        path: candidate.to_path_buf(),
        source,
    })?;
    if canonical_candidate.starts_with(&canonical_root) {
        Ok(())
    } else {
        Err(InstallError::PathEscapesRoot {
            root: canonical_root,
            path: canonical_candidate,
        })
    }
}

/// Returns `path`'s parent directory, treating a `None`/empty parent (a
/// bare relative filename such as `"settings.json"`) as `"."`.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Monotonic counter disambiguating this process's temp-file names (see
/// [`temp_sibling_path`]) -- mirrors the same-purpose `TEST_DIR_COUNTER`
/// convention this module's own tests already use.
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Builds a never-before-used sibling temp path in `target`'s own parent
/// directory, named so it can never collide with a real, caller-meaningful
/// file name (`.` prefix, `lattice-tmp` infix, pid + monotonic counter
/// suffix).
fn temp_sibling_path(target: &Path) -> PathBuf {
    let parent = parent_dir(target);
    let file_name = target.file_name().and_then(|name| name.to_str()).unwrap_or("target");
    let counter = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{file_name}.lattice-tmp-{}-{counter}", std::process::id()))
}

/// Atomically writes `content` into `target`, refusing to write THROUGH any
/// symlink that might occupy `target`'s directory entry at write time.
///
/// ## Why this is atomic-and-symlink-refusing (the TOCTOU fix)
///
/// A cross-family security review (LL-GENESIS P3) found that the previous
/// implementation (`fs::write(target, content)`) opens/writes `target`'s
/// path DIRECTLY: a same-uid attacker who swaps `target` for a symlink to
/// an out-of-root file in the window between this module's pre-write checks
/// ([`ensure_not_symlink`]/[`ensure_owned_by_process`]/[`ensure_within_root`])
/// and this call gets that outside file clobbered.
///
/// This implementation never opens `target`'s path for writing at all.
/// Instead it:
///
/// 1. Creates a freshly, never-before-existing sibling temp file in
///    `target`'s already-validated parent directory via
///    `OpenOptions::create_new(true)` (`O_CREAT | O_EXCL`), which refuses
///    outright if anything -- symlink or otherwise -- already occupies that
///    exact temp name.
/// 2. Writes `content` to the temp file and reads it back, verifying a
///    byte-exact match (same write-then-verify discipline as before).
/// 3. Calls `fs::rename(temp_path, target)`.
///
/// `rename(2)` atomically REPLACES whatever directory entry currently
/// occupies `target` -- it operates on the directory entry itself and never
/// follows/dereferences a symlink there. If an attacker has swapped
/// `target` for a symlink to an outside file, `rename` removes THAT SYMLINK
/// ENTRY and installs the real file in its place; the outside file the
/// symlink pointed at is never touched. This structurally closes the
/// destructive-write race, independent of (in addition to) the pre-write
/// checks, which remain in place as defense-in-depth to narrow the window
/// and produce an earlier, more specific refusal in the common case.
///
/// Any error at any step cleans up the temp file on a best-effort basis
/// (`target` itself is never touched unless/until the final atomic
/// `rename` succeeds).
fn write_and_verify(target: &Path, content: &str) -> Result<(), InstallError> {
    let temp_path = temp_sibling_path(target);

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(|source| InstallError::Write {
            path: temp_path.clone(),
            source,
        })?;

    if let Err(source) = file.write_all(content.as_bytes()) {
        let _ = fs::remove_file(&temp_path);
        return Err(InstallError::Write { path: temp_path, source });
    }
    drop(file);

    let read_back = match fs::read_to_string(&temp_path) {
        Ok(text) => text,
        Err(source) => {
            let _ = fs::remove_file(&temp_path);
            return Err(InstallError::Read { path: temp_path, source });
        }
    };
    if read_back != content {
        let _ = fs::remove_file(&temp_path);
        return Err(InstallError::VerifyMismatch {
            path: target.to_path_buf(),
        });
    }

    fs::rename(&temp_path, target).map_err(|source| {
        let _ = fs::remove_file(&temp_path);
        InstallError::Write {
            path: target.to_path_buf(),
            source,
        }
    })
}

/// Wraps `value` in single quotes for safe inclusion in a shell command
/// string, escaping any embedded single quote (`'` becomes `'\''`).
fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Builds one wired hook's `command` text: exports the three lattice env
/// vars, invokes the lattice hook-event forwarder for `event`, and -- only
/// when [`HookContext::orac_forward`] is set -- also forwards to ORAC
/// (`:8133`), fail-soft (`|| true`, so a forwarding failure never fails the
/// primary command). This is INERT TEXT this installer only ever splices
/// into a config file; it never executes anything itself (see the module
/// docs' security section).
fn build_hook_command(ctx: &HookContext, event: &str) -> String {
    let mut command = format!(
        "{LATTICE_PANE_ID_ENV}={} {LATTICE_BAY_ID_ENV}={} {LATTICE_LOOM_ID_ENV}={} \
         lattice agent hook-event --event={event}",
        shell_single_quote(&ctx.pane_id),
        shell_single_quote(&ctx.bay_id),
        shell_single_quote(&ctx.loom_id),
    );
    if ctx.orac_forward {
        command.push_str("; lattice agent hook-forward --orac-addr=127.0.0.1:8133 || true");
    }
    command
}

/// Builds the claude-code `settings.json` `"hooks"` value this installer
/// wires: one matcher group per [`WIRED_HOOK_EVENTS`] entry, each with a
/// single `type = "command"` hook whose command text comes from
/// [`build_hook_command`].
fn build_hooks_value(ctx: &HookContext) -> Value {
    let mut hooks = Map::new();
    for event in WIRED_HOOK_EVENTS {
        let command = build_hook_command(ctx, event);
        let group = json!({
            "matcher": "",
            "hooks": [
                { "type": "command", "command": command }
            ]
        });
        hooks.insert(event.to_string(), Value::Array(vec![group]));
    }
    Value::Object(hooks)
}

/// Mints one `lattice.receipt.v1` receipt for an install/uninstall action,
/// appends it to `chain`, and returns the chain-sealed copy (with
/// `hash_prev`/`hash_self` set).
fn mint_receipt(
    chain: &mut ReceiptChain,
    ts: &str,
    action: &str,
    target: &Path,
    existed_before: bool,
    extra_evidence: Vec<Evidence>,
) -> Result<LatticeReceipt, InstallError> {
    let seq = chain.len();
    let receipt_id = ReceiptId::new(format!("{action}-{seq:06}"))?;
    let mut evidence = vec![
        Evidence::new("target_path", target.display().to_string()),
        Evidence::new("existed_before", existed_before.to_string()),
    ];
    evidence.extend(extra_evidence);
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts,
        "ll-agent::authority::installer",
        action,
        PermissionClass::LocalWrite,
        Verdict::Pass,
        evidence,
    )?;
    let outcome = chain.append(receipt)?;
    // `chain.append` just pushed this exact receipt at `outcome.index`, so
    // this lookup structurally cannot miss; `.get()` (rather than
    // indexing) keeps this function panic-free regardless.
    chain
        .receipts()
        .get(outcome.index)
        .cloned()
        .ok_or(InstallError::Receipt(CoreError::MissingHashSelf { index: outcome.index }))
}

/// Installs (or idempotently re-installs) lattice's lifecycle hooks into
/// `target`, a claude-code `settings.json`-shaped config file, injecting
/// [`LATTICE_PANE_ID_ENV`]/[`LATTICE_BAY_ID_ENV`]/[`LATTICE_LOOM_ID_ENV`]
/// into the wired hook commands' environment (see the module docs for the
/// exact events wired and the fenced stash format that makes [`uninstall`]
/// byte-exact).
///
/// `allowed_root` bounds where `target` (and the directory this function
/// creates for it, if missing) may resolve to once every symlink in its
/// path is followed. `ts` is a caller-supplied RFC 3339 timestamp (this
/// crate never reads a wall clock itself); the minted receipt is appended
/// to `chain` and the chain-sealed copy is returned.
///
/// # Errors
///
/// Returns [`InstallError::SymlinkRefused`]/[`InstallError::UnownedTarget`]
/// if `target` (or its parent) already exists as a symlink or is owned by
/// a different uid, [`InstallError::PathEscapesRoot`] if the resolved path
/// falls outside `allowed_root`, [`InstallError::CreateDir`]/
/// [`InstallError::Read`]/[`InstallError::Write`]/
/// [`InstallError::VerifyMismatch`]/[`InstallError::JsonSerialize`] on I/O
/// or byte-verify/serialize failure, or [`InstallError::Receipt`] if
/// minting the receipt fails.
pub fn install(
    target: &Path,
    allowed_root: &Path,
    ctx: &HookContext,
    ts: &str,
    chain: &mut ReceiptChain,
) -> Result<LatticeReceipt, InstallError> {
    ensure_not_symlink(target)?;
    ensure_owned_by_process(target)?;

    let parent = parent_dir(target);
    ensure_not_symlink(parent)?;
    fs::create_dir_all(parent).map_err(|source| InstallError::CreateDir {
        path: parent.to_path_buf(),
        source,
    })?;
    ensure_within_root(allowed_root, parent)?;

    let existed = target.exists();
    let original = if existed {
        fs::read_to_string(target).map_err(|source| InstallError::Read {
            path: target.to_path_buf(),
            source,
        })?
    } else {
        String::new()
    };

    let marker = lattice_fence_marker();
    let stash_wrapper = fence::insert("", &original, &marker);

    let mut root = Map::new();
    root.insert("hooks".to_string(), build_hooks_value(ctx));
    root.insert(STASH_EXISTED_KEY.to_string(), Value::Bool(existed));
    root.insert(STASH_KEY.to_string(), Value::String(stash_wrapper));
    let mut new_content =
        serde_json::to_string_pretty(&Value::Object(root)).map_err(InstallError::JsonSerialize)?;
    new_content.push('\n');

    write_and_verify(target, &new_content)?;
    ensure_within_root(allowed_root, target)?;

    let extra_evidence = vec![
        Evidence::new("pane_id", ctx.pane_id.clone()),
        Evidence::new("bay_id", ctx.bay_id.clone()),
        Evidence::new("loom_id", ctx.loom_id.clone()),
        Evidence::new("orac_forward", ctx.orac_forward.to_string()),
    ];
    mint_receipt(chain, ts, INSTALL_ACTION, target, existed, extra_evidence)
}

/// Uninstalls lattice's lifecycle hooks from `target`, restoring its
/// pre-[`install`] content byte-for-byte -- or removing `target` entirely
/// if it did not exist before `install` ran (see the module docs' "byte-
/// exact uninstall, by construction" section).
///
/// # Errors
///
/// Returns the same symlink/ownership/containment errors as [`install`],
/// [`InstallError::Read`]/[`InstallError::JsonParse`]/
/// [`InstallError::NoFenceFound`] if `target`'s current content is not a
/// well-formed lattice-installed document, [`InstallError::Write`]/
/// [`InstallError::Remove`]/[`InstallError::VerifyMismatch`] on I/O or
/// byte-verify failure while restoring it, or [`InstallError::Receipt`] if
/// minting the receipt fails.
pub fn uninstall(
    target: &Path,
    allowed_root: &Path,
    ts: &str,
    chain: &mut ReceiptChain,
) -> Result<LatticeReceipt, InstallError> {
    ensure_not_symlink(target)?;
    ensure_owned_by_process(target)?;
    ensure_within_root(allowed_root, target)?;

    let current = fs::read_to_string(target).map_err(|source| InstallError::Read {
        path: target.to_path_buf(),
        source,
    })?;
    let parsed: Value = serde_json::from_str(&current).map_err(|source| InstallError::JsonParse {
        path: target.to_path_buf(),
        source,
    })?;

    let existed_before = parsed
        .get(STASH_EXISTED_KEY)
        .and_then(Value::as_bool)
        .ok_or_else(|| InstallError::NoFenceFound { path: target.to_path_buf() })?;
    let stash_wrapper = parsed
        .get(STASH_KEY)
        .and_then(Value::as_str)
        .ok_or_else(|| InstallError::NoFenceFound { path: target.to_path_buf() })?;

    let marker = lattice_fence_marker();
    let original = fence::extract(stash_wrapper, &marker)
        .ok_or_else(|| InstallError::NoFenceFound { path: target.to_path_buf() })?
        .to_string();

    if existed_before {
        write_and_verify(target, &original)?;
    } else {
        fs::remove_file(target).map_err(|source| InstallError::Remove {
            path: target.to_path_buf(),
            source,
        })?;
    }

    mint_receipt(chain, ts, UNINSTALL_ACTION, target, existed_before, Vec::new())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_core::{PermissionClass, ReceiptChain, Verdict};

    use super::{
        build_hook_command, current_process_uid, ensure_not_symlink, install, shell_single_quote, uninstall,
        write_and_verify, HookContext, InstallError, LATTICE_BAY_ID_ENV, LATTICE_LOOM_ID_ENV, LATTICE_PANE_ID_ENV,
    };

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// One throwaway directory per test, disambiguated by pid + a monotonic
    /// counter (parallel `cargo test` threads never collide) -- mirroring
    /// `ll_cli::cmd::skill`'s own `unique_temp_dir` test convention.
    fn unique_test_dir(label: &str) -> std::path::PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-agent-authority-installer-test-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn ctx() -> HookContext {
        HookContext::new("pane-1", "bay-command", "loom-042")
    }

    // ---- HookContext ----------------------------------------------------

    #[test]
    fn hook_context_new_defaults_orac_forward_to_false() {
        assert!(!ctx().orac_forward);
    }

    #[test]
    fn hook_context_with_orac_forward_toggles_the_flag() {
        let enabled = ctx().with_orac_forward(true);
        assert!(enabled.orac_forward);
    }

    #[test]
    fn hook_context_stores_pane_bay_loom_ids() {
        let context = ctx();
        assert_eq!(context.pane_id, "pane-1");
        assert_eq!(context.bay_id, "bay-command");
        assert_eq!(context.loom_id, "loom-042");
    }

    // ---- shell_single_quote -----------------------------------------------

    #[test]
    fn shell_single_quote_wraps_plain_text() {
        assert_eq!(shell_single_quote("abc"), "'abc'");
    }

    #[test]
    fn shell_single_quote_escapes_embedded_single_quotes() {
        assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn shell_single_quote_handles_empty_input() {
        assert_eq!(shell_single_quote(""), "''");
    }

    // ---- build_hook_command --------------------------------------------

    #[test]
    fn build_hook_command_injects_all_three_env_vars() {
        let command = build_hook_command(&ctx(), "Stop");
        assert!(command.contains(LATTICE_PANE_ID_ENV));
        assert!(command.contains(LATTICE_BAY_ID_ENV));
        assert!(command.contains(LATTICE_LOOM_ID_ENV));
    }

    #[test]
    fn build_hook_command_embeds_the_event_name() {
        let command = build_hook_command(&ctx(), "Notification");
        assert!(command.contains("--event=Notification"));
    }

    #[test]
    fn build_hook_command_omits_orac_forward_by_default() {
        let command = build_hook_command(&ctx(), "Stop");
        assert!(!command.contains("8133"));
    }

    #[test]
    fn build_hook_command_includes_fail_soft_orac_forward_when_enabled() {
        let command = build_hook_command(&ctx().with_orac_forward(true), "Stop");
        assert!(command.contains("8133"));
        assert!(command.contains("|| true"));
    }

    // ---- install: happy paths --------------------------------------------

    #[test]
    fn install_creates_the_target_file() {
        let dir = unique_test_dir("create-file");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        assert!(target.is_file());
    }

    #[test]
    fn install_creates_nested_parent_directories() {
        let dir = unique_test_dir("nested-parent");
        let target = dir.join("a").join("b").join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        assert!(target.is_file());
    }

    #[test]
    fn install_writes_valid_json_containing_the_hooks_key() {
        let dir = unique_test_dir("valid-json");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        let text = std::fs::read_to_string(&target).expect("read back");
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert!(value.get("hooks").is_some());
    }

    #[test]
    fn install_wires_both_stop_and_notification_events() {
        let dir = unique_test_dir("wired-events");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        let text = std::fs::read_to_string(&target).expect("read back");
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert!(value["hooks"].get("Stop").is_some());
        assert!(value["hooks"].get("Notification").is_some());
    }

    #[test]
    fn install_returns_a_sealed_receipt_with_local_write_permission() {
        let dir = unique_test_dir("receipt-permission");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let receipt =
            install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        assert_eq!(receipt.permission_class, PermissionClass::LocalWrite);
        assert_eq!(receipt.verdict, Verdict::Pass);
        assert!(receipt.hash_self.is_some());
    }

    #[test]
    fn install_appends_the_receipt_to_the_chain() {
        let dir = unique_test_dir("chain-grows");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        assert_eq!(chain.len(), 0);
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        assert_eq!(chain.len(), 1);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn install_is_idempotent_and_re_installable() {
        let dir = unique_test_dir("idempotent");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("first install");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:01Z", &mut chain).expect("second install");
        assert!(target.is_file());
        assert_eq!(chain.len(), 2);
    }

    // ---- install: security refusals ---------------------------------------

    #[test]
    fn install_refuses_a_preexisting_symlinked_target() {
        let dir = unique_test_dir("symlink-target");
        let outside = unique_test_dir("symlink-target-outside");
        let decoy = outside.join("decoy.json");
        std::fs::write(&decoy, "pre-existing, must not be clobbered").expect("seed decoy");
        let target = dir.join("settings.json");
        std::os::unix::fs::symlink(&decoy, &target).expect("seed attacker symlink");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain);
        assert!(matches!(result, Err(InstallError::SymlinkRefused { .. })));
        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "pre-existing, must not be clobbered");
    }

    #[test]
    fn install_refuses_a_symlinked_parent_directory() {
        let dir = unique_test_dir("symlink-parent");
        let outside = unique_test_dir("symlink-parent-outside");
        let target = dir.join("nested").join("settings.json");
        std::os::unix::fs::symlink(&outside, dir.join("nested")).expect("seed attacker symlink");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain);
        assert!(matches!(result, Err(InstallError::SymlinkRefused { .. })));
        assert!(!outside.join("settings.json").exists());
    }

    #[test]
    fn install_refuses_a_target_outside_the_allowed_root() {
        let root = unique_test_dir("containment-root");
        let outside = unique_test_dir("containment-outside");
        let target = outside.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = install(&target, &root, &ctx(), "2026-07-06T00:00:00Z", &mut chain);
        assert!(matches!(result, Err(InstallError::PathEscapesRoot { .. })));
        assert!(!target.exists());
    }

    #[test]
    fn install_never_returns_success_on_a_refused_write() {
        let dir = unique_test_dir("refused-no-fabricated-success");
        let outside = unique_test_dir("refused-no-fabricated-success-outside");
        let decoy = outside.join("decoy.json");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");
        let target = dir.join("settings.json");
        std::os::unix::fs::symlink(&decoy, &target).expect("seed attacker symlink");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain);
        assert!(result.is_err());
        assert_eq!(chain.len(), 0, "a refused install must never mint a receipt");
    }

    // ---- write_and_verify: atomic-rename TOCTOU-closure regressions --------
    // ---- (cross-family SHO P3 HIGH finding, installer.rs:507/:567) ---------

    #[test]
    fn write_and_verify_never_clobbers_a_symlinked_target_even_without_pre_checks() {
        // Exercises the atomic write mechanism DIRECTLY, bypassing
        // install()'s/uninstall()'s own ensure_not_symlink() pre-checks, to
        // prove the STRUCTURAL fix (fresh-temp-file + atomic rename) is
        // what actually closes the TOCTOU -- not merely the outer guard a
        // concurrent attacker could race past between the check and the
        // write it guards.
        let dir = unique_test_dir("write-and-verify-symlink-direct");
        let outside = unique_test_dir("write-and-verify-symlink-direct-outside");
        let sentinel = outside.join("sentinel.txt");
        std::fs::write(&sentinel, "sentinel-untouched").expect("seed sentinel");
        let target = dir.join("settings.json");
        std::os::unix::fs::symlink(&sentinel, &target).expect("seed attacker symlink");

        let result = write_and_verify(&target, "clobber-attempt");

        let sentinel_after = std::fs::read_to_string(&sentinel).expect("sentinel still readable");
        assert_eq!(
            sentinel_after, "sentinel-untouched",
            "the outside sentinel must never be clobbered through the symlink"
        );
        if result.is_ok() {
            let target_meta = std::fs::symlink_metadata(&target).expect("target metadata");
            assert!(
                !target_meta.file_type().is_symlink(),
                "a successful write must have replaced the symlink DIRECTORY ENTRY itself \
                 (via rename), never written through it"
            );
        }
    }

    #[test]
    fn write_and_verify_leaves_no_temp_file_behind_on_success() {
        let dir = unique_test_dir("write-and-verify-success-no-temp-litter");
        let target = dir.join("settings.json");
        write_and_verify(&target, "hello").expect("write succeeds");
        let entries: Vec<_> = std::fs::read_dir(&dir).expect("read dir").filter_map(Result::ok).collect();
        assert_eq!(entries.len(), 1, "exactly the target file must exist, no temp litter");
        assert_eq!(entries[0].file_name(), target.file_name().expect("target has a file name"));
        assert_eq!(std::fs::read_to_string(&target).expect("read back"), "hello");
    }

    #[test]
    fn write_and_verify_cleans_up_the_temp_file_when_rename_fails() {
        // Forces `fs::rename`'s destination to be an existing DIRECTORY
        // (renaming a regular file onto a directory is always rejected by
        // the OS), which fails deterministically AFTER the temp file has
        // already been created, written, and verified -- proving the
        // failure-path cleanup leaves no stray temp file and never
        // disturbs the pre-existing entry at `target`.
        let dir = unique_test_dir("write-and-verify-rename-fails-cleanup");
        let target = dir.join("settings.json");
        std::fs::create_dir(&target).expect("seed target as a directory to force rename to fail");

        let result = write_and_verify(&target, "new-content");
        assert!(result.is_err(), "renaming a regular file onto an existing directory must fail");

        let leftover_temp_files: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains("lattice-tmp"))
            .collect();
        assert!(leftover_temp_files.is_empty(), "a failed rename must leave no temp file behind");
        assert!(target.is_dir(), "the pre-existing directory at target must be untouched by the failed rename");
    }

    #[test]
    fn write_and_verify_round_trips_content_byte_exact_via_rename() {
        let dir = unique_test_dir("write-and-verify-round-trip");
        let target = dir.join("settings.json");
        std::fs::write(&target, "original").expect("seed original");
        write_and_verify(&target, "replacement content").expect("write succeeds");
        assert_eq!(std::fs::read_to_string(&target).expect("read back"), "replacement content");
    }

    // ---- ensure_not_symlink: fail-closed on every arm -----------------------
    // ---- (cross-family SHO P3 LOW finding, installer.rs:261) ---------------

    #[test]
    fn ensure_not_symlink_refuses_an_existing_symlink() {
        let dir = unique_test_dir("ensure-not-symlink-refuses");
        let sentinel = dir.join("sentinel.txt");
        std::fs::write(&sentinel, "x").expect("seed sentinel");
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&sentinel, &link).expect("seed symlink");
        assert!(matches!(ensure_not_symlink(&link), Err(InstallError::SymlinkRefused { .. })));
    }

    #[test]
    fn ensure_not_symlink_passes_for_a_path_that_does_not_exist_at_all() {
        let dir = unique_test_dir("ensure-not-symlink-not-found");
        let missing = dir.join("does-not-exist.json");
        assert!(ensure_not_symlink(&missing).is_ok());
    }

    #[test]
    fn ensure_not_symlink_passes_for_a_real_existing_file() {
        let dir = unique_test_dir("ensure-not-symlink-real-file");
        let real = dir.join("real.json");
        std::fs::write(&real, "x").expect("seed real file");
        assert!(ensure_not_symlink(&real).is_ok());
    }

    #[test]
    fn ensure_not_symlink_fails_closed_on_a_metadata_error_other_than_not_found() {
        // Root (uid 0) bypasses directory permission (DAC) checks
        // entirely, so this scenario cannot be exercised meaningfully
        // under a root test runner (some container CI images) -- skip
        // rather than false-fail instead of asserting a property root
        // structurally cannot exhibit.
        if current_process_uid().unwrap_or(0) == 0 {
            return;
        }

        let dir = unique_test_dir("ensure-not-symlink-metadata-error");
        let locked = dir.join("locked");
        std::fs::create_dir(&locked).expect("create locked dir");
        let child = locked.join("child.json");
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("chmod locked dir to deny search permission");

        let result = ensure_not_symlink(&child);

        // Restore permissions so the test harness can clean up the tempdir.
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("restore locked dir permissions");

        assert!(
            matches!(result, Err(InstallError::SymlinkCheckFailed { .. })),
            "an unreadable metadata result must fail closed, not pass open: {result:?}"
        );
    }

    // ---- uninstall: byte-exact restore (unit-level; see the dedicated ------
    // ---- tests/uninstall_byte_exact.rs integration proof for the full ------
    // ---- property-tested surface) ------------------------------------------

    #[test]
    fn uninstall_restores_a_previously_nonexistent_target_to_nonexistent() {
        let dir = unique_test_dir("uninstall-fresh");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        assert!(target.exists());
        uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain).expect("uninstalls");
        assert!(!target.exists());
    }

    #[test]
    fn uninstall_restores_preexisting_content_byte_exact() {
        let dir = unique_test_dir("uninstall-preexisting");
        let target = dir.join("settings.json");
        let original = "{\"model\": \"custom\", \"other\": [1, 2, 3]}";
        std::fs::write(&target, original).expect("seed pre-existing content");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain).expect("uninstalls");
        let restored = std::fs::read_to_string(&target).expect("read back");
        assert_eq!(restored, original);
    }

    #[test]
    fn uninstall_restores_non_json_garbage_content_byte_exact() {
        let dir = unique_test_dir("uninstall-garbage");
        let target = dir.join("settings.json");
        let original = "this is not JSON at all {{{ ]]]";
        std::fs::write(&target, original).expect("seed pre-existing garbage");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain).expect("uninstalls");
        let restored = std::fs::read_to_string(&target).expect("read back");
        assert_eq!(restored, original);
    }

    #[test]
    fn uninstall_returns_a_sealed_receipt_and_grows_the_chain() {
        let dir = unique_test_dir("uninstall-receipt");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        let receipt =
            uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain).expect("uninstalls");
        assert_eq!(receipt.permission_class, PermissionClass::LocalWrite);
        assert_eq!(chain.len(), 2);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn uninstall_refuses_a_target_with_no_lattice_fence() {
        let dir = unique_test_dir("uninstall-no-fence");
        let target = dir.join("settings.json");
        std::fs::write(&target, "{\"hooks\": {}}").expect("seed a non-lattice JSON file");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = uninstall(&target, &dir, "2026-07-06T00:00:00Z", &mut chain);
        assert!(matches!(result, Err(InstallError::NoFenceFound { .. })));
    }

    #[test]
    fn uninstall_refuses_a_target_with_malformed_json() {
        let dir = unique_test_dir("uninstall-malformed-json");
        let target = dir.join("settings.json");
        std::fs::write(&target, "not json at all").expect("seed malformed json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = uninstall(&target, &dir, "2026-07-06T00:00:00Z", &mut chain);
        assert!(matches!(result, Err(InstallError::JsonParse { .. })));
    }

    #[test]
    fn uninstall_refuses_a_missing_target() {
        let dir = unique_test_dir("uninstall-missing");
        let target = dir.join("does-not-exist.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = uninstall(&target, &dir, "2026-07-06T00:00:00Z", &mut chain);
        assert!(result.is_err());
    }

    #[test]
    fn uninstall_refuses_a_symlinked_target() {
        let dir = unique_test_dir("uninstall-symlink");
        let outside = unique_test_dir("uninstall-symlink-outside");
        let decoy = outside.join("decoy.json");
        std::fs::write(&decoy, "decoy content").expect("seed decoy");
        let target = dir.join("settings.json");
        std::os::unix::fs::symlink(&decoy, &target).expect("seed attacker symlink");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        let result = uninstall(&target, &dir, "2026-07-06T00:00:00Z", &mut chain);
        assert!(matches!(result, Err(InstallError::SymlinkRefused { .. })));
    }

    #[test]
    fn install_then_uninstall_round_trip_never_executes_the_wired_command() {
        // The wired command text (e.g. containing "lattice agent
        // hook-event") is only ever read/written as inert JSON string
        // data by this module; if it were ever executed, this test's
        // process would itself attempt to run a nonexistent `lattice`
        // binary and this test would hang/error outside of the
        // install/uninstall calls below, not inside them.
        let dir = unique_test_dir("never-exec");
        let target = dir.join("settings.json");
        let mut chain = ReceiptChain::new(1000).expect("valid chain");
        install(&target, &dir, &ctx(), "2026-07-06T00:00:00Z", &mut chain).expect("installs");
        let text = std::fs::read_to_string(&target).expect("read back");
        assert!(text.contains("lattice agent hook-event"));
        uninstall(&target, &dir, "2026-07-06T00:00:01Z", &mut chain).expect("uninstalls");
    }

    // ---- InstallError Display -----------------------------------------------

    #[test]
    fn symlink_refused_error_message_includes_the_path() {
        let err = InstallError::SymlinkRefused {
            path: std::path::PathBuf::from("/nope/settings.json"),
        };
        assert!(err.to_string().contains("/nope/settings.json"));
    }

    #[test]
    fn unowned_target_error_message_includes_both_uids() {
        let err = InstallError::UnownedTarget {
            path: std::path::PathBuf::from("/x/settings.json"),
            found_uid: 1000,
            process_uid: 2000,
        };
        let message = err.to_string();
        assert!(message.contains("1000"));
        assert!(message.contains("2000"));
    }

    #[test]
    fn path_escapes_root_error_message_includes_both_paths() {
        let err = InstallError::PathEscapesRoot {
            root: std::path::PathBuf::from("/a/root"),
            path: std::path::PathBuf::from("/somewhere/else"),
        };
        let message = err.to_string();
        assert!(message.contains("/a/root"));
        assert!(message.contains("/somewhere/else"));
    }

    #[test]
    fn no_fence_found_error_message_includes_the_path() {
        let err = InstallError::NoFenceFound {
            path: std::path::PathBuf::from("/x/settings.json"),
        };
        assert!(err.to_string().contains("/x/settings.json"));
    }

    #[test]
    fn install_error_is_debuggable() {
        let err = InstallError::NoFenceFound {
            path: std::path::PathBuf::from("/x"),
        };
        assert!(format!("{err:?}").contains("NoFenceFound"));
    }

    #[test]
    fn symlink_check_failed_error_message_includes_the_path() {
        let err = InstallError::SymlinkCheckFailed {
            path: std::path::PathBuf::from("/x/locked/child.json"),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        assert!(err.to_string().contains("/x/locked/child.json"));
    }
}
